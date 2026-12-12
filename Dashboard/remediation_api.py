"""
Remediation Advisor API Extension for CAVE-OT Dashboard
Adds LLM remediation + policy gatekeeper endpoints to the Flask app.

Every recommendation is generated strictly on-demand (a human clicks
Generate) and cached per (asset_id, cve_id) — nothing here calls the LLM
automatically or on a schedule. Nothing here ever changes device state;
the only writes are Postgres rows an analyst can Approve/Reject/Defer.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import json
import threading

from common.pipeline_paths import DB_CONFIG

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "Policy_Compliance"))
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "Remediation"))

import policy_gatekeeper
import psycopg2
import psycopg2.extras
import remediation_advisor
from flask import Blueprint, jsonify, request

# Lazy-load the predictor — same pattern as policy_api.py so a missing model
# doesn't prevent remediation routes from registering at all.
_predictor_instance = None
_predictor_error = None


def _get_predictor():
    """Lazy-load the optional policy model without preventing API registration."""
    global _predictor_instance, _predictor_error
    if _predictor_instance is not None:
        return _predictor_instance, None
    if _predictor_error is not None:
        return None, _predictor_error
    try:
        from policy_predictor import PolicyCompliancePredictor

        _predictor_instance = PolicyCompliancePredictor()
        return _predictor_instance, None
    except Exception as e:
        _predictor_error = str(e)
        return None, _predictor_error


remediation_bp = Blueprint("remediation", __name__, url_prefix="/api/remediation")


def get_db_connection():
    """Obtain a connection that request teardown closes on all response paths."""
    from request_connection import connect

    return connect(DB_CONFIG)


# ── Bulk-generation progress state (in-memory — mirrors the docker-scan
# status-poll pattern already used by /api/scan/status) ────────────────────
_gen_lock = threading.Lock()
_gen_state = {"running": False, "total": 0, "completed": 0, "current_asset": None, "errors": []}


def _asset_dict(row):
    """Select asset facts required by advice generation; retain unknown evidence."""
    return {
        "device_type": row["device_type"],
        "vendor": row["vendor"],
        "product": row["product"],
        "firmware": row.get("firmware"),
        "zone": row["zone"],
        "criticality": row["criticality"],
        "service": row["service"],
        "port": row.get("port"),
        "encrypted": row.get("encrypted"),
        "days_since_patch": row.get("days_since_patch"),
        "firmware_eol": row.get("firmware_eol"),
    }


def _cve_dict(row, description):
    """Build the finding context without treating EPSS as asset compromise probability."""
    return {
        "cve_id": row["cve_id"],
        "cvss": row["cvss"],
        "epss": row["epss"],
        "kev": row["kev"],
        "risk_score": row["risk_score"],
        "risk_tier": row["risk_tier"],
        "description": description,
    }


def _attack_path_info(cur, device_type):
    """Retrieve a potential configured-connectivity route, not an established exploit chain."""
    cur.execute(
        """
        SELECT entry_asset, hops, cost FROM attack_paths
        WHERE target_asset = %s ORDER BY cost ASC LIMIT 1;
    """,
        (device_type,),
    )
    row = cur.fetchone()
    if not row:
        return None
    return {
        "entry": row["entry_asset"],
        "hops": row["hops"],
        "cost": row["cost"],
        "is_target": True,
    }


def _policy_context(cur, asset_id):
    """Summarize deterministic policy findings for the model prompt."""
    cur.execute(
        """
        SELECT compliance_status, compliance_score, explanation
        FROM policy_compliance WHERE asset_id = %s;
    """,
        (asset_id,),
    )
    row = cur.fetchone()
    if not row:
        return None, None
    ml_signal = None
    context_str = f"{row['compliance_status']} (rule pass fraction {row['compliance_score']:.2f}) — {row['explanation']}"
    return context_str, ml_signal


def _generate_one(cur, conn, asset_id, cve_id, force=False):
    """Generate (or return cached) recommendation for one (asset, cve) pair.
    Returns the full remediation_recommendations row as a dict."""
    cur.execute("SELECT * FROM assets WHERE id = %s;", (asset_id,))
    asset_row = cur.fetchone()
    if not asset_row:
        raise ValueError(f"Asset {asset_id} not found")

    cur.execute(
        "SELECT * FROM vulnerabilities WHERE asset_id = %s AND cve_id = %s;", (asset_id, cve_id)
    )
    vuln_row = cur.fetchone()
    if not vuln_row:
        raise ValueError(f"No vulnerability row for asset {asset_id} / {cve_id}")

    if vuln_row.get("applicability") != "CONFIRMED":
        raise ValueError("Confirm CVE applicability before requesting remediation")
    cur.execute("SELECT record,fetched_at FROM cve_source_records WHERE cve_id=%s", (cve_id,))
    source = cur.fetchone()
    from Remediation.source_records import is_current

    if source and not is_current(source):
        raise ValueError("NVD evidence expired. Refresh the source record before generation.")
    description = (
        source["record"]["description"]
        if source
        else remediation_advisor.get_cve_description(cve_id)
    )
    if not description:
        raise ValueError("Retrieve a CVE source record before generating remediation")
    asset = _asset_dict(asset_row)
    cve = _cve_dict(vuln_row, description)
    standards = _standards_result(
        dict(
            vuln_row,
            device_type=asset_row["device_type"],
            is_anomalous=asset_row.get("is_anomalous"),
            cvss_vector=(source["record"].get("cvss_vector") if source else None),
            nvd_references=(source["record"].get("references") if source else None),
        )
    )
    if standards.get("decision"):
        cve["ssvc_decision"] = (
            f"{standards['decision']} (severity {standards['severity']}) - {standards['timeline']}"
        )
    from Remediation.retrieval import fingerprint as evidence_fingerprint
    from Remediation.retrieval import retrieve

    cve["retrieved_evidence"] = retrieve(cur, cve_id, asset, description)
    attack_path_info = _attack_path_info(cur, asset_row["device_type"])
    policy_context, ml_signal = _policy_context(cur, asset_id)
    policy_rules = policy_gatekeeper.load_active_rules(cur)
    evidence_token = evidence_fingerprint(cur, asset_row, vuln_row, policy_rules)
    import hashlib

    fingerprint = hashlib.sha256(
        json.dumps(
            {
                "asset": asset,
                "cve": cve,
                "path": attack_path_info,
                "policy": policy_context,
                "rules": policy_rules,
            },
            sort_keys=True,
            default=str,
        ).encode()
    ).hexdigest()
    if not force:
        cur.execute(
            "SELECT * FROM remediation_recommendations WHERE asset_id=%s AND cve_id=%s AND context_fingerprint=%s",
            (asset_id, cve_id, fingerprint),
        )
        cached = cur.fetchone()
        if cached and cached.get("evidence_fingerprint") == evidence_token:
            return dict(cached), True

    result, context_chunks, model_used = remediation_advisor.generate_remediation(
        asset, cve, attack_path_info, policy_context
    )

    cur.execute("SELECT * FROM assets WHERE id=%s FOR UPDATE", (asset_id,))
    current_asset = cur.fetchone()
    cur.execute("SELECT * FROM vulnerabilities WHERE asset_id=%s AND cve_id=%s", (asset_id, cve_id))
    current_cve = cur.fetchone()
    policy_rules = policy_gatekeeper.load_active_rules(cur)
    if (
        not current_cve
        or current_cve["applicability"] != "CONFIRMED"
        or evidence_fingerprint(cur, current_asset, current_cve, policy_rules) != evidence_token
    ):
        raise ValueError(
            "Evidence changed during generation. Review the latest assessment before retrying."
        )
    verdict = policy_gatekeeper.check(asset, cve, result, attack_path_info, policy_rules, ml_signal)

    cur.execute(
        """
        INSERT INTO remediation_recommendations
            (asset_id, cve_id, risk_score_at_generation, risk_tier_at_generation,
             recommendation, rationale, ot_safety_note, requires_maintenance_window,
             llm_confidence, llm_model, retrieved_context,
             gatekeeper_verdict, gatekeeper_reasons, gatekeeper_matched_rules, ml_confidence_signal,
             status, context_fingerprint, generated_at, updated_at)
        VALUES (%(asset_id)s, %(cve_id)s, %(risk_score)s, %(risk_tier)s,
                %(recommendation)s, %(rationale)s, %(ot_safety_note)s, %(requires_window)s,
                %(confidence)s, %(model)s, %(context)s,
                %(verdict)s, %(reasons)s, %(matched_rules)s, %(ml_signal)s,
                'PENDING', %(fingerprint)s, NOW(), NOW())
        ON CONFLICT (asset_id, cve_id) DO UPDATE SET
            risk_score_at_generation = EXCLUDED.risk_score_at_generation,
            risk_tier_at_generation  = EXCLUDED.risk_tier_at_generation,
            recommendation           = EXCLUDED.recommendation,
            rationale                = EXCLUDED.rationale,
            ot_safety_note           = EXCLUDED.ot_safety_note,
            requires_maintenance_window = EXCLUDED.requires_maintenance_window,
            llm_confidence           = EXCLUDED.llm_confidence,
            llm_model                = EXCLUDED.llm_model,
            retrieved_context        = EXCLUDED.retrieved_context,
            gatekeeper_verdict       = EXCLUDED.gatekeeper_verdict,
            gatekeeper_reasons       = EXCLUDED.gatekeeper_reasons,
            gatekeeper_matched_rules = EXCLUDED.gatekeeper_matched_rules,
            ml_confidence_signal     = EXCLUDED.ml_confidence_signal,
            status                   = 'PENDING',
            context_fingerprint=EXCLUDED.context_fingerprint,
            decision_note            = NULL,
            decided_at               = NULL,
            updated_at               = NOW()
        RETURNING id;
    """,
        {
            "asset_id": asset_id,
            "cve_id": cve_id,
            "fingerprint": fingerprint,
            "risk_score": vuln_row["risk_score"],
            "risk_tier": vuln_row["risk_tier"],
            "recommendation": result.recommendation,
            "rationale": result.rationale,
            "ot_safety_note": result.ot_safety_note,
            "requires_window": result.requires_maintenance_window,
            "confidence": result.confidence,
            "model": model_used,
            "context": json.dumps(context_chunks),
            "verdict": verdict["verdict"],
            "reasons": json.dumps(verdict["reasons"]),
            "matched_rules": json.dumps(verdict["matched_rules"]),
            "ml_signal": json.dumps(ml_signal),
        },
    )
    rec_id = cur.fetchone()["id"]
    cur.execute(
        "UPDATE remediation_recommendations SET evidence_fingerprint=%s,cited_references=%s::jsonb,"
        "grounding_warnings=%s::jsonb,ssvc_decision_at_generation=%s WHERE id=%s",
        (
            evidence_token,
            json.dumps(result.references),
            json.dumps(result.grounding_warnings),
            standards.get("decision"),
            rec_id,
        ),
    )

    cur.execute(
        """
        INSERT INTO remediation_gatekeeper_audit
            (recommendation_id, asset_id, verdict, reasons, matched_rules, ml_confidence_signal)
        VALUES (%s, %s, %s, %s, %s, %s);
    """,
        (
            rec_id,
            asset_id,
            verdict["verdict"],
            json.dumps(verdict["reasons"]),
            json.dumps(verdict["matched_rules"]),
            json.dumps(ml_signal),
        ),
    )

    conn.commit()

    cur.execute("SELECT * FROM remediation_recommendations WHERE id = %s;", (rec_id,))
    return dict(cur.fetchone()), False


@remediation_bp.route("/", methods=["GET"])
def list_recommendations():
    """Return advice with explicit stale-evidence flags rather than hiding history."""
    try:
        status = request.args.get("status")
        show_blocked = request.args.get("show_blocked", "0") == "1"
        show_historical = request.args.get("show_historical", "0") == "1"

        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

        where = []
        params = []
        if not show_blocked:
            where.append("r.gatekeeper_verdict != 'BLOCK'")
        if status:
            where.append("r.status = %s")
            params.append(status)
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        cur.execute(
            f"""
            SELECT r.*, a.vendor, a.product, a.ip, a.port, a.zone, a.device_type, a.criticality
            FROM remediation_recommendations r
            JOIN assets a ON a.id = r.asset_id
            {where_sql}
            ORDER BY r.generated_at DESC;
        """,
            params,
        )

        records = cur.fetchall()
        rules = policy_gatekeeper.load_active_rules(cur)
        from Remediation.retrieval import fingerprint as evidence_fingerprint

        rows = []
        for row in records:
            d = dict(row)
            cur.execute("SELECT * FROM assets WHERE id=%s", (d["asset_id"],))
            asset = cur.fetchone()
            cur.execute(
                "SELECT * FROM vulnerabilities WHERE asset_id=%s AND cve_id=%s",
                (d["asset_id"], d["cve_id"]),
            )
            finding = cur.fetchone()
            # Historical: the finding is gone or no longer confirmed, so the
            # advice cannot be regenerated; it is kept only as decision history.
            d["historical"] = not (finding and finding["applicability"] == "CONFIRMED")
            if finding:
                cur.execute(
                    "SELECT record FROM cve_source_records WHERE cve_id=%s", (d["cve_id"],)
                )
                src = cur.fetchone()
                record = (src or {}).get("record") or {}
                d["standards"] = _standards_summary(
                    _standards_result(
                        dict(
                            finding,
                            device_type=asset["device_type"] if asset else d.get("device_type"),
                            is_anomalous=asset.get("is_anomalous") if asset else False,
                            cvss_vector=record.get("cvss_vector"),
                            nvd_references=record.get("references"),
                        )
                    )
                )
            else:
                d["standards"] = {}
            d["evidence_stale"] = not (
                asset
                and finding
                and finding["applicability"] == "CONFIRMED"
                and d.get("evidence_fingerprint")
                and evidence_fingerprint(cur, asset, finding, rules) == d["evidence_fingerprint"]
            )
            for key in ("generated_at", "updated_at", "decided_at"):
                if d.get(key):
                    d[key] = d[key].strftime("%Y-%m-%d %H:%M:%S")
            rows.append(d)

        # Current advice first, then advice needing regeneration, then history;
        # within each, by current CISA SSVC decision and severity.
        rank = {"Act": 3, "Attend": 2, "Track*": 1, "Track": 0}
        rows.sort(
            key=lambda d: (
                d["historical"],
                d["evidence_stale"],
                -rank.get(d["standards"].get("decision"), -1),
                -(d["standards"].get("severity") or 0),
            )
        )
        hidden = sum(d["historical"] for d in rows)
        if not show_historical:
            rows = [d for d in rows if not d["historical"]]
        conn.close()
        response = jsonify(rows)
        response.headers["X-Historical-Hidden"] = str(0 if show_historical else hidden)
        return response
    except Exception as e:
        import traceback

        print(f"[remediation /api/remediation ERROR] {e}\n{traceback.format_exc()}")
        return jsonify({"error": str(e)}), 500


# Eligible for advice: confirmed findings whose CISA SSVC decision is Act or Attend
# (risk_scoring/standards_priority.py). A device with no standards rating stays
# eligible, marked NEEDS_RATING, so a confirmed finding is never silently dropped.
STANDARDS_ELIGIBLE = ("Act", "Attend")


@remediation_bp.route("/candidates", methods=["GET"])
def list_candidates():
    """Confirmed Act/Attend findings without advice tied to current evidence."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

        rows = _current_candidates(cur)
        conn.close()
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _standards_result(row):
    """CISA SSVC assessment for a row carrying the standards inputs (see app.py)."""
    from risk_scoring.standards_priority import assess_finding

    evidence = row.get("risk_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    inputs = dict(row, ids_contribution=(evidence.get("contributions") or {}).get("ids", 0))
    try:
        return assess_finding(inputs)
    except ValueError as exc:
        return {"decision": None, "status": "INVALID_INPUT", "message": str(exc)}


def _standards_summary(result):
    keep = ("decision", "status", "message", "timeline", "severity", "severity_basis",
            "incident_indicator", "incident_indicators", "ssvc", "epss")
    return {k: result[k] for k in keep if k in result}


def _current_candidates(cur):
    """Find confirmed eligible findings lacking advice for the current evidence fingerprint."""
    from Remediation.retrieval import fingerprint
    from Remediation.source_records import is_current
    from risk_scoring.standards_priority import priority_key

    cur.execute("""SELECT a.id AS asset_id,a.device_type,a.vendor,a.product,a.ip,a.port,a.service,a.zone,a.criticality,
        v.cve_id,v.cvss,v.epss,v.kev,v.risk_score,v.risk_tier,to_jsonb(a) AS asset_context,to_jsonb(v) AS finding_context,
        v.risk_evidence,a.is_anomalous,s.record->>'cvss_vector' AS cvss_vector,s.record->'references' AS nvd_references,
        r.evidence_fingerprint AS recommendation_fingerprint
        FROM vulnerabilities v JOIN assets a ON a.id=v.asset_id
        LEFT JOIN remediation_recommendations r ON r.asset_id=a.id AND r.cve_id=v.cve_id
        LEFT JOIN cve_source_records s ON s.cve_id=v.cve_id
        WHERE a.status='ACTIVE' AND v.applicability='CONFIRMED'
        ORDER BY v.cve_id LIMIT 1000""")
    candidates = []
    for r in cur.fetchall():
        row = dict(r)
        result = _standards_result(row)
        for key in ("risk_evidence", "is_anomalous", "cvss_vector", "nvd_references"):
            row.pop(key, None)
        row["standards"] = _standards_summary(result)
        if result.get("decision") not in STANDARDS_ELIGIBLE + (None,):
            continue
        candidates.append((row, result))
    # Same order as the Vulnerabilities page; unrated devices last.
    candidates.sort(key=lambda pair: (pair[1].get("decision") is None,
                                      priority_key(pair[1]) if pair[1].get("decision") else ()))
    candidates = [row for row, _ in candidates[:100]]
    rules = policy_gatekeeper.load_active_rules(cur)
    result = []
    for row in candidates:
        token = fingerprint(cur, row.pop("asset_context"), row.pop("finding_context"), rules)
        existing = row.pop("recommendation_fingerprint")
        if existing == token:
            continue
        cur.execute("SELECT fetched_at FROM cve_source_records WHERE cve_id=%s", (row["cve_id"],))
        source = cur.fetchone()
        row["source_refresh_required"] = bool(source and not is_current(source))
        result.append(row)
    return result


@remediation_bp.route("/generate", methods=["POST"])
def generate_one():
    """Validate the JSON request and generate or reuse advice for one confirmed finding."""
    try:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(success=False, message="JSON object required"), 400
        asset_id = body.get("asset_id")
        cve_id = body.get("cve_id")
        force = body.get("force", False)
        if (
            not isinstance(force, bool)
            or isinstance(asset_id, bool)
            or not isinstance(asset_id, int)
            or asset_id < 1
        ):
            return jsonify(
                success=False, message="Positive integer asset_id and boolean force required"
            ), 422
        if not asset_id or not cve_id:
            return jsonify({"success": False, "message": "asset_id and cve_id are required"}), 400

        from common.validation import validate_cve

        validate_cve({"cve_id": cve_id})
        conn = get_db_connection()
        _refresh_source(conn, cve_id)
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        record, cached = _generate_one(cur, conn, asset_id, cve_id, force=force)
        conn.close()

        return jsonify({"success": True, "cached": cached, "recommendation": record})
    except ValueError as e:
        return jsonify(success=False, message=str(e)), 422
    except psycopg2.Error:
        return jsonify(success=False, message="Remediation database unavailable"), 503
    except Exception:
        return jsonify(
            success=False, message="Remediation generation failed; verify provider configuration"
        ), 502


def _refresh_source(conn, cve_id):
    """Fetch the NVD record first when it is missing or about to expire."""
    from Remediation.source_refresh import ensure_current

    try:
        ensure_current(conn, cve_id)
    except Exception as e:
        conn.rollback()
        raise ValueError(f"NVD record for {cve_id} could not be refreshed ({e}); retry later") from e


def _run_bulk_generation():
    """Generate eligible advice on demand, rolling back failed items and stopping on quota errors."""
    global _gen_state
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        candidates = _current_candidates(cur)

        with _gen_lock:
            _gen_state.update(
                {
                    "running": True,
                    "total": len(candidates),
                    "completed": 0,
                    "current_asset": None,
                    "errors": [],
                }
            )

        for c in candidates:
            with _gen_lock:
                _gen_state["current_asset"] = c["device_type"]
            try:
                _refresh_source(conn, c["cve_id"])
                _generate_one(cur, conn, c["asset_id"], c["cve_id"], force=False)
            except Exception as e:
                conn.rollback()
                err_msg = str(e)
                with _gen_lock:
                    _gen_state["errors"].append(f"{c['device_type']}: {err_msg}")
                # Rate limit — stop bulk generation, don't burn remaining quota
                if "429" in err_msg or "rate" in err_msg.lower() or "quota" in err_msg.lower():
                    print(
                        f"  [bulk gen] Rate limited on {c['device_type']} — stopping bulk. Try again later."
                    )
                    break
            with _gen_lock:
                _gen_state["completed"] += 1

        conn.close()
    except Exception as e:
        with _gen_lock:
            _gen_state["errors"].append(f"Fatal: {e}")
    finally:
        if conn:
            conn.close()
        with _gen_lock:
            _gen_state["running"] = False
            _gen_state["current_asset"] = None


@remediation_bp.route("/generate/all", methods=["POST"])
def generate_all():
    """Start at most one local bulk worker after the caller requests generation."""
    with _gen_lock:
        if _gen_state["running"]:
            return jsonify({"success": True, "message": "Already running"})
        _gen_state.update(running=True, total=0, completed=0, errors=[])
    threading.Thread(target=_run_bulk_generation, daemon=True).start()
    return jsonify({"success": True, "message": "Bulk generation started"})


@remediation_bp.route("/generate/status", methods=["GET"])
def generate_status():
    """Return a consistent snapshot of the in-process generation state."""
    with _gen_lock:
        return jsonify(dict(_gen_state))


def _decide(rec_id, new_status):
    """Record an analyst decision only while the recommendation row is locked.

    Approval requires current applicability, unchanged source fingerprints and
    a fresh safety check. This transaction records a decision, never a device
    patch, shutdown or network configuration change."""
    conn = None
    try:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(success=False, message="JSON object required"), 400
        note = body.get("note", "")
        if not isinstance(note, str) or len(note) > 2000:
            return jsonify(success=False, message="Note must be text up to 2000 characters"), 422
        conn = get_db_connection()
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM remediation_recommendations WHERE id=%s FOR UPDATE", (rec_id,)
            )
            row = cur.fetchone()
            if not row:
                return jsonify(success=False, message="Recommendation not found"), 404
            if row["status"] != "PENDING":
                return jsonify(
                    success=False, message="Only pending recommendations can be decided"
                ), 409
            if new_status == "APPROVED":
                if row["gatekeeper_verdict"] == "BLOCK":
                    return jsonify(
                        success=False, message="Blocked recommendations cannot be approved"
                    ), 409
                if row["gatekeeper_verdict"] == "NEEDS_REVIEW" and not note.strip():
                    return jsonify(success=False, message="Review note required"), 422
                cur.execute("SELECT * FROM assets WHERE id=%s", (row["asset_id"],))
                asset = cur.fetchone()
                cur.execute(
                    "SELECT * FROM vulnerabilities WHERE asset_id=%s AND cve_id=%s",
                    (row["asset_id"], row["cve_id"]),
                )
                cve = cur.fetchone()
                if not asset or not cve or cve.get("applicability") != "CONFIRMED":
                    return jsonify(
                        success=False, message="Current applicability evidence is missing"
                    ), 409
                from Remediation.retrieval import fingerprint as evidence_fingerprint

                if (
                    not row.get("evidence_fingerprint")
                    or evidence_fingerprint(
                        cur, asset, cve, policy_gatekeeper.load_active_rules(cur)
                    )
                    != row["evidence_fingerprint"]
                ):
                    return jsonify(
                        success=False,
                        message="Recommendation evidence changed or is historical. Regenerate before approval.",
                    ), 409
                from types import SimpleNamespace

                rec = SimpleNamespace(
                    recommendation=row["recommendation"],
                    requires_maintenance_window=row["requires_maintenance_window"],
                    confidence=row["llm_confidence"],
                )
                verdict = policy_gatekeeper.check(
                    dict(asset),
                    dict(cve),
                    rec,
                    _attack_path_info(cur, asset["device_type"]),
                    policy_gatekeeper.load_active_rules(cur),
                )
                if verdict["verdict"] == "BLOCK":
                    return jsonify(
                        success=False,
                        message="Current safety checks block approval",
                        reasons=verdict["reasons"],
                    ), 409
                if verdict["verdict"] == "NEEDS_REVIEW" and not note.strip():
                    return jsonify(
                        success=False, message="Current checks require a review note"
                    ), 422
            cur.execute(
                "UPDATE remediation_recommendations SET status=%s,decision_note=%s,decided_at=NOW(),updated_at=NOW() WHERE id=%s",
                (new_status, note, rec_id),
            )
            cur.execute(
                "INSERT INTO remediation_decision_audit(recommendation_id,previous_status,new_status,decision_note,gatekeeper_verdict) VALUES (%s,%s,%s,%s,%s)",
                (rec_id, row["status"], new_status, note, row["gatekeeper_verdict"]),
            )
        conn.commit()
        return jsonify(
            success=True, message=f"Marked {new_status}; no device configuration changed"
        )
    except psycopg2.Error:
        if conn:
            conn.rollback()
        return jsonify(success=False, message="Decision database unavailable"), 503
    finally:
        if conn:
            conn.close()


@remediation_bp.route("/<int:rec_id>/approve", methods=["POST"])
def approve(rec_id):
    """Request approval through the shared freshness and safety decision gate."""
    return _decide(rec_id, "APPROVED")


@remediation_bp.route("/<int:rec_id>/reject", methods=["POST"])
def reject(rec_id):
    """Record rejection without changing device configuration."""
    return _decide(rec_id, "REJECTED")


@remediation_bp.route("/<int:rec_id>/defer", methods=["POST"])
def defer(rec_id):
    """Record deferral while retaining the review history."""
    return _decide(rec_id, "DEFERRED")


@remediation_bp.route("/audit/<int:rec_id>", methods=["GET"])
def audit(rec_id):
    """Return recorded gatekeeper evaluations for one recommendation."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(
            """
            SELECT * FROM remediation_gatekeeper_audit
            WHERE recommendation_id = %s ORDER BY evaluated_at DESC;
        """,
            (rec_id,),
        )
        rows = []
        for row in cur.fetchall():
            d = dict(row)
            if d.get("evaluated_at"):
                d["evaluated_at"] = d["evaluated_at"].strftime("%Y-%m-%d %H:%M:%S")
            rows.append(d)
        conn.close()
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def register_remediation_api(app):
    """Attach the remediation blueprint to the host Flask application."""
    app.register_blueprint(remediation_bp)
    print("✓ Remediation advisor API registered at /api/remediation/")
