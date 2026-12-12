"""Analyst attestations and source records survive scans without hiding changes."""

import hashlib
import json
from datetime import date, datetime, timezone


def plant_today():
    """Use the configured plant timezone when interpreting patch-age evidence."""
    import os
    from zoneinfo import ZoneInfo

    return datetime.now(ZoneInfo(os.getenv("CAVE_OT_PLANT_TIMEZONE", "Asia/Karachi"))).date()


SQL = """
ALTER TABLE assets ADD COLUMN IF NOT EXISTS firmware_verified BOOLEAN DEFAULT FALSE;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS inventory_status TEXT NOT NULL DEFAULT 'PENDING';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS evidence_status TEXT NOT NULL DEFAULT 'UNVERIFIED';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS observed_identity JSONB;
CREATE TABLE IF NOT EXISTS asset_evidence (
 id BIGSERIAL PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 identity_fingerprint TEXT NOT NULL, observed_identity JSONB NOT NULL,
 reviewer TEXT NOT NULL, source TEXT NOT NULL, rationale TEXT NOT NULL,
 patch_date DATE, firmware_eol BOOLEAN, inventory_status TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS asset_evidence_latest ON asset_evidence(asset_id,id DESC);
ALTER TABLE asset_evidence ADD COLUMN IF NOT EXISTS verified_identity JSONB;
ALTER TABLE asset_evidence ADD COLUMN IF NOT EXISTS identity_confirmed BOOLEAN NOT NULL DEFAULT TRUE;
CREATE TABLE IF NOT EXISTS cve_source_records (
 cve_id TEXT PRIMARY KEY, record JSONB NOT NULL, source_url TEXT NOT NULL,
 content_hash TEXT NOT NULL, fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS evidence_assessments (
 id BIGSERIAL PRIMARY KEY, asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
 cve_id TEXT NOT NULL, evidence_id BIGINT REFERENCES asset_evidence(id),
 source_hash TEXT NOT NULL, applicability TEXT NOT NULL, reason TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(asset_id,cve_id,evidence_id,source_hash,applicability)
);
CREATE TABLE IF NOT EXISTS advisory_documents (
 id BIGSERIAL PRIMARY KEY,cve_id TEXT NOT NULL,source_url TEXT NOT NULL,title TEXT NOT NULL,
 content TEXT NOT NULL,reviewer TEXT NOT NULL,content_hash TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(cve_id,content_hash)
);
CREATE TABLE IF NOT EXISTS cve_manual_assessments (
 id BIGSERIAL PRIMARY KEY,asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 cve_id TEXT NOT NULL,evidence_id BIGINT NOT NULL REFERENCES asset_evidence(id),source_hash TEXT NOT NULL,
 disposition TEXT NOT NULL CHECK(disposition IN ('CONFIRMED','NOT_AFFECTED','POTENTIAL')),
 reviewer TEXT NOT NULL,source_url TEXT NOT NULL,rationale TEXT NOT NULL,conditions TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS cve_manual_latest ON cve_manual_assessments(asset_id,cve_id,id DESC);
ALTER TABLE remediation_recommendations ADD COLUMN IF NOT EXISTS evidence_fingerprint TEXT;
ALTER TABLE remediation_recommendations ADD COLUMN IF NOT EXISTS cited_references JSONB;
ALTER TABLE remediation_recommendations ADD COLUMN IF NOT EXISTS grounding_warnings JSONB;
ALTER TABLE remediation_recommendations ADD COLUMN IF NOT EXISTS ssvc_decision_at_generation TEXT;
ALTER TABLE IF EXISTS attack_path_nodes ADD COLUMN IF NOT EXISTS ssvc_decision TEXT;
ALTER TABLE IF EXISTS attack_path_nodes ADD COLUMN IF NOT EXISTS score_basis TEXT;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_observed_at TIMESTAMPTZ;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS evidence_origin_id BIGINT;
"""


def ensure(conn):
    """Apply additive evidence schema changes inside the caller transaction."""
    with conn.cursor() as cur:
        cur.execute(SQL)


def identity_fingerprint(asset):
    """Hash raw observed identity so scans can invalidate outdated attestations."""
    observed = asset.get("observed_identity") or asset
    return hashlib.sha256(
        json.dumps(
            {k: observed.get(k) for k in ("ip", "port", "vendor", "product", "firmware")},
            sort_keys=True,
        ).encode()
    ).hexdigest()


def review_token(asset, evidence_id, source_hash):
    """Bind analyst review to the current identity, attestation and source content."""
    return hashlib.sha256(
        json.dumps([identity_fingerprint(asset), evidence_id, source_hash]).encode()
    ).hexdigest()


def validate_evidence(data):
    """Validate provenance and explicit verification consent before storing an attestation."""
    if not isinstance(data, dict):
        raise ValueError("A JSON object is required")
    result = {}
    for key, minimum, maximum in (
        ("reviewer", 2, 120),
        ("source", 10, 2000),
        ("rationale", 20, 4000),
    ):
        value = data.get(key)
        if not isinstance(value, str) or not minimum <= len(value.strip()) <= maximum:
            raise ValueError(f"{key} must contain {minimum}-{maximum} characters")
        result[key] = value.strip()
    result["identity_confirmed"] = data.get("verify_identity", True)
    if not isinstance(result["identity_confirmed"], bool):
        raise ValueError("Identity verification must be true or false")
    if result["identity_confirmed"] and data.get("acknowledge_identity") is not True:
        raise ValueError("Verify vendor, exact product, and firmware against the cited evidence")
    verified = data.get("verified_identity")
    if verified is not None:
        if not isinstance(verified, dict) or any(
            not isinstance(verified.get(k), str) or not 1 <= len(verified[k].strip()) <= 255
            for k in ("vendor", "product", "firmware")
        ):
            raise ValueError("Provide vendor, product, and firmware text of 1-255 characters")
        verified = {k: verified[k].strip() for k in ("vendor", "product", "firmware")}
    result["verified_identity"] = verified
    token = data.get("identity_fingerprint")
    if not isinstance(token, str) or len(token) != 64:
        raise ValueError("Load the current asset evidence before saving")
    result["identity_fingerprint"] = token
    result["inventory_status"] = data.get("inventory_status", "PENDING")
    if result["inventory_status"] not in ("APPROVED", "PENDING", "UNAUTHORIZED"):
        raise ValueError("Invalid inventory status")
    patch = data.get("patch_date") or None
    if patch:
        try:
            patch = date.fromisoformat(patch)
        except (ValueError, TypeError):
            raise ValueError("Patch date must be YYYY-MM-DD") from None
        if patch > plant_today():
            raise ValueError("Patch date cannot be in the future")
    result["patch_date"] = patch
    lifecycle = data.get("firmware_eol")
    if lifecycle is not None and not isinstance(lifecycle, bool):
        raise ValueError("Lifecycle must be true, false, or unknown")
    result["firmware_eol"] = lifecycle
    return result


class EvidenceChanged(ValueError):
    """Signal a stale review token so the API can request a fresh analyst review."""

    pass


TESTBED_SOURCE = "configured_testbed_inventory"


def apply_all(conn, asset_id=None):
    """Called after raw scan upserts, before policy evaluation, in the same transaction."""
    import psycopg2.extras

    from risk_scoring.contextual_risk import score_details
    from vulnerability_matching.cve_applicability import evaluate
    from Remediation.source_records import is_current

    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(
            "SELECT * FROM assets"
            + (" WHERE id=%s" if asset_id else "")
            + " ORDER BY id FOR UPDATE",
            (asset_id,) if asset_id else (),
        )
        assets = [dict(a) for a in cur.fetchall()]
        for asset in assets:
            aid = asset["id"]
            cur.execute(
                "SELECT * FROM asset_evidence WHERE asset_id=%s ORDER BY id DESC LIMIT 1", (aid,)
            )
            attestation = cur.fetchone()
            valid = bool(
                attestation and attestation["identity_fingerprint"] == identity_fingerprint(asset)
            )
            verified = valid and attestation.get("identity_confirmed", True)
            # Simulated testbed: vendor/product/firmware are set by the plant
            # configuration (smart_discover.CONPOT_CONFIG), so they are the
            # ground-truth identity unless an analyst attestation says otherwise.
            testbed = not attestation and asset.get("identity_source") == TESTBED_SOURCE
            identity_known = verified or testbed
            inventory = attestation["inventory_status"] if valid else "PENDING"
            evidence_status = (
                "VERIFIED"
                if verified
                else "TESTBED_CONFIGURED"
                if testbed
                else "INVENTORY_REVIEWED"
                if valid
                else "STALE"
                if attestation
                else "UNVERIFIED"
            )
            raw_identity = asset.get("observed_identity") or {
                k: asset.get(k) for k in ("ip", "port", "vendor", "product", "firmware")
            }
            effective = attestation.get("verified_identity") if verified else raw_identity
            effective = effective or {k: asset.get(k) for k in ("vendor", "product", "firmware")}
            asset.update({k: effective.get(k) for k in ("vendor", "product", "firmware")})
            patch_age = (
                (plant_today() - attestation["patch_date"]).days
                if valid and attestation["patch_date"]
                else None
            )
            lifecycle = attestation["firmware_eol"] if valid else None
            # Preserve independently observed lifecycle/patch evidence for assets
            # that have never had an analyst attestation.
            if not attestation:
                patch_age, lifecycle = asset.get("days_since_patch"), asset.get("firmware_eol")
            cur.execute(
                """UPDATE assets SET identity_verified=%s,firmware_verified=%s,
                evidence_status=%s,inventory_status=%s,days_since_patch=%s,firmware_eol=%s,
                vendor=%s,product=%s,firmware=%s WHERE id=%s""",
                (
                    identity_known,
                    identity_known,
                    evidence_status,
                    inventory,
                    patch_age,
                    lifecycle,
                    asset["vendor"],
                    asset["product"],
                    asset["firmware"],
                    aid,
                ),
            )
            signature = "Inventory: " + (
                "Unauthorized asset" if inventory == "UNAUTHORIZED" else "Asset approval required"
            )
            cur.execute(
                "DELETE FROM alerts WHERE asset_id=%s AND alert_category='INVENTORY' AND (alert_signature<>%s OR %s='APPROVED')",
                (aid, signature, inventory),
            )
            if inventory != "APPROVED":
                cur.execute(
                    """INSERT INTO alerts(asset_id,alert_signature,alert_category,severity,alert_count,is_active_attack)
                    VALUES(%s,%s,'INVENTORY',2,1,FALSE) ON CONFLICT(asset_id,alert_signature)
                    DO UPDATE SET alert_count=1,is_active_attack=FALSE""",
                    (aid, signature),
                )
            asset.update(identity_verified=identity_known, firmware_verified=identity_known)
            # Findings created for a corrected identity survive raw scans only
            # while the attestation remains valid. No text match alone confirms.
            cur.execute(
                "DELETE FROM vulnerabilities WHERE asset_id=%s AND evidence_origin_id IS NOT NULL AND (evidence_origin_id<>%s OR NOT %s)",
                (aid, attestation["id"] if attestation else -1, verified),
            )
            if verified:
                cur.execute("SELECT * FROM cve_source_records")
                for candidate in cur.fetchall():
                    state, reason = evaluate(asset, candidate["record"])
                    if state == "UNKNOWN":
                        continue
                    record = candidate["record"]
                    details = score_details(
                        {
                            "cve_id": record["cve_id"],
                            "cvss": record["cvss"],
                            "cvss_vector": record.get("cvss_vector"),
                        },
                        asset["criticality"],
                        {},
                    )
                    cur.execute(
                        """INSERT INTO vulnerabilities(asset_id,cve_id,cvss,risk_score,risk_tier,applicability,evidence_origin_id)
                        VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(asset_id,cve_id) DO NOTHING""",
                        (
                            aid,
                            record["cve_id"],
                            record["cvss"],
                            details["risk_score"],
                            details["risk_tier"],
                            "POTENTIAL",
                            attestation["id"],
                        ),
                    )
            cur.execute("SELECT * FROM vulnerabilities WHERE asset_id=%s", (aid,))
            findings = [dict(v) for v in cur.fetchall()]
            for finding in findings:
                cur.execute(
                    "SELECT * FROM cve_source_records WHERE cve_id=%s", (finding["cve_id"],)
                )
                source = cur.fetchone()
                if source:
                    record = source["record"]
                    state, reason = evaluate(asset, record)
                    if not is_current(source):
                        state, reason = (
                            "POTENTIAL",
                            "Source evidence expired; refresh NVD before confirmation.",
                        )
                    # Keep a potential candidate visible when the richer record
                    # cannot establish applicability. Never convert it to safe.
                    if state == "UNKNOWN":
                        state = "POTENTIAL"
                    cur.execute(
                        "SELECT * FROM cve_manual_assessments WHERE asset_id=%s AND cve_id=%s ORDER BY id DESC LIMIT 1",
                        (aid, finding["cve_id"]),
                    )
                    manual = cur.fetchone()
                    if (
                        verified
                        and manual
                        and manual["evidence_id"] == attestation["id"]
                        and manual["source_hash"] == source["content_hash"]
                        and is_current(source)
                    ):
                        state = manual["disposition"]
                        reason = f"Analyst-reviewed applicability by {manual['reviewer']}: {manual['rationale']} Conditions: {manual['conditions']} Evidence: {manual['source_url']}."
                    reason += " Source: " + source["source_url"]
                    if verified:
                        reason += f" Analyst evidence #{attestation['id']}."
                    original = finding.get("risk_evidence") or {}
                    contributions = original.get("contributions") or {}
                    from risk_scoring.risk_policy import ALERT_WINDOW_SECONDS

                    observed_at = finding.get("risk_observed_at")
                    fresh = (
                        observed_at is not None
                        and 0
                        <= (datetime.now(timezone.utc) - observed_at).total_seconds()
                        <= ALERT_WINDOW_SECONDS
                    )
                    # Preserve already-windowed engine contributions; never use
                    # historical alert totals to reconstruct a risk bonus.
                    ids_points = (
                        max(0, min(float(contributions.get("ids", 0)), 1.5)) if fresh else 0
                    )
                    anomaly = (
                        max(0, min(float(contributions.get("confirmed_anomaly", 0)), 1))
                        if fresh
                        else 0
                    )
                    details = score_details(
                        {
                            **finding,
                            "cvss": record["cvss"],
                            "cvss_vector": record.get("cvss_vector"),
                        },
                        asset["criticality"],
                        {},
                        weighted_alert_count=ids_points / 1.5 * 30,
                        anomaly_score=anomaly,
                    )
                    cur.execute(
                        """UPDATE vulnerabilities SET applicability=%s,applicability_evidence=%s,
                        cvss=%s,risk_score=%s,risk_tier=%s,priority_total=%s,score_version=%s,
                        c_impact=%s,i_impact=%s,a_impact=%s,risk_evidence=%s::jsonb,updated_at=NOW()
                        WHERE id=%s""",
                        (
                            state,
                            reason,
                            record["cvss"],
                            details["risk_score"],
                            details["risk_tier"],
                            details["priority_total"],
                            details["score_version"],
                            details["c_impact"],
                            details["i_impact"],
                            details["a_impact"],
                            json.dumps(
                                {
                                    **details,
                                    "source_hash": source["content_hash"],
                                    "source_url": source["source_url"],
                                }
                            ),
                            finding["id"],
                        ),
                    )
                    if verified:
                        cur.execute(
                            """INSERT INTO evidence_assessments(asset_id,cve_id,evidence_id,source_hash,applicability,reason)
                            VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                            (
                                aid,
                                finding["cve_id"],
                                attestation["id"],
                                source["content_hash"],
                                state,
                                reason,
                            ),
                        )
                elif attestation and not valid:
                    cur.execute(
                        "UPDATE vulnerabilities SET applicability='POTENTIAL',applicability_evidence='Analyst evidence is stale; identity or firmware changed' WHERE id=%s",
                        (finding["id"],),
                    )
        # Attack-graph node scores follow the CISA standards assessment, the same
        # one the Vulnerabilities page shows: the device's first finding in CISA
        # order, scored by its CVSS v3.1 Environmental severity (FIPS 199
        # requirements). graph_projection.refresh() then reruns the unchanged
        # Dijkstra search with weight 1 / max(score, 0.01).
        from risk_scoring.standards_findings import STANDARDS_BASIS, load_findings

        findings = load_findings(conn)
        for device in {asset.get("device_type") for asset in assets}:
            mine = [f for f in findings if f["device_type"] == device]
            if mine:
                top = mine[0]  # rated findings come first, in CISA order
                result = top["standards"]
                rated = result.get("decision") is not None
                cur.execute(
                    """UPDATE attack_path_nodes SET risk_score=%s,
                    top_cve_desc=CASE WHEN top_cve_id IS DISTINCT FROM %s THEN NULL ELSE top_cve_desc END,
                    top_cve_id=%s,top_cve_tier=NULL,top_cve_cvss=%s,ssvc_decision=%s,score_basis=%s
                    WHERE device_name=%s""",
                    (
                        result["severity"] if rated else float(top["cvss"] or 0),
                        top["cve_id"],
                        top["cve_id"],
                        top["cvss"],
                        result.get("decision"),
                        STANDARDS_BASIS if rated else "No standards rating for this device: reported CVSS",
                        device,
                    ),
                )
            else:
                cur.execute(
                    """UPDATE attack_path_nodes SET risk_score=0,top_cve_id=NULL,top_cve_tier=NULL,
                    top_cve_cvss=NULL,ssvc_decision=NULL,score_basis=NULL WHERE device_name=%s""",
                    (device,),
                )
    from Database.graph_projection import refresh

    refresh(conn)


def save(conn, asset_id, data):
    """Lock the asset, reject stale identity and append evidence before reassessment."""
    import psycopg2.extras

    value = validate_evidence(data)
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM assets WHERE id=%s FOR UPDATE", (asset_id,))
        asset = cur.fetchone()
        if not asset:
            raise LookupError("Asset not found")
        from vulnerability_matching.cve_applicability import known

        verified_identity = value["verified_identity"] or {
            k: asset.get(k) for k in ("vendor", "product", "firmware")
        }
        if value["identity_confirmed"] and not all(
            known(verified_identity.get(k)) for k in ("vendor", "product", "firmware")
        ):
            raise ValueError("Resolve the asset vendor, product, and firmware before attestation")
        if value["identity_fingerprint"] != identity_fingerprint(asset):
            raise EvidenceChanged("Observed identity changed. Reload and review the asset.")
        if value["verified_identity"] and not asset.get("observed_identity"):
            cur.execute(
                "UPDATE assets SET observed_identity=%s::jsonb WHERE id=%s",
                (
                    json.dumps(
                        {k: asset.get(k) for k in ("ip", "port", "vendor", "product", "firmware")}
                    ),
                    asset_id,
                ),
            )
        cur.execute(
            """INSERT INTO asset_evidence(asset_id,identity_fingerprint,observed_identity,
            reviewer,source,rationale,patch_date,firmware_eol,inventory_status,verified_identity,identity_confirmed)
            VALUES(%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s::jsonb,%s) RETURNING id""",
            (
                asset_id,
                value["identity_fingerprint"],
                json.dumps(dict(asset), default=str),
                value["reviewer"],
                value["source"],
                value["rationale"],
                value["patch_date"],
                value["firmware_eol"],
                value["inventory_status"],
                json.dumps(verified_identity),
                value["identity_confirmed"],
            ),
        )
        evidence_id = cur.fetchone()["id"]
    apply_all(conn, asset_id)
    from policy_service import run_checks

    run_checks(conn, asset_id)
    return evidence_id


def save_applicability(conn, asset_id, cve_id, data):
    """Record a qualified analyst's explicit assessment, not a scanner inference."""
    import psycopg2.extras

    from Remediation.source_records import is_current

    if not isinstance(data, dict):
        raise ValueError("A JSON object is required")
    if data.get("acknowledge_conditions") is not True:
        raise ValueError("Review all product, firmware, component, and configuration conditions")
    for field, minimum, maximum in (
        ("reviewer", 2, 120),
        ("rationale", 20, 4000),
        ("conditions", 40, 6000),
    ):
        if (
            not isinstance(data.get(field), str)
            or not minimum <= len(data[field].strip()) <= maximum
        ):
            raise ValueError(f"{field} must contain {minimum}-{maximum} characters")
    if data.get("disposition") not in ("CONFIRMED", "NOT_AFFECTED", "POTENTIAL"):
        raise ValueError("Choose a supported applicability disposition")
    apply_all(conn, asset_id)
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM assets WHERE id=%s FOR UPDATE", (asset_id,))
        asset = cur.fetchone()
        if not asset:
            raise LookupError("Asset not found")
        if not asset["identity_verified"] or not asset["firmware_verified"]:
            raise ValueError("Verify the current asset identity and firmware first")
        cur.execute(
            "SELECT id FROM vulnerabilities WHERE asset_id=%s AND cve_id=%s", (asset_id, cve_id)
        )
        if not cur.fetchone():
            raise LookupError("Finding not found")
        cur.execute("SELECT * FROM cve_source_records WHERE cve_id=%s", (cve_id,))
        source = cur.fetchone()
        if not source or not is_current(source):
            raise ValueError("Retrieve current NVD evidence first")
        cur.execute(
            "SELECT id FROM asset_evidence WHERE asset_id=%s ORDER BY id DESC LIMIT 1", (asset_id,)
        )
        eid = cur.fetchone()["id"]
        if data.get("review_token") != review_token(asset, eid, source["content_hash"]):
            raise EvidenceChanged("Evidence changed. Reload before recording applicability.")
        allowed = {
            source["source_url"],
            *(r["url"] for r in source["record"].get("references", [])),
        }
        if data.get("source_url") not in allowed:
            raise ValueError("Cite a source from the current retrieved record")
        cur.execute(
            """INSERT INTO cve_manual_assessments(asset_id,cve_id,evidence_id,source_hash,disposition,reviewer,source_url,rationale,conditions)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (
                asset_id,
                cve_id,
                eid,
                source["content_hash"],
                data["disposition"],
                data["reviewer"].strip(),
                data["source_url"],
                data["rationale"].strip(),
                data["conditions"].strip(),
            ),
        )
        review_id = cur.fetchone()["id"]
    apply_all(conn, asset_id)
    from policy_service import run_checks

    run_checks(conn, asset_id)
    return review_id
