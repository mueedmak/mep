"""Review inventory attestations and refresh authoritative applicability data."""

import psycopg2
import psycopg2.extras
from flask import Blueprint, jsonify, render_template, request, session

from Database.evidence_store import (
    EvidenceChanged,
    apply_all,
    identity_fingerprint,
    review_token,
    save,
    save_applicability,
)
from pipeline_paths import DB_CONFIG
from Remediation.source_records import fetch_nvd, store

bp = Blueprint("evidence", __name__)


def connect():
    """Register the request connection for teardown even after early handler returns."""
    from request_connection import connect as managed_connect

    return managed_connect(DB_CONFIG)


@bp.route("/evidence")
def page():
    """Render analyst evidence review without modifying inventory or findings."""
    return render_template("evidence.html")


@bp.route("/api/evidence/assets/<int:asset_id>", methods=["GET", "POST"])
def asset_evidence(asset_id):
    """Read evidence history or save an attestation against the observed identity token."""
    conn = None
    try:
        conn = connect()
        if request.method == "POST":
            data = request.get_json(silent=True)
            if isinstance(data, dict) and session.get("username"):
                data["reviewer"] = session["username"]
            eid = save(conn, asset_id, data)
            conn.commit()
            return jsonify(success=True, evidence_id=eid)
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM assets WHERE id=%s", (asset_id,))
            asset = cur.fetchone()
            if not asset:
                return jsonify(error="Asset not found"), 404
            cur.execute(
                "SELECT * FROM asset_evidence WHERE asset_id=%s ORDER BY id DESC LIMIT 20",
                (asset_id,),
            )
            history = [dict(r) for r in cur.fetchall()]
            cur.execute(
                """SELECT v.*,s.fetched_at AS source_fetched_at,s.source_url,s.content_hash,
                s.record->'references' AS source_references FROM vulnerabilities v
                LEFT JOIN cve_source_records s ON s.cve_id=v.cve_id WHERE v.asset_id=%s
                ORDER BY COALESCE(v.priority_total,v.risk_score) DESC""",
                (asset_id,),
            )
            findings = [dict(v) for v in cur.fetchall()]
            from Remediation.source_records import is_current

            for finding in findings:
                finding["review_token"] = review_token(
                    asset, history[0]["id"] if history else None, finding.get("content_hash")
                )
                finding["source_current"] = is_current(
                    {"fetched_at": finding.get("source_fetched_at")}
                )
            return jsonify(
                asset=dict(asset),
                identity_fingerprint=identity_fingerprint(asset),
                history=history,
                findings=findings,
            )
    except EvidenceChanged as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 409
    except (ValueError, TypeError) as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 422
    except LookupError as e:
        return jsonify(error=str(e)), 404
    except psycopg2.Error:
        if conn:
            conn.rollback()
        return jsonify(error="Evidence database unavailable"), 503
    finally:
        if conn:
            conn.close()


@bp.route("/api/evidence/assets/<int:asset_id>/findings/<cve_id>/review", methods=["POST"])
def review_applicability(asset_id, cve_id):
    """Save a sourced analyst finding review bound to the current evidence version."""
    conn = None
    try:
        data = request.get_json(silent=True)
        if isinstance(data, dict) and session.get("username"):
            data["reviewer"] = session["username"]
        conn = connect()
        review_id = save_applicability(conn, asset_id, cve_id, data)
        conn.commit()
        return jsonify(success=True, review_id=review_id)
    except EvidenceChanged as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 409
    except (ValueError, TypeError) as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 422
    except LookupError as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 404
    except psycopg2.Error:
        if conn:
            conn.rollback()
        return jsonify(error="Applicability review database unavailable"), 503
    finally:
        if conn:
            conn.close()


@bp.route("/api/evidence/sources/<cve_id>/refresh", methods=["POST"])
def refresh_source(cve_id):
    """Fetch NVD evidence before opening the transaction that reassesses findings."""
    conn = None
    try:
        # Release any request transaction while the remote record is fetched.
        record = fetch_nvd(cve_id)
        conn = connect()
        digest = store(conn, record)
        apply_all(conn)
        from policy_service import run_checks

        run_checks(conn)
        conn.commit()
        return jsonify(success=True, content_hash=digest, record=record)
    except (ValueError, TypeError) as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 422
    except Exception:
        if conn:
            conn.rollback()
        return jsonify(
            error="Source retrieval failed. Existing evidence was preserved; retry later."
        ), 503
    finally:
        if conn:
            conn.close()


@bp.route("/api/evidence/sources/<cve_id>/advisories", methods=["POST"])
def preserve_advisory(cve_id):
    """Preserve analyst-supplied advisory text with provenance and content fingerprint."""
    import hashlib

    conn = None
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("A JSON object is required")
        text, title, url = data.get("text"), data.get("title"), data.get("source_url")
        if not isinstance(text, str) or not 40 <= len(text) <= 16000:
            raise ValueError("Preserve an advisory passage of 40-16000 characters")
        if not isinstance(title, str) or not 5 <= len(title) <= 200:
            raise ValueError("Provide an advisory title of 5-200 characters")
        conn = connect()
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT record FROM cve_source_records WHERE cve_id=%s", (cve_id,))
            source = cur.fetchone()
            if not source or url not in {r["url"] for r in source["record"].get("references", [])}:
                raise ValueError("Choose a reference URL from the retrieved NVD record")
            reviewer = session.get("username") or data.get("reviewer")
            if not isinstance(reviewer, str) or not 2 <= len(reviewer) <= 120:
                raise ValueError("A reviewer is required")
            digest = hashlib.sha256((url + "\n" + text).encode()).hexdigest()
            cur.execute(
                """INSERT INTO advisory_documents(cve_id,source_url,title,content,reviewer,content_hash)
                VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                (cve_id, url, title, text, reviewer, digest),
            )
        conn.commit()
        return jsonify(success=True, content_hash=digest)
    except ValueError as e:
        if conn:
            conn.rollback()
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        if conn:
            conn.rollback()
        return jsonify(error="Advisory database unavailable"), 503
    finally:
        if conn:
            conn.close()
