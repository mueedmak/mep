"""Regression coverage for evidence database."""

import json

import pytest

from Database.evidence_store import EvidenceChanged, apply_all, identity_fingerprint, save
from Remediation.source_records import store
from tests.test_policy_database_flow import asset


def source():
    return {
        "cve_id": "CVE-2020-1234",
        "cvss": 8,
        "description": "Synthetic fixture: a service flaw in the S7-300.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cpe_matches": [
            {
                "vulnerable": True,
                "vendor": "Siemens",
                "product": "S7-300",
                "version": "*",
                "simple_configuration": True,
                "versionStartIncluding": "3.0",
                "versionEndExcluding": "3.3",
            }
        ],
        "references": [{"url": "https://example.com/vendor/advisory"}],
    }


def prepare(conn):
    import psycopg2.extras

    aid = asset(conn)
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("UPDATE assets SET firmware='3.2' WHERE id=%s RETURNING *", (aid,))
        a = dict(cur.fetchone())
        cur.execute(
            "INSERT INTO vulnerabilities(asset_id,cve_id,cvss,risk_score,risk_tier,applicability) VALUES(%s,'CVE-2020-1234',8,8,'HIGH','POTENTIAL')",
            (aid,),
        )
    store(conn, source())
    return aid, a


def attestation(a):
    return {
        "identity_fingerprint": identity_fingerprint(a),
        "reviewer": "Test analyst",
        "source": "Synthetic isolated inventory evidence",
        "rationale": "Reviewed fixture model and firmware constraints.",
        "inventory_status": "APPROVED",
        "acknowledge_identity": True,
        "patch_date": "2026-01-01",
        "firmware_eol": False,
    }


def test_verified_evidence_survives_scan_and_invalidates_on_change(database):
    aid, a = prepare(database)
    save(database, aid, attestation(a))
    with database.cursor() as cur:
        cur.execute("SELECT applicability FROM vulnerabilities WHERE asset_id=%s", (aid,))
        assert cur.fetchone()[0] == "CONFIRMED"
        cur.execute(
            "UPDATE assets SET identity_verified=FALSE,firmware_verified=FALSE,days_since_patch=NULL WHERE id=%s",
            (aid,),
        )
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute(
            "SELECT identity_verified,firmware_verified,inventory_status FROM assets WHERE id=%s",
            (aid,),
        )
        assert cur.fetchone() == (True, True, "APPROVED")
        cur.execute("UPDATE assets SET firmware='3.3' WHERE id=%s", (aid,))
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute(
            "SELECT identity_verified,evidence_status,inventory_status FROM assets WHERE id=%s",
            (aid,),
        )
        assert cur.fetchone() == (False, "STALE", "PENDING")
        cur.execute("SELECT applicability FROM vulnerabilities WHERE asset_id=%s", (aid,))
        assert cur.fetchone()[0] == "POTENTIAL"
        cur.execute(
            "SELECT COUNT(*) FROM alerts WHERE asset_id=%s AND alert_category='INVENTORY'", (aid,)
        )
        assert cur.fetchone()[0] == 1
    with pytest.raises(EvidenceChanged):
        save(database, aid, attestation(a))


def test_source_change_requires_new_remediation(database, monkeypatch):
    import app
    import remediation_advisor
    import remediation_api

    aid, a = prepare(database)
    save(database, aid, attestation(a))
    database.commit()

    class Proxy:
        def __getattr__(self, name):
            return getattr(database, name)

        def close(self):
            pass

    monkeypatch.setattr(remediation_api, "get_db_connection", lambda: Proxy())
    output = remediation_advisor.RemediationOutput(
        recommendation="Review the vendor advisory and plan a tested update with segmentation.",
        rationale="Grounded fixture test.",
        ot_safety_note="Retain rollback and process owner approval.",
        requires_maintenance_window=True,
        confidence=0.9,
    )
    monkeypatch.setattr(
        remediation_advisor,
        "generate_remediation",
        lambda *args, **kw: (output, args[1]["retrieved_evidence"], "test-model"),
    )
    client = app.app.test_client()
    r = client.post("/api/remediation/generate", json={"asset_id": aid, "cve_id": "CVE-2020-1234"})
    assert r.status_code == 200, r.json
    rid = r.json["recommendation"]["id"]
    record = source()
    record["description"] = "Updated synthetic evidence changes the support for the recommendation."
    store(database, record)
    database.commit()
    r = client.post(
        f"/api/remediation/{rid}/approve", json={"note": "Reviewed the original recommendation."}
    )
    assert r.status_code == 409 and "changed" in r.json["message"]
    listed = client.get("/api/remediation/?show_blocked=1")
    assert listed.status_code == 200 and listed.json[0]["evidence_stale"] is True
    candidates = client.get("/api/remediation/candidates")
    assert candidates.status_code == 200 and any(
        c["cve_id"] == "CVE-2020-1234" for c in candidates.json
    )


def test_corrected_unknown_identity_survives_raw_scan(database):
    import psycopg2.extras
    from sync_db import upsert_asset

    raw = {
        "ip": "192.0.2.20",
        "port": 502,
        "vendor": "Unknown",
        "product": "Unknown",
        "firmware": "Unknown",
        "criticality": 0.9,
        "zone": "OT",
        "device_type": "Unknown",
        "service": "Modbus",
    }
    with database.cursor() as cur:
        aid = upsert_asset(cur, raw)
    store(database, source())
    with database.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM assets WHERE id=%s", (aid,))
        a = dict(cur.fetchone())
    payload = attestation(a)
    payload["verified_identity"] = {"vendor": "Siemens", "product": "S7-300", "firmware": "3.2"}
    save(database, aid, payload)
    with database.cursor() as cur:
        cur.execute("SELECT vendor,firmware,identity_verified FROM assets WHERE id=%s", (aid,))
        assert cur.fetchone() == ("Siemens", "3.2", True)
        upsert_asset(cur, raw)
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute("SELECT vendor,firmware,identity_verified FROM assets WHERE id=%s", (aid,))
        assert cur.fetchone() == ("Siemens", "3.2", True)
        cur.execute("SELECT applicability FROM vulnerabilities WHERE asset_id=%s", (aid,))
        assert cur.fetchone()[0] == "CONFIRMED"
        changed = {**raw, "firmware": "9.0"}
        upsert_asset(cur, changed)
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute("SELECT evidence_status,identity_verified FROM assets WHERE id=%s", (aid,))
        assert cur.fetchone() == ("STALE", False)
        cur.execute("SELECT COUNT(*) FROM vulnerabilities WHERE asset_id=%s", (aid,))
        assert cur.fetchone()[0] == 0


def test_source_expiry_and_old_alerts_do_not_confirm_or_boost(database):
    from datetime import datetime, timedelta, timezone

    aid, a = prepare(database)
    save(database, aid, attestation(a))
    with database.cursor() as cur:
        cur.execute(
            "UPDATE vulnerabilities SET risk_evidence=%s::jsonb,risk_observed_at=%s WHERE asset_id=%s",
            (
                json.dumps({"contributions": {"ids": 1.5, "confirmed_anomaly": 1}}),
                datetime.now(timezone.utc) - timedelta(days=2),
                aid,
            ),
        )
        cur.execute("UPDATE cve_source_records SET fetched_at=NOW()-INTERVAL '31 days'")
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute(
            "SELECT applicability,risk_evidence FROM vulnerabilities WHERE asset_id=%s", (aid,)
        )
        status, evidence = cur.fetchone()
        assert status == "POTENTIAL"
        assert (
            evidence["contributions"]["ids"] == evidence["contributions"]["confirmed_anomaly"] == 0
        )


def test_unknown_inventory_decision_does_not_verify_identity(database):
    aid, a = prepare(database)
    payload = attestation(a)
    payload.update(
        verify_identity=False, acknowledge_identity=False, inventory_status="UNAUTHORIZED"
    )
    save(database, aid, payload)
    with database.cursor() as cur:
        cur.execute(
            "SELECT inventory_status,identity_verified,evidence_status FROM assets WHERE id=%s",
            (aid,),
        )
        assert cur.fetchone() == ("UNAUTHORIZED", False, "INVENTORY_REVIEWED")


def test_explicit_analyst_assessment_requires_current_verified_evidence(database, monkeypatch):
    import app
    import evidence_api

    aid, a = prepare(database)
    record = source()
    record["cpe_matches"][0]["simple_configuration"] = False
    store(database, record)
    database.commit()

    class Proxy:
        def __getattr__(self, name):
            return getattr(database, name)

        def close(self):
            pass

    monkeypatch.setattr(evidence_api, "connect", lambda: Proxy())
    client = app.app.test_client()
    payload = {
        "reviewer": "Qualified test analyst",
        "disposition": "CONFIRMED",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1234",
        "rationale": "Reviewed all synthetic applicability conditions independently.",
        "conditions": "This isolated fixture models the affected product and the analyst has checked every configuration prerequisite.",
        "acknowledge_conditions": True,
        "review_token": "missing",
    }
    url = f"/api/evidence/assets/{aid}/findings/CVE-2020-1234/review"
    assert client.post(url, json=payload).status_code == 422
    save(database, aid, attestation(a))
    database.commit()
    current = client.get(f"/api/evidence/assets/{aid}").json
    assert current["findings"][0]["applicability"] == "POTENTIAL"
    payload["review_token"] = current["findings"][0]["review_token"]
    assert client.post(url, json={**payload, "acknowledge_conditions": False}).status_code == 422
    assert client.post(url, json=payload).status_code == 200
    apply_all(database, aid)
    with database.cursor() as cur:
        cur.execute(
            "SELECT applicability,applicability_evidence FROM vulnerabilities WHERE asset_id=%s",
            (aid,),
        )
        state, reason = cur.fetchone()
        assert state == "CONFIRMED" and "Analyst-reviewed" in reason
    record["description"] = "The source record was revised after the analyst completed review."
    store(database, record)
    apply_all(database, aid)
    database.commit()
    with database.cursor() as cur:
        cur.execute("SELECT applicability FROM vulnerabilities WHERE asset_id=%s", (aid,))
        assert cur.fetchone()[0] == "POTENTIAL"
    assert client.post(url, json=payload).status_code == 409
