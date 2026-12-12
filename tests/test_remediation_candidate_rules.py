"""Remediation candidates: only CISA SSVC Act/Attend findings (old risk-tier rule removed)."""

import psycopg2.extras
import pytest

from Remediation.source_records import store

ADVISORY = [{"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]}]


def add(conn, device, port, cve, vector, tier, score):
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO assets(ip,port,service,device_type,zone,vendor,product,criticality,encrypted,"
            "days_since_patch,firmware_eol,cve_assessment_complete,status) VALUES "
            "('192.0.2.1',%s,'Modbus',%s,'OT','Example','Example PLC',.9,FALSE,1,FALSE,TRUE,'ACTIVE') RETURNING id",
            (port, device),
        )
        aid = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO vulnerabilities(asset_id,cve_id,cvss,epss,kev,risk_score,risk_tier,applicability) "
            "VALUES(%s,%s,%s,0.01,FALSE,%s,%s,'CONFIRMED')",
            (aid, cve, score, score, tier),
        )
    store(conn, {"cve_id": cve, "cvss": score, "description": "Synthetic fixture.", "cvss_vector": vector,
                 "references": ADVISORY})
    return aid


@pytest.fixture
def findings(database):
    # Crash-only bug on the dosing PLC: old tier MEDIUM, CISA Attend (essential, irreversible).
    add(database, "Dosing_Pump_PLC", 1001, "CVE-2099-0001",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "MEDIUM", 5.9)
    # Full-takeover bug on ventilation: old tier CRITICAL, CISA Track (minimal mission/well-being).
    add(database, "Ventilation_Controller", 1002, "CVE-2099-0002",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL", 9.1)
    # Device with no standards rating: kept under the new rule, marked NEEDS_RATING.
    add(database, "Unrated_Device", 1003, "CVE-2099-0003",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "LOW", 3.0)
    database.commit()
    return database


def candidates(conn):
    from remediation_api import _current_candidates

    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        return {c["cve_id"]: c for c in _current_candidates(cur)}


def test_candidates_are_act_attend_and_unrated_only(findings):
    rows = candidates(findings)
    # The CRITICAL-tier ventilation bug is CISA Track, so it is not a candidate.
    assert set(rows) == {"CVE-2099-0001", "CVE-2099-0003"}
    assert rows["CVE-2099-0001"]["standards"]["decision"] == "Attend"
    assert rows["CVE-2099-0003"]["standards"]["status"] == "NEEDS_RATING"
    assert list(rows)[0] == "CVE-2099-0001"  # rated decisions before unrated devices


def test_api_has_no_old_rule(findings, monkeypatch):
    import app
    import remediation_api

    class Proxy:
        def __getattr__(self, name):
            return getattr(findings, name)

        def close(self):
            pass

    monkeypatch.setattr(remediation_api, "get_db_connection", lambda: Proxy())
    client = app.app.test_client()
    default = client.get("/api/remediation/candidates").json
    assert {c["cve_id"] for c in default} == {"CVE-2099-0001", "CVE-2099-0003"}
    # A leftover ?rule=risk is ignored: there is only one rule now.
    legacy = client.get("/api/remediation/candidates?rule=risk").json
    assert {c["cve_id"] for c in legacy} == {"CVE-2099-0001", "CVE-2099-0003"}
    assert not hasattr(remediation_api, "CANDIDATE_RULES")
