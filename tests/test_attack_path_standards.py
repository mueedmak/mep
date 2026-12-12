"""Attack-graph node scores follow the CISA standards assessment (no old risk score)."""

from Database.evidence_store import apply_all
from Remediation.source_records import store
from risk_scoring.standards_findings import STANDARDS_BASIS, load_findings, top_by_device
from tests.test_evidence_database import source
from tests.test_policy_database_flow import asset


def test_node_score_is_cisa_severity_of_top_finding(database):
    aid = asset(database)
    with database.cursor() as cur:
        cur.execute("UPDATE assets SET device_type='Dosing_Pump_PLC' WHERE id=%s", (aid,))
        # Old formula says LOW 1.0; the CISA assessment must not use it.
        cur.execute(
            "INSERT INTO vulnerabilities(asset_id,cve_id,cvss,epss,kev,risk_score,risk_tier,applicability) "
            "VALUES (%s,'CVE-2020-1234',8,.01,FALSE,1.0,'LOW','POTENTIAL')",
            (aid,),
        )
        cur.execute(
            "INSERT INTO attack_path_nodes(device_name,zone,criticality,risk_score,is_attacked,top_cve_tier) "
            "VALUES ('Dosing_Pump_PLC','OT',.9,1.0,0,'LOW')"
        )
    store(database, source())
    apply_all(database)
    database.commit()

    top = top_by_device(load_findings(database))["Dosing_Pump_PLC"]
    with database.cursor() as cur:
        cur.execute(
            "SELECT risk_score,top_cve_id,top_cve_tier,ssvc_decision,score_basis "
            "FROM attack_path_nodes WHERE device_name='Dosing_Pump_PLC'"
        )
        score, cve_id, tier, decision, basis = cur.fetchone()
    assert decision == top["standards"]["decision"] and decision is not None
    assert score == top["standards"]["severity"] and score != 1.0
    assert cve_id == "CVE-2020-1234" and tier is None and basis == STANDARDS_BASIS
