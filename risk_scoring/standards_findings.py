"""Read findings from PostgreSQL with the standards assessment attached.

One place that turns database rows into the inputs standards_priority.assess_finding
needs (NVD CVSS vector and reference tags from cve_source_records, live IDS
indicator from risk_evidence, confirmed anomaly from assets), so the Dashboard,
Vulnerabilities, Remediation and Attack Paths views all show the same decision.
"""

import psycopg2.extras

from risk_scoring.ssvc import DECISIONS
from risk_scoring.standards_priority import (
    assess_finding,
    current_profile,
    priority_key,
    sort_rows,
)

STANDARDS_BASIS = "CISA SSVC decision; CVSS v3.1 Environmental with FIPS 199 requirements"

FINDINGS_SQL = """
    SELECT v.id, v.cve_id, v.cvss, v.epss, v.kev, v.applicability, v.risk_evidence,
           a.id AS asset_id, a.ip, a.port, a.vendor, a.product, a.device_type, a.zone,
           a.is_anomalous,
           {source_columns}
    FROM vulnerabilities v
    JOIN assets a ON a.id = v.asset_id
    {source_join}
    WHERE v.applicability IN ('CONFIRMED','POTENTIAL')
"""


def attach_standards(row, profile=None):
    """Set row["standards"] from the row's own fields; return the row."""
    evidence = row.get("risk_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    row["ids_contribution"] = (evidence.get("contributions") or {}).get("ids", 0)
    try:
        row["standards"] = assess_finding(row, profile)
    except ValueError as exc:
        row["standards"] = {"decision": None, "status": "INVALID_INPUT", "message": str(exc)}
    row.pop("nvd_references", None)
    row.pop("ids_contribution", None)
    return row


def load_findings(conn):
    """All CONFIRMED/POTENTIAL findings, each with "standards", in standards order."""
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('cve_source_records') IS NOT NULL")
        has_sources = cur.fetchone()[0]
    sql = FINDINGS_SQL.format(
        source_columns=(
            "s.record->>'cvss_vector' AS cvss_vector, s.record->'references' AS nvd_references"
            if has_sources
            else "NULL AS cvss_vector, NULL AS nvd_references"
        ),
        source_join="LEFT JOIN cve_source_records s ON s.cve_id = v.cve_id" if has_sources else "",
    )
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql)
        rows = [dict(r) for r in cur.fetchall()]
    profile = current_profile()
    return sort_rows([attach_standards(row, profile) for row in rows])


def decision_counts(rows):
    """{"Act": n, "Attend": n, "Track*": n, "Track": n, "needs_rating": n}."""
    counts = dict.fromkeys(reversed(DECISIONS), 0)  # Act first
    counts["needs_rating"] = 0
    for row in rows:
        decision = row["standards"].get("decision")
        counts[decision if decision in counts else "needs_rating"] += 1
    return counts


def top_by_device(rows):
    """{device_type: highest-priority assessed finding} (rows already sorted)."""
    top = {}
    for row in rows:
        if row["standards"].get("decision") and row["device_type"] not in top:
            top[row["device_type"]] = row
    return top


__all__ = ["STANDARDS_BASIS", "attach_standards", "decision_counts", "load_findings", "priority_key", "top_by_device"]
