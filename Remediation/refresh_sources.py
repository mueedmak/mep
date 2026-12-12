"""Refresh selected authoritative CVE records without replacing legacy models."""

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Policy_Compliance"))
from common.pipeline_paths import DB_CONFIG
from Remediation.source_records import fetch_nvd, store


def run(limit=10):
    """Download NVD records for up to 'limit' CVEs that have none yet, highest risk first, pausing
    between requests.
    """
    import psycopg2

    with psycopg2.connect(**DB_CONFIG) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT cve_id,MAX(risk_score) AS priority FROM vulnerabilities
                WHERE cve_id NOT IN (SELECT cve_id FROM cve_source_records) GROUP BY cve_id
                ORDER BY priority DESC,cve_id LIMIT %s""",
                (limit,),
            )
            ids = [r[0] for r in cur.fetchall()]
    conn.close()
    results = []
    for i, cve_id in enumerate(ids):
        if i:
            time.sleep(6.2)
        try:
            record = fetch_nvd(cve_id)
            with psycopg2.connect(**DB_CONFIG) as conn:
                store(conn, record)
            conn.close()
            results.append(
                {
                    "cve_id": cve_id,
                    "status": "RETRIEVED",
                    "preserved_cpe_entries": len(json.loads(record["cpe_matches"])),
                    "vector_preserved": bool(record.get("cvss_vector")),
                }
            )
        except Exception as e:
            results.append({"cve_id": cve_id, "status": "FAILED", "error_type": type(e).__name__})
        print(json.dumps(results[-1]), flush=True)
    with psycopg2.connect(**DB_CONFIG) as conn:
        from Database.evidence_store import apply_all
        from Policy_Compliance.policy_service import run_checks

        apply_all(conn)
        run_checks(conn)
    conn.close()
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.limit <= 500:
        parser.error("limit must be between 1 and 500")
    run(args.limit)
