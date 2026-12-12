"""Read live database integrity and observe fresh scans; roll back a temporary write probe."""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common.pipeline_paths import DB_CONFIG, RUNTIME_FOLDER
from common.snapshot_io import atomic_json, load_cycle


def verify(seconds=120):
    import psycopg2
    import requests

    result = {"checked_at": datetime.now(timezone.utc).isoformat(), "checks": {}}
    with psycopg2.connect(**DB_CONFIG) as conn:
        with conn.cursor() as cur:
            cur.execute("CREATE TEMP TABLE caveot_write_probe (value INTEGER)")
            cur.execute("INSERT INTO caveot_write_probe VALUES (1)")
            cur.execute("UPDATE caveot_write_probe SET value=2")
            cur.execute("SELECT value FROM caveot_write_probe")
            result["checks"]["transactional_write_read"] = cur.fetchone()[0] == 2
            conn.rollback()
            cur.execute("SELECT to_regclass('pg_temp.caveot_write_probe') IS NULL")
            result["checks"]["write_probe_rolled_back"] = cur.fetchone()[0]
            for name, query in {
                "orphan_vulnerabilities": "SELECT COUNT(*) FROM vulnerabilities v LEFT JOIN assets a ON a.id=v.asset_id WHERE a.id IS NULL",
                "orphan_alerts": "SELECT COUNT(*) FROM alerts v LEFT JOIN assets a ON a.id=v.asset_id WHERE a.id IS NULL",
                "orphan_policies": "SELECT COUNT(*) FROM policy_compliance v LEFT JOIN assets a ON a.id=v.asset_id WHERE a.id IS NULL",
                "orphan_violations": "SELECT COUNT(*) FROM policy_violations v LEFT JOIN policy_compliance a ON a.id=v.compliance_id WHERE a.id IS NULL",
                "duplicate_assets": "SELECT COUNT(*) FROM (SELECT ip,port FROM assets GROUP BY ip,port HAVING COUNT(*)>1) d",
                "duplicate_findings": "SELECT COUNT(*) FROM (SELECT asset_id,cve_id FROM vulnerabilities GROUP BY asset_id,cve_id HAVING COUNT(*)>1) d",
                "invalid_scores": "SELECT COUNT(*) FROM vulnerabilities WHERE cvss NOT BETWEEN 0 AND 10 OR epss NOT BETWEEN 0 AND 1 OR risk_score NOT BETWEEN 0 AND 10",
                "unvalidated_foreign_keys": "SELECT COUNT(*) FROM pg_constraint WHERE connamespace=current_schema()::regnamespace AND contype='f' AND NOT convalidated",
            }.items():
                cur.execute(query)
                result[name] = cur.fetchone()[0]
                result["checks"][name] = result[name] == 0
            for table in (
                "assets",
                "vulnerabilities",
                "policy_compliance",
                "asset_evidence",
                "cve_source_records",
                "remediation_recommendations",
            ):
                cur.execute("SELECT COUNT(*) FROM " + table)
                result.setdefault("row_counts", {})[table] = cur.fetchone()[0]
    conn.close()
    endpoints = [
        "/api/summary",
        "/api/assets",
        "/api/alerts",
        "/api/policy/assets",
        "/api/attack_paths",
        "/api/remediation/",
        "/api/remediation/candidates",
    ]
    result["api_statuses"] = {
        path: requests.get("http://127.0.0.1:5000" + path, timeout=20).status_code
        for path in endpoints
    }
    result["checks"]["dashboard_database_apis"] = all(
        code == 200 for code in result["api_statuses"].values()
    )
    observed = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        manifest, payload = load_cycle(RUNTIME_FOLDER)
        with psycopg2.connect(**DB_CONFIG) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(last_seen) FROM assets")
                last_seen = cur.fetchone()[0]
                cur.execute("SELECT MAX(updated_at) FROM vulnerabilities")
                updated = cur.fetchone()[0]
        conn.close()
        event = {
            "cycle_id": manifest["cycle_id"],
            "generated_at": manifest["generated_at"],
            "last_seen": last_seen.isoformat() if last_seen else None,
            "findings_updated_at": updated.isoformat() if updated else None,
            "snapshot_assets": len(payload["assets.json"]),
        }
        if not observed or event["cycle_id"] != observed[-1]["cycle_id"]:
            observed.append(event)
        elif len(observed) > 1:
            observed[-1] = event
        if (
            len(observed) >= 2
            and observed[-1]["last_seen"] > observed[0]["last_seen"]
            and observed[-1]["findings_updated_at"] > observed[0]["findings_updated_at"]
        ):
            break
        time.sleep(2)
    result["observed_cycles"] = observed
    result["checks"]["fresh_checksum_valid_cycles_ingested"] = (
        len(observed) >= 2
        and observed[-1]["last_seen"] > observed[0]["last_seen"]
        and observed[-1]["findings_updated_at"] > observed[0]["findings_updated_at"]
    )
    result["verified"] = all(result["checks"].values())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="Testing/reports/data-flow-2026-12-09.json")
    args = parser.parse_args()
    report = verify()
    atomic_json(ROOT / args.output, report)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["verified"] else 1)
