"""One real provider call through the evidence/review flow in a disposable schema.

The asset, CVE and constraints are deliberately synthetic. This validates
integration and safety handling, not real-world vulnerability or advice accuracy.
"""

import argparse
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for p in (
    ROOT,
    ROOT / "Database",
    ROOT / "Dashboard",
    ROOT / "Policy_Compliance",
    ROOT / "Remediation",
):
    sys.path.insert(0, str(p))
os.environ["CAVE_OT_AUTH_REQUIRED"] = "0"  # This process only; no HTTP server is exposed.
import app
import evidence_api
import psycopg2
import remediation_api
from migrate_audit_fixes import migrate
from psycopg2 import sql

from common.pipeline_paths import DB_CONFIG
from Remediation.source_records import store


def verify():
    schema = "caveot_ai_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(**DB_CONFIG)
    admin.autocommit = True
    conn = None
    created = False
    try:
        with admin.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        created = True
        conn = psycopg2.connect(**{**DB_CONFIG, "options": "-c search_path=" + schema})
        with conn.cursor() as cur:
            for name in ("db_schema.sql", "db_schema_policy.sql", "db_schema_remediation.sql"):
                cur.execute((ROOT / "Database" / name).read_text(encoding="utf-8-sig"))
        migrate(conn)
        with conn.cursor() as cur:
            cur.execute("""INSERT INTO assets(ip,port,service,device_type,zone,vendor,product,firmware,criticality,encrypted)
                VALUES('192.0.2.10',502,'Modbus','Synthetic_Demo_PLC','OT','Demo Vendor','Demo Controller','1.0',.95,TRUE) RETURNING id""")
            aid = cur.fetchone()[0]
        record = {
            "cve_id": "CVE-2099-9999",
            "cvss": 9.8,
            "description": "SYNTHETIC DEMONSTRATION ONLY. The fictional Demo Controller has a simulated service flaw. No real vendor patch or fixed firmware version is supplied. Recommend reviewing vendor evidence and compensating segmentation, with a tested maintenance window and rollback. Do not invent an actual patch.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cpe_matches": [
                {
                    "vendor": "Demo Vendor",
                    "product": "Demo Controller",
                    "version": "*",
                    "vulnerable": True,
                    "simple_configuration": True,
                    "versionStartIncluding": "1.0",
                    "versionEndExcluding": "1.1",
                }
            ],
            "references": [],
        }
        store(conn, record)
        conn.commit()

        class Proxy:
            def __getattr__(self, name):
                return getattr(conn, name)

            def close(self):
                pass

        app.app.config["AUTH_REQUIRED"] = False
        with (
            patch.object(evidence_api, "connect", lambda: Proxy()),
            patch.object(remediation_api, "get_db_connection", lambda: Proxy()),
        ):
            client = app.app.test_client()
            current = client.get(f"/api/evidence/assets/{aid}")
            assert current.status_code == 200, current.json
            evidence = client.post(
                f"/api/evidence/assets/{aid}",
                json={
                    "identity_fingerprint": current.json["identity_fingerprint"],
                    "reviewer": "Synthetic demo analyst",
                    "source": "Isolated synthetic fixture; not evidence about a physical plant",
                    "rationale": "Verify this deliberately fictional test identity only inside the disposable schema.",
                    "acknowledge_identity": True,
                    "inventory_status": "APPROVED",
                    "patch_date": datetime.now(timezone.utc).date().isoformat(),
                    "firmware_eol": False,
                },
            )
            assert evidence.status_code == 200, evidence.json
            generated = client.post(
                "/api/remediation/generate", json={"asset_id": aid, "cve_id": record["cve_id"]}
            )
            assert generated.status_code == 200, generated.json
            recommendation = generated.json["recommendation"]
            expected = 409 if recommendation["gatekeeper_verdict"] == "BLOCK" else 200
            decision = client.post(
                f"/api/remediation/{recommendation['id']}/approve",
                json={
                    "note": "Reviewed synthetic evidence and model advice in an isolated test. No physical device action is authorized."
                },
            )
            assert decision.status_code == expected, decision.json
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM remediation_decision_audit")
                audits = cur.fetchone()[0]
            return {
                "verified": True,
                "mode": "Real LLM call; deliberately synthetic asset and CVE; disposable PostgreSQL schema",
                "production_records_changed": False,
                "evidence_saved": True,
                "model": recommendation["llm_model"],
                "summary_words": len(recommendation["recommendation"].split()),
                "gatekeeper_verdict": recommendation["gatekeeper_verdict"],
                "review_http_status": decision.status_code,
                "decision_audit_rows": audits,
                "recommendation": recommendation["recommendation"],
                "rationale": recommendation["rationale"],
                "ot_safety_note": recommendation["ot_safety_note"],
                "cited_references": recommendation["cited_references"],
            }
    finally:
        if conn:
            conn.close()
        if created:
            assert re.fullmatch(r"caveot_ai_test_[0-9a-f]{32}", schema)
            with admin.cursor() as cur:
                cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        admin.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        type=Path,
        default=ROOT
        / "Testing"
        / "reports"
        / ("ai-remediation-" + datetime.now(timezone.utc).date().isoformat() + ".json"),
    )
    args = parser.parse_args()
    result = verify()
    destination = args.report
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                k: v
                for k, v in result.items()
                if k not in ("recommendation", "rationale", "ot_safety_note")
            },
            indent=2,
        )
    )
