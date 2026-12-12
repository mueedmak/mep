"""Isolated, resettable remediation demo on localhost:5001. No plant changes."""

import atexit
import json
import os
import re
import signal
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for folder in (
    ROOT,
    ROOT / "Dashboard",
    ROOT / "Database",
    ROOT / "Policy_Compliance",
    ROOT / "Remediation",
):
    sys.path.insert(0, str(folder))
os.environ["CAVE_OT_AUTH_REQUIRED"] = "0"  # This isolated loopback demo process only.
import psycopg2
from migrate_audit_fixes import migrate
from psycopg2 import sql

from Database.evidence_store import identity_fingerprint, save
from common.pipeline_paths import DB_CONFIG
from Remediation.source_records import store

SCHEMA = "caveot_demo_" + uuid.uuid4().hex
admin = psycopg2.connect(**DB_CONFIG)
admin.autocommit = True
with admin.cursor() as cur:
    cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(SCHEMA)))
DB_CONFIG["options"] = "-c search_path=" + SCHEMA


def cleanup():
    try:
        assert re.fullmatch(r"caveot_demo_[0-9a-f]{32}", SCHEMA)
        with admin.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(SCHEMA)))
        admin.close()
    except Exception:
        pass


atexit.register(cleanup)
with psycopg2.connect(**DB_CONFIG) as conn:
    with conn.cursor() as cur:
        for filename in ("db_schema.sql", "db_schema_policy.sql", "db_schema_remediation.sql"):
            cur.execute((ROOT / "Database" / filename).read_text(encoding="utf-8-sig"))
    migrate(conn)
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO assets(ip,port,service,device_type,zone,vendor,product,firmware,criticality,encrypted,status)
            VALUES('192.0.2.10',502,'Modbus','Demo_Dosing_PLC','OT','Demo Vendor','Water Dosing Controller','1.0',.95,TRUE,'ACTIVE') RETURNING id""")
        AID = cur.fetchone()[0]
    store(
        conn,
        {
            "cve_id": "CVE-2099-9999",
            "cvss": 9.8,
            "description": "DELIBERATELY SYNTHETIC DEMO. This fictional water dosing controller has a simulated unauthenticated service flaw. No real patch or fixed version is supplied. Recommend vendor verification and reviewed segmentation, tested maintenance and rollback. Do not invent a firmware update version.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cpe_matches": [
                {
                    "vendor": "Demo Vendor",
                    "product": "Water Dosing Controller",
                    "version": "*",
                    "vulnerable": True,
                    "simple_configuration": True,
                    "versionStartIncluding": "1.0",
                    "versionEndExcluding": "1.1",
                }
            ],
            "references": [],
        },
    )
    import psycopg2.extras

    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM assets WHERE id=%s", (AID,))
        asset = dict(cur.fetchone())
    save(
        conn,
        AID,
        {
            "identity_fingerprint": identity_fingerprint(asset),
            "reviewer": "Demo analyst",
            "source": "Isolated synthetic demonstration fixture, not evidence about a real device",
            "rationale": "The identity and affected range are explicitly defined by this fictional demo fixture.",
            "acknowledge_identity": True,
            "inventory_status": "APPROVED",
            "patch_date": datetime.now(timezone.utc).date().isoformat(),
            "firmware_eol": False,
        },
    )
conn.close()

import app as dashboard
from flask import jsonify, request

dashboard.app.config.update(AUTH_REQUIRED=False, DEMO_MODE=True)


@dashboard.app.before_request
def demo_boundary():
    if request.path.startswith("/api/scan/"):
        if request.method == "GET":
            return jsonify(
                running=False, busy=False, state="STOPPED", message="Isolated remediation demo"
            )
        return jsonify(success=False, message="This demo does not control plant monitoring"), 403
    if request.path.startswith("/api/pipeline/"):
        return jsonify(success=False, message="Production ingestion is disabled in the demo"), 403


@dashboard.app.route("/api/demo/reset", methods=["POST"])
def reset_demo():
    with psycopg2.connect(**DB_CONFIG) as connection:
        with connection.cursor() as cur:
            cur.execute("DELETE FROM remediation_recommendations WHERE asset_id=%s", (AID,))
    connection.close()
    return jsonify(success=True)


if __name__ == "__main__":
    from werkzeug.serving import make_server

    state = {
        "pid": os.getpid(),
        "schema": SCHEMA,
        "url": "http://127.0.0.1:5001/remediation",
        "synthetic": True,
    }
    (ROOT / ".local" / "remediation-demo.json").write_text(
        json.dumps(state, indent=2), encoding="utf-8"
    )
    print("Synthetic remediation demo ready: " + state["url"], flush=True)
    with make_server("127.0.0.1", 5001, dashboard.app, threaded=True) as server:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        server.serve_forever()
