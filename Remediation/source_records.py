"""On-demand authoritative NVD retrieval. No arbitrary URL fetching."""

import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen


def is_current(source, now=None):
    """Thirty days is a project review interval, not a standards guarantee."""
    import os

    from common.validation import number

    days = number(
        os.environ.get("CAVE_OT_SOURCE_MAX_AGE_DAYS", "30"), "source review interval", 1, 3650
    )
    stamp = source.get("fetched_at")
    if not isinstance(stamp, datetime) or stamp.tzinfo is None:
        return False
    age = ((now or datetime.now(timezone.utc)) - stamp).total_seconds()
    return 0 <= age <= days * 86400


def fetch_nvd(cve_id):
    """Fetch one validated CVE from the fixed NVD endpoint with bounded response size."""
    if not isinstance(cve_id, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Invalid CVE identifier")
    import os

    headers = {"User-Agent": "CAVE-OT/3 analyst-evidence"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    req = Request(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urlencode({"cveId": cve_id}),
        headers=headers,
    )
    with urlopen(req, timeout=25) as response:
        raw = response.read(5_000_001)
    if len(raw) > 5_000_000:
        raise ValueError("NVD record exceeds the evidence size limit")
    result = json.loads(raw)
    records = [v for v in result.get("vulnerabilities", []) if v.get("cve", {}).get("id") == cve_id]
    if len(records) != 1:
        raise ValueError("NVD did not return one matching CVE record")
    from Data_Processing.data_processor import parse_nvd_item

    parsed = parse_nvd_item(records[0])
    if not parsed:
        raise ValueError("NVD record has no supported severity data; manual review required")
    full = records[0]["cve"]
    parsed["description"] = next(
        (d["value"] for d in full.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    parsed["references"] = [
        r for r in full.get("references", []) if urlparse(r.get("url", "")).scheme == "https"
    ][:40]
    parsed["nvd_last_modified"] = full.get("lastModified")
    parsed["retrieved_at"] = datetime.now(timezone.utc).isoformat()
    return parsed


def store(conn, record):
    # Exclude local retrieval time from the semantic hash so re-fetching an
    # unchanged record doesn't invalidate an otherwise current review.
    """Upsert authoritative content using a semantic hash that excludes retrieval time."""
    canonical = {k: v for k, v in record.items() if k != "retrieved_at"}
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO cve_source_records(cve_id,record,source_url,content_hash)
            VALUES(%s,%s::jsonb,%s,%s) ON CONFLICT(cve_id) DO UPDATE SET
            record=EXCLUDED.record,content_hash=EXCLUDED.content_hash,fetched_at=NOW()""",
            (
                record["cve_id"],
                json.dumps(record),
                "https://nvd.nist.gov/vuln/detail/" + record["cve_id"],
                digest,
            ),
        )
    return digest


def retrieve(cur, cve_id):
    """Return preserved source provenance or None when the CVE has not been fetched."""
    cur.execute("SELECT * FROM cve_source_records WHERE cve_id=%s", (cve_id,))
    row = cur.fetchone()
    if not row:
        return None
    return dict(row)
