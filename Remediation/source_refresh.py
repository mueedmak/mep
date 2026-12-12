"""Keep NVD source records current without analyst clicks.

A record counts as current for CAVE_OT_SOURCE_MAX_AGE_DAYS (30 by default).
Records are refreshed a few days before that, so advice generation and
analyst assessments never find them expired. Only the fixed NVD endpoint
in source_records.fetch_nvd is contacted.
"""

import os
import threading
import time
from datetime import datetime, timedelta, timezone

from Remediation.source_records import fetch_nvd, store

REFRESH_MARGIN_DAYS = 3
DAY_SECONDS = 24 * 3600
_lock = threading.Lock()
state = {"running": False, "last_run": None, "refreshed": 0, "changed": 0, "errors": []}


def _max_age_days():
    """Number of days an NVD record counts as current (CAVE_OT_SOURCE_MAX_AGE_DAYS, 30 by default)."""
    from common.validation import number

    return number(
        os.environ.get("CAVE_OT_SOURCE_MAX_AGE_DAYS", "30"), "source review interval", 1, 3650
    )


def _pause_seconds():
    # NVD allows about 5 requests per 30 s without an API key, 50 with one.
    """Seconds to wait between NVD requests so the public rate limit is respected."""
    return 0.7 if os.environ.get("NVD_API_KEY") else 6.5


def due_cve_ids(cur, now=None):
    """CVEs on active assets whose record is missing or close to expiring."""
    refresh_after = max(_max_age_days() - REFRESH_MARGIN_DAYS, 1)
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=refresh_after)
    cur.execute(
        """SELECT v.cve_id FROM vulnerabilities v
        JOIN assets a ON a.id=v.asset_id AND a.status='ACTIVE'
        LEFT JOIN cve_source_records s ON s.cve_id=v.cve_id
        WHERE s.cve_id IS NULL OR s.fetched_at < %s
        GROUP BY v.cve_id ORDER BY MAX(v.risk_score) DESC NULLS LAST, v.cve_id""",
        (cutoff,),
    )
    return [row[0] for row in cur.fetchall()]


def refresh_one(conn, cve_id, record=None):
    """Store a fresh NVD record; reassess findings only when its content changed.

    Commits on success. Returns True when the record content changed.
    """
    record = record or fetch_nvd(cve_id)
    with conn.cursor() as cur:
        cur.execute("SELECT content_hash FROM cve_source_records WHERE cve_id=%s", (cve_id,))
        row = cur.fetchone()
    previous = row[0] if row else None
    digest = store(conn, record)
    changed = digest != previous
    if changed:
        from Database.evidence_store import apply_all
        from policy_service import run_checks

        apply_all(conn)
        run_checks(conn)
    conn.commit()
    return changed


def ensure_current(conn, cve_id):
    """Refresh one CVE's record if it is missing or due; used before generating advice."""
    with conn.cursor() as cur:
        cur.execute("SELECT fetched_at FROM cve_source_records WHERE cve_id=%s", (cve_id,))
        row = cur.fetchone()
    refresh_after = max(_max_age_days() - REFRESH_MARGIN_DAYS, 1)
    if row and row[0] >= datetime.now(timezone.utc) - timedelta(days=refresh_after):
        return False
    refresh_one(conn, cve_id)
    return True


def refresh_due(connect, limit=None, sleep=time.sleep):
    """Refresh every due record, paced for NVD rate limits. Stops if NVD refuses."""
    if not _lock.acquire(blocking=False):
        return dict(state)
    conn = None
    try:
        state.update(running=True, refreshed=0, changed=0, errors=[])
        conn = connect()
        with conn.cursor() as cur:
            ids = due_cve_ids(cur)
        conn.commit()
        for i, cve_id in enumerate(ids[:limit] if limit else ids):
            if i:
                sleep(_pause_seconds())
            try:
                state["changed"] += refresh_one(conn, cve_id)
                state["refreshed"] += 1
            except Exception as e:
                conn.rollback()
                state["errors"].append(f"{cve_id}: {e}")
                if any(code in str(e) for code in ("403", "429")):
                    break  # NVD is throttling; the next run continues.
        return dict(state)
    finally:
        if conn:
            conn.close()
        state.update(running=False, last_run=datetime.now(timezone.utc).isoformat())
        _lock.release()


def start_daily(connect, first_delay=60):
    """Run refresh_due shortly after start-up and then once a day, in a daemon thread."""
    if os.environ.get("CAVE_OT_AUTO_SOURCE_REFRESH", "1") == "0":
        return None

    def loop():
        """Wait for start-up to settle, then refresh due NVD records once a day for as long as the
        dashboard runs.
        """
        time.sleep(first_delay)
        while True:
            try:
                result = refresh_due(connect)
                print(
                    f"  [NVD refresh] {result['refreshed']} records refreshed, "
                    f"{result['changed']} changed, {len(result['errors'])} errors"
                )
            except Exception as e:
                print(f"  [NVD refresh] failed: {e}")
            time.sleep(DAY_SECONDS)

    thread = threading.Thread(target=loop, name="nvd-source-refresh", daemon=True)
    thread.start()
    return thread
