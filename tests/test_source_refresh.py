"""Automatic NVD refresh: pacing, throttling stop and due-date logic."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Policy_Compliance"))

from Remediation import source_refresh  # noqa: E402


class FakeConn:
    def __init__(self):
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def commit(self):
        pass

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


def test_refresh_due_paces_requests_and_counts_changes(monkeypatch):
    monkeypatch.setattr(source_refresh, "due_cve_ids", lambda cur: ["CVE-1", "CVE-2", "CVE-3"])
    monkeypatch.setattr(source_refresh, "refresh_one", lambda conn, cve: cve == "CVE-2")
    pauses = []
    conn = FakeConn()
    result = source_refresh.refresh_due(lambda: conn, sleep=pauses.append)
    assert result["refreshed"] == 3 and result["changed"] == 1
    assert len(pauses) == 2  # no pause before the first request
    assert conn.closed and not source_refresh.state["running"]


def test_refresh_due_stops_when_nvd_throttles(monkeypatch):
    calls = []

    def refresh(conn, cve):
        calls.append(cve)
        raise OSError("HTTP Error 429: Too Many Requests")

    monkeypatch.setattr(source_refresh, "due_cve_ids", lambda cur: ["CVE-1", "CVE-2"])
    monkeypatch.setattr(source_refresh, "refresh_one", refresh)
    conn = FakeConn()
    result = source_refresh.refresh_due(lambda: conn, sleep=lambda s: None)
    assert calls == ["CVE-1"] and result["refreshed"] == 0
    assert conn.rollbacks == 1 and "429" in result["errors"][0]


def test_daily_refresh_can_be_disabled(monkeypatch):
    monkeypatch.setenv("CAVE_OT_AUTO_SOURCE_REFRESH", "0")
    assert source_refresh.start_daily(lambda: None) is None
