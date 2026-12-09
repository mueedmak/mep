"""Advice fingerprints must not depend on how a row was loaded."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from Remediation.retrieval import fingerprint  # noqa: E402


class FakeCursor:
    def execute(self, *_):
        pass

    def fetchone(self):
        return None

    def fetchall(self):
        return []


def test_whole_number_cvss_matches_across_loaders():
    asset = {"id": 3, "criticality": 0.9, "vendor": "Dell"}
    row = {"cve_id": "CVE-2024-25951", "cvss": 8.0, "applicability": "CONFIRMED"}
    as_json = dict(row, cvss=8)  # what to_jsonb() returns for 8.0
    assert fingerprint(FakeCursor(), asset, row, []) == fingerprint(FakeCursor(), asset, as_json, [])


def test_different_cvss_still_changes_fingerprint():
    asset = {"id": 3}
    a = {"cve_id": "CVE-1", "cvss": 8.0}
    b = {"cve_id": "CVE-1", "cvss": 8.1}
    assert fingerprint(FakeCursor(), asset, a, []) != fingerprint(FakeCursor(), asset, b, [])
