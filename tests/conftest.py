"""
tests/conftest.py
=================
Shared pytest configuration for the CAVE-OT test suite.

Layout
------
All tests live in tests/.  Sub-directories:
  tests/ui/   — Node.js browser regression scripts (require node on PATH)

What runs by default
--------------------
python -m pytest           (or just: pytest)

  • All tests in tests/*.py EXCEPT those that require a live PostgreSQL
    instance — those are skipped automatically unless CAVE_OT_TEST_DB=1.
  • Browser tests (test_alert_graph_ui, test_vulnerability_cards,
    test_scan_controls → test_browser_control_transitions) skip gracefully
    when node is not on PATH.
  • Remediation advisor LLM tests are NOT in this suite by design —
    they require a live GROQ_API_KEY and make outbound network requests.
    The remediation contract and blocked-approval tests that DO run here
    mock _call_groq, so they need no key and no internet access.

Opt-in live PostgreSQL tests
-----------------------------
$env:CAVE_OT_TEST_DB = '1'
python -m pytest

  Runs the 8 additional database integration tests in
  test_policy_database_flow.py using a disposable throwaway schema.
  They never write to production tables.

Path setup
----------
sys.path is extended here once so every test file can import from the
project root and from the three main sub-packages without duplicating the
same four sys.path.insert() calls in every file.
"""

import os
import sys

import pytest


@pytest.fixture(autouse=True)
def local_api_test_mode(monkeypatch):
    """Existing domain tests are independent of authentication. Security tests
    explicitly re-enable it and use a temporary account database."""
    monkeypatch.setenv("CAVE_OT_AUTH_REQUIRED", "0")
    import app

    monkeypatch.setitem(app.app.config, "AUTH_REQUIRED", False)


# ── Project root on sys.path ──────────────────────────────────────────────
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (
    _ROOT,
    os.path.join(_ROOT, "Dashboard"),
    os.path.join(_ROOT, "Database"),
    os.path.join(_ROOT, "Policy_Compliance"),
    os.path.join(_ROOT, "Remediation"),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)


@pytest.fixture
def database():
    """Create an isolated schema and remove it even when fixture setup fails.

    Production tables are never selected by this connection's search path.
    The environment opt-in prevents accidental database access in unit-only runs.
    """
    if os.environ.get("CAVE_OT_TEST_DB") != "1":
        pytest.skip("Set CAVE_OT_TEST_DB=1 to run isolated PostgreSQL integration tests")
    import uuid
    from pathlib import Path

    import psycopg2
    from migrate_audit_fixes import migrate
    from psycopg2 import sql

    from common.pipeline_paths import DB_CONFIG

    schema = "caveot_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(**DB_CONFIG)
    admin.autocommit = True
    connection = None
    created = False
    try:
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        created = True
        connection = psycopg2.connect(**{**DB_CONFIG, "options": f"-c search_path={schema}"})
        with connection.cursor() as cursor:
            for filename in ("db_schema.sql", "db_schema_policy.sql", "db_schema_remediation.sql"):
                cursor.execute(
                    (Path(_ROOT) / "Database" / filename).read_text(encoding="utf-8-sig")
                )
        migrate(connection)
        connection.commit()
        yield connection
    finally:
        if connection is not None:
            connection.close()
        if created:
            # Only the freshly generated fixture schema may be removed.
            assert schema.startswith("caveot_test_") and len(schema) == 44
            with admin.cursor() as cursor:
                cursor.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        admin.close()
