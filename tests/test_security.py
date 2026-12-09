"""Regression coverage for security."""

import base64
import sqlite3

import pytest
import security
from flask import Flask


@pytest.fixture
def secured(tmp_path):
    app = Flask(__name__, template_folder=str(security.ROOT / "Dashboard" / "templates"))
    app.config.update(TESTING=True, SECURITY_DIR=str(tmp_path), AUTH_REQUIRED=True)
    security.install(app)
    app.secret_key = "isolated-test-session-key"
    app.add_url_rule("/api/read", endpoint="read", view_func=lambda: {"ok": True})
    app.add_url_rule(
        "/api/write", endpoint="write", view_func=lambda: {"ok": True}, methods=["POST"]
    )
    app.add_url_rule(
        "/api/scan/start", endpoint="scan_start", view_func=lambda: {"ok": True}, methods=["POST"]
    )
    seed = base64.b32encode(b"01234567890123456789").decode()
    security.add_user(app, "analyst", "a-long-test-password!", "analyst", seed)
    security.add_user(app, "viewer", "a-long-test-password!", "viewer")
    return app, seed


def test_anonymous_and_role_and_csrf_boundaries(secured):
    app, _ = secured
    client = app.test_client()
    assert client.get("/api/read").status_code == 401
    with client.session_transaction() as s:
        s.update(username="viewer", csrf_token="token")
    assert client.get("/api/read").status_code == 200
    assert client.post("/api/write", headers={"X-CSRF-Token": "token"}).status_code == 403
    with client.session_transaction() as s:
        s["username"] = "analyst"
    assert client.post("/api/write").status_code == 403
    assert client.post("/api/write", headers={"X-CSRF-Token": "token"}).status_code == 200
    assert client.post("/api/scan/start", headers={"X-CSRF-Token": "token"}).status_code == 403


def test_totp_required_replay_prevented_and_lockout(secured):
    app, seed = secured
    now = 1800000000
    for i in range(5):
        assert security.authenticate(app, "analyst", "wrong", "000000", now=now) is None
    assert (
        security.authenticate(
            app, "analyst", "a-long-test-password!", security.totp(seed, int(now // 30)), now=now
        )
        is None
    )
    later = now + 31
    code = security.totp(seed, int(later // 30))
    assert (
        security.authenticate(app, "analyst", "a-long-test-password!", code, now=later)["role"]
        == "analyst"
    )
    assert security.authenticate(app, "analyst", "a-long-test-password!", code, now=later) is None
    with security.connect(app) as c:
        assert (
            seed
            not in c.execute(
                "SELECT totp_secret FROM users WHERE username=?", ("analyst",)
            ).fetchone()[0]
        )


def test_audit_is_chained_and_rejects_changes(secured):
    app, _ = secured
    security.audit(app, "analyst", "POST /api/write", 200)
    security.audit(app, "viewer", "POST /api/write", 403)
    assert security.verify_audit(app)
    with security.connect(app) as c:
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("DELETE FROM audit")


def test_session_cookie_and_login_csrf(secured):
    app, _ = secured
    client = app.test_client()
    r = client.get("/login")
    assert r.status_code == 200
    assert "HttpOnly" in r.headers["Set-Cookie"] and "SameSite=Strict" in r.headers["Set-Cookie"]
    assert (
        client.post(
            "/login", data={"username": "viewer", "password": "a-long-test-password!"}
        ).status_code
        == 403
    )
