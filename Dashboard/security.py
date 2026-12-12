"""Local accounts, TOTP, role checks, CSRF and a tamper-evident action ledger."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import threading
import time
from pathlib import Path

from flask import g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
_SCHEMA_LOCK = threading.Lock()


class ClosingConnection(sqlite3.Connection):
    """Commit or roll back SQLite context blocks and always close their handles."""

    def __exit__(self, *args):
        """Finish the transaction as usual, then always close the database connection."""
        try:
            return super().__exit__(*args)
        finally:
            self.close()


def secure_directory(directory):
    """Keep local keys, enrollment material and backups private to this user."""
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        directory.chmod(0o700)
        return
    import csv
    import subprocess

    identity = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    sid = next(csv.reader(identity.stdout.splitlines()))[1]
    if not sid.startswith("S-1-"):
        raise RuntimeError("Unable to identify the current Windows account")
    subprocess.run(
        [
            "icacls",
            str(directory),
            "/inheritance:r",
            "/grant:r",
            "*" + sid + ":(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ],
        capture_output=True,
        check=True,
        timeout=15,
    )


def totp(secret, step=None):
    """Generate the six-digit RFC-style time-based code for a 30-second counter."""
    step = int(time.time() // 30) if step is None else step
    key = base64.b32decode(secret, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def _key(directory, name):
    """Create a local random key once; subsequent calls preserve existing credentials."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    try:
        with path.open("xb") as f:
            f.write(secrets.token_bytes(32))
        path.chmod(0o600)
    except FileExistsError:
        pass
    return path.read_bytes()


def connect(app):
    """Open the local account ledger and initialize its schema once per app."""
    directory = Path(app.config["SECURITY_DIR"])
    directory.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(directory / "security.sqlite3", timeout=10, factory=ClosingConnection)
    conn.row_factory = sqlite3.Row
    with _SCHEMA_LOCK:
        if app.extensions.get("security_schema_ready"):
            return conn
        conn.executescript("""
      CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('viewer','analyst','admin')),totp_secret TEXT,
        failed INTEGER NOT NULL DEFAULT 0,locked_until REAL NOT NULL DEFAULT 0,last_step INTEGER NOT NULL DEFAULT -1);
      CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,at REAL NOT NULL,
        actor TEXT NOT NULL,action TEXT NOT NULL,status INTEGER NOT NULL,previous_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL);
      CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'append-only audit'); END;
      CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'append-only audit'); END;
        """)
        app.extensions["security_schema_ready"] = True
    return conn


def _encrypt(app, text):
    """Encrypt enrollment material with AES-256-GCM and application-bound associated data."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _key(Path(app.config["SECURITY_DIR"]), "security.key")
    nonce = secrets.token_bytes(12)
    return base64.b64encode(
        nonce + AESGCM(key).encrypt(nonce, text.encode(), b"CAVE-OT TOTP")
    ).decode()


def _decrypt(app, text):
    """Authenticate and decrypt the locally stored TOTP enrollment secret."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.b64decode(text)
    key = _key(Path(app.config["SECURITY_DIR"]), "security.key")
    return AESGCM(key).decrypt(raw[:12], raw[12:], b"CAVE-OT TOTP").decode()


def add_user(app, username, password, role="viewer", otp_secret=None):
    """Create a password-hashed account; privileged roles require TOTP enrollment."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,80}", username):
        raise ValueError("Username must contain 3-80 letters, digits, dots, dashes or underscores")
    if len(password) < 14:
        raise ValueError("Use a password of at least 14 characters")
    if role not in ("viewer", "analyst", "admin"):
        raise ValueError("Unsupported role")
    if role in ("analyst", "admin") and not otp_secret:
        raise ValueError("Analyst and administrator accounts require TOTP")
    with connect(app) as conn:
        conn.execute(
            "INSERT INTO users(username,password_hash,role,totp_secret) VALUES(?,?,?,?)",
            (
                username,
                generate_password_hash(password),
                role,
                _encrypt(app, otp_secret) if otp_secret else None,
            ),
        )


def bootstrap(app):
    """Create initial administrator credentials only when no account exists."""
    with connect(app) as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
    password = secrets.token_urlsafe(24)
    seed = base64.b32encode(secrets.token_bytes(20)).decode()
    add_user(app, "admin", password, "admin", seed)
    path = Path(app.config["SECURITY_DIR"]) / "admin-bootstrap.txt"
    with path.open("x", encoding="utf-8") as f:
        f.write(
            "CAVE-OT local administrator\nUsername: admin\nPassword: "
            + password
            + "\nTOTP secret: "
            + seed
            + "\nAdd the TOTP secret to an authenticator app. Delete this file after recording credentials securely.\n"
        )
    path.chmod(0o600)


def authenticate(app, username, password, otp, now=None):
    """Check password, TOTP replay protection and the configured lockout atomically.

    The write transaction prevents concurrent logins from accepting the same
    TOTP counter or losing failed-attempt updates. No secret is logged."""
    now = time.time() if now is None else now
    with connect(app) as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            # Equalize password-hashing work for unknown accounts.
            check_password_hash(app.config["DUMMY_PASSWORD_HASH"], password)
            return None
        if user["locked_until"] > now:
            return None
        valid = check_password_hash(user["password_hash"], password)
        matched = -1
        if user["totp_secret"]:
            seed = _decrypt(app, user["totp_secret"])
            step = int(now // 30)
            matched = next(
                (
                    s
                    for s in (step - 1, step, step + 1)
                    if s > user["last_step"] and hmac.compare_digest(totp(seed, s), str(otp))
                ),
                -1,
            )
            valid = valid and matched >= 0
        if not valid:
            failed = user["failed"] + 1
            conn.execute(
                "UPDATE users SET failed=?,locked_until=? WHERE username=?",
                (failed, now + 30 if failed >= 5 else 0, username),
            )
            return None
        conn.execute(
            "UPDATE users SET failed=0,locked_until=0,last_step=? WHERE username=?",
            (matched, username),
        )
        return dict(user)


def audit(app, actor, action, status):
    """Append a hash-linked action record; privileged database owners remain trusted."""
    with connect(app) as conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = conn.execute("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        previous = previous[0] if previous else "0" * 64
        stamp = time.time()
        digest = hashlib.sha256(
            json.dumps([stamp, actor, action, status, previous], separators=(",", ":")).encode()
        ).hexdigest()
        conn.execute(
            "INSERT INTO audit(at,actor,action,status,previous_hash,entry_hash) VALUES(?,?,?,?,?,?)",
            (stamp, actor, action, status, previous, digest),
        )


def verify_audit(app):
    """Check the complete ledger chain without claiming privileged-owner immutability."""
    previous = "0" * 64
    with connect(app) as conn:
        for row in conn.execute("SELECT * FROM audit ORDER BY id"):
            expected = hashlib.sha256(
                json.dumps(
                    [row["at"], row["actor"], row["action"], row["status"], previous],
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
            if row["previous_hash"] != previous or not hmac.compare_digest(
                expected, row["entry_hash"]
            ):
                return False
            previous = expected
    return True


def install(app):
    """Register authentication, role checks, CSRF, audit hooks and session routes."""
    app.config.setdefault("AUTH_REQUIRED", os.getenv("CAVE_OT_AUTH_REQUIRED", "1") != "0")
    app.config.setdefault("SECURITY_DIR", str(ROOT / ".local"))
    if app.config["AUTH_REQUIRED"] and not app.testing:
        secure_directory(Path(app.config["SECURITY_DIR"]))
    app.config.setdefault("DUMMY_PASSWORD_HASH", generate_password_hash(secrets.token_urlsafe(20)))
    app.secret_key = _key(Path(app.config["SECURITY_DIR"]), "session.key")
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.getenv("CAVE_OT_TLS", "0") == "1",
        PERMANENT_SESSION_LIFETIME=1800,
        MAX_CONTENT_LENGTH=128 * 1024,
    )

    @app.before_request
    def authorize():
        """Before every request: when sign-in is enabled, send signed-out users to the login page
        and check the user's role and CSRF token for changes.
        """
        if not app.config["AUTH_REQUIRED"]:
            return None
        if request.endpoint in ("login", "static"):
            return None
        username = session.get("username")
        with connect(app) as conn:
            user = conn.execute(
                "SELECT username,role FROM users WHERE username=?", (username,)
            ).fetchone()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify(error="Sign in to continue"), 401
            return redirect(url_for("login"))
        g.actor = user["username"]
        g.role = user["role"]
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            required = (
                "admin" if request.path.startswith(("/api/scan/", "/api/pipeline/")) else "analyst"
            )
            if (
                request.endpoint != "logout"
                and {"viewer": 0, "analyst": 1, "admin": 2}[user["role"]]
                < {"analyst": 1, "admin": 2}[required]
            ):
                return jsonify(error="Your role cannot perform this action"), 403
            if not hmac.compare_digest(
                str(session.get("csrf_token", "")), str(request.headers.get("X-CSRF-Token", ""))
            ) or not session.get("csrf_token"):
                return jsonify(error="Reload this page before making changes"), 403

    @app.after_request
    def protect(response):
        """After every request: add browser security headers that block framing, content sniffing
        and caching of private pages.
        """
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        if app.config["AUTH_REQUIRED"] and request.endpoint != "static":
            try:
                audit(
                    app,
                    session.get("username", "anonymous"),
                    request.method + " " + request.path,
                    response.status_code,
                )
            except (sqlite3.Error, OSError):
                app.logger.exception("Audit persistence failed")
                if request.method not in ("GET", "HEAD", "OPTIONS"):
                    response = jsonify(
                        error="Action completed but audit persistence failed; verify status before retrying"
                    )
                    response.status_code = 503
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """Show the login form and sign the user in after checking the password and CSRF token."""
        bootstrap(app)
        error = None
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method == "POST":
            if not hmac.compare_digest(
                str(request.form.get("csrf_token", "")), session["csrf_token"]
            ):
                return render_template("login.html", error="Reload the sign-in page."), 403
            user = authenticate(
                app,
                request.form.get("username", "")[:80],
                request.form.get("password", "")[:1000],
                request.form.get("otp", "")[:6],
            )
            if user:
                session.clear()
                session.update(username=user["username"], csrf_token=secrets.token_urlsafe(32))
                session.permanent = True
                return redirect("/")
            error = "Sign-in failed. After five failures, wait at least 30 seconds. TOTP codes can only be used once."
        return render_template("login.html", error=error), 401 if error else 200

    @app.route("/logout", methods=["POST"])
    def logout():
        """Sign the current user out."""
        session.clear()
        return jsonify(success=True)

    @app.route("/api/session")
    def current_session():
        """Return the signed-in user's name, role and CSRF token for the page scripts."""
        return jsonify(
            username=session.get("username"),
            role=getattr(g, "role", None),
            csrf_token=session.get("csrf_token"),
        )
