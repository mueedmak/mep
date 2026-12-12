"""Encrypted PostgreSQL backups and restore checks in disposable databases."""

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common.pipeline_paths import DB_CONFIG

LOCAL = ROOT / ".local"
HEADER = b"CAVEOT_BACKUP1"


def executable(name):
    """Resolve PostgreSQL client tools from PATH or installed Windows versions."""
    found = shutil.which(name)
    if found:
        return found
    candidates = sorted(
        Path(os.environ.get("ProgramFiles", "C:/Program Files")).glob(
            "PostgreSQL/*/bin/" + name + ".exe"
        ),
        reverse=True,
    )
    if not candidates:
        raise RuntimeError(f"{name} is required for database backup and restore")
    return str(candidates[0])


def key():
    """Load or create the backup encryption key; never replace an existing key."""
    LOCAL.mkdir(exist_ok=True)
    path = LOCAL / "backup.key"
    try:
        with path.open("xb") as f:
            f.write(secrets.token_bytes(32))
        path.chmod(0o600)
    except FileExistsError:
        pass
    return path.read_bytes()


def client_env():
    """Pass the database password through the child environment rather than command arguments."""
    return {**os.environ, "PGPASSWORD": DB_CONFIG["password"]}


def backup():
    """Encrypt a custom-format database dump and preserve earlier backup files."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    destination = LOCAL / "backups"
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="caveot-backup-", dir=LOCAL) as tmp:
        dump = Path(tmp) / "database.dump"
        result = subprocess.run(
            [
                executable("pg_dump"),
                "-h",
                DB_CONFIG["host"],
                "-p",
                str(DB_CONFIG["port"]),
                "-U",
                DB_CONFIG["user"],
                "-d",
                DB_CONFIG["dbname"],
                "--schema",
                os.getenv("CAVE_OT_DB_SCHEMA") or "public",
                "-Fc",
                "-f",
                str(dump),
            ],
            env=client_env(),
            capture_output=True,
            timeout=120,
        )
        if result.returncode:
            raise RuntimeError("PostgreSQL backup failed; existing backups preserved")
        nonce = secrets.token_bytes(12)
        payload = HEADER + nonce + AESGCM(key()).encrypt(nonce, dump.read_bytes(), HEADER)
        path = destination / (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            + "-"
            + uuid.uuid4().hex[:8]
            + ".dump.enc"
        )
        with path.open("xb") as f:
            f.write(payload)
        path.chmod(0o600)
    return path


def verify_restore(path):
    """Decrypt and restore only into a fresh randomly named disposable database.

    The original database is never a restore target. Cleanup validates the
    fixture name before removing it, including when verification fails."""
    import psycopg2
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from psycopg2 import sql

    raw = Path(path).read_bytes()
    if not raw.startswith(HEADER):
        raise ValueError("Unsupported backup format")
    nonce = raw[len(HEADER) : len(HEADER) + 12]
    clear = AESGCM(key()).decrypt(nonce, raw[len(HEADER) + 12 :], HEADER)
    target = "caveot_restorecheck_" + uuid.uuid4().hex
    admin = psycopg2.connect(**{**DB_CONFIG, "dbname": "postgres"})
    admin.autocommit = True
    created = False
    try:
        with admin.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target)))
        created = True
        with tempfile.TemporaryDirectory(prefix="caveot-restore-", dir=LOCAL) as tmp:
            dump = Path(tmp) / "database.dump"
            dump.write_bytes(clear)
            result = subprocess.run(
                [
                    executable("pg_restore"),
                    "-h",
                    DB_CONFIG["host"],
                    "-p",
                    str(DB_CONFIG["port"]),
                    "-U",
                    DB_CONFIG["user"],
                    "-d",
                    target,
                    "--no-owner",
                    "--clean",
                    "--if-exists",
                    "--exit-on-error",
                    str(dump),
                ],
                env=client_env(),
                capture_output=True,
                timeout=120,
            )
            if result.returncode:
                detail = result.stderr.decode("utf-8", errors="replace")[-2000:]
                if DB_CONFIG.get("password"):
                    detail = detail.replace(DB_CONFIG["password"], "[redacted]")
                raise RuntimeError(
                    "Restore verification failed in the disposable database: " + detail
                )
        with psycopg2.connect(**{**DB_CONFIG, "dbname": target}) as conn:
            with conn.cursor() as cur:
                counts = {}
                for table in ("assets", "vulnerabilities", "policy_compliance"):
                    cur.execute("SELECT COUNT(*) FROM " + table)
                    counts[table] = cur.fetchone()[0]
        conn.close()
        return {"verified": True, "restored_counts": counts, "production_modified": False}
    finally:
        if created:
            assert (
                re.fullmatch(r"caveot_restorecheck_[0-9a-f]{32}", target)
                and target != DB_CONFIG["dbname"]
            )
            with admin.cursor() as cur:
                cur.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(target)))
        admin.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-restore", action="store_true")
    args = parser.parse_args()
    saved = backup()
    result = {"backup": str(saved), "encrypted": "AES-256-GCM"}
    if args.verify_restore:
        result.update(verify_restore(saved))
    print(json.dumps(result, indent=2))
