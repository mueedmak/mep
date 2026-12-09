"""Create local users interactively; secrets are never command-line arguments."""

import argparse
import base64
import getpass
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import app
from security import add_user

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("username")
    parser.add_argument("--role", choices=["viewer", "analyst", "admin"], default="viewer")
    args = parser.parse_args()
    password = getpass.getpass("New password (at least 14 characters): ")
    if password != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match")
    seed = base64.b32encode(secrets.token_bytes(20)).decode() if args.role != "viewer" else None
    add_user(app, args.username, password, args.role, seed)
    print("User created.")
    if seed:
        print("Enroll this TOTP secret in the user authenticator:", seed)
