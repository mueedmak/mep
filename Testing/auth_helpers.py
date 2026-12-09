"""Authenticate a local validation run without printing account credentials."""

import base64
import hashlib
import hmac
import http.cookiejar
import os
import re
import struct
import time
import urllib.parse
import urllib.request
from pathlib import Path


def local_opener():
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )
    try:
        with opener.open("http://127.0.0.1:5000/api/session", timeout=10) as r:
            if r.status == 200:
                return opener
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
    bootstrap = Path(__file__).resolve().parents[1] / ".local" / "admin-bootstrap.txt"
    settings = {}
    if bootstrap.exists():
        for line in bootstrap.read_text(encoding="utf-8").splitlines():
            name, sep, value = line.partition(": ")
            if sep:
                settings[name] = value
    username = os.getenv("CAVE_OT_TEST_USERNAME") or settings.get("Username")
    password = os.getenv("CAVE_OT_TEST_PASSWORD") or settings.get("Password")
    secret = os.getenv("CAVE_OT_TEST_TOTP_SECRET") or settings.get("TOTP secret")
    if not username or not password or not secret:
        raise RuntimeError("Authenticated validation needs local test credentials")
    with opener.open("http://127.0.0.1:5000/login", timeout=10) as r:
        form = r.read().decode()
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', form).group(1)
    step = int(time.time() // 30)
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    otp = f"{(struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"
    data = urllib.parse.urlencode(
        {"username": username, "password": password, "otp": otp, "csrf_token": csrf}
    ).encode()
    with opener.open("http://127.0.0.1:5000/login", data=data, timeout=15) as r:
        if r.geturl().endswith("/login"):
            raise RuntimeError("Local validation sign-in failed")
    return opener
