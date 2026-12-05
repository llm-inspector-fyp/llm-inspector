"""
Authentication for the web UI and its JSON API.

Two ways in:
  - Browser: log in with the admin password -> signed session cookie
    (HttpOnly, SameSite=Strict).
  - Automation: `Authorization: Bearer <LLM_INSPECTOR_API_TOKEN>`.

The admin password comes from LLM_INSPECTOR_WEB_PASSWORD. If that is not
set, a random one is generated on first start, printed once, and only its
hash is stored in the data dir. Failed logins are rate-limited per client.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path

PBKDF2_ROUNDS = 240_000
MAX_FAILURES = 5          # per client per window
FAILURE_WINDOW_S = 300


def _hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS).hex()


class WebAuth:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self.secret_key = self._load_secret_key()
        self.generated_password: str | None = None
        self._salt, self._hash = self._load_password()
        self.api_token = os.getenv("LLM_INSPECTOR_API_TOKEN") or None

    # ---- setup ---------------------------------------------------------
    def _load_secret_key(self) -> bytes:
        path = self.data_dir / "web_secret.key"
        if path.is_file():
            return path.read_bytes()
        key = secrets.token_bytes(32)
        path.write_bytes(key)
        return key

    def _load_password(self) -> tuple[bytes, str]:
        env_pw = os.getenv("LLM_INSPECTOR_WEB_PASSWORD")
        if env_pw:
            salt = secrets.token_bytes(16)
            return salt, _hash(env_pw, salt)
        path = self.data_dir / "web_credentials.json"
        if path.is_file():
            stored = json.loads(path.read_text(encoding="utf-8"))
            return bytes.fromhex(stored["salt"]), stored["hash"]
        password = secrets.token_urlsafe(12)
        salt = secrets.token_bytes(16)
        digest = _hash(password, salt)
        path.write_text(json.dumps({"salt": salt.hex(), "hash": digest}), encoding="utf-8")
        self.generated_password = password  # shown once at startup
        return salt, digest

    # ---- checks --------------------------------------------------------
    def is_locked_out(self, client: str) -> bool:
        window = self._failures[client]
        now = time.monotonic()
        while window and now - window[0] > FAILURE_WINDOW_S:
            window.popleft()
        return len(window) >= MAX_FAILURES

    def check_password(self, password: str, client: str) -> bool:
        if self.is_locked_out(client):
            return False
        ok = hmac.compare_digest(_hash(password, self._salt), self._hash)
        if ok:
            self._failures.pop(client, None)
        else:
            self._failures[client].append(time.monotonic())
        return ok

    def check_bearer(self, header: str | None) -> bool:
        if not self.api_token or not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip(), self.api_token)
