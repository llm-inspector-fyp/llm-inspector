"""
API authentication: signed session cookie (browser) or bearer token (scripts).
Cookie-authenticated requests that change state must come from the same
origin (CSRF). Passwords, lockout and tokens are handled by web.auth.WebAuth.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer

from llm_inspector.api.auth import WebAuth

COOKIE = "li_session"
MAX_AGE_S = 12 * 3600


class SessionManager:
    def __init__(self, auth: WebAuth) -> None:
        self.auth = auth
        self._signer = URLSafeTimedSerializer(auth.secret_key, salt="llm-inspector-session")

    def start(self, response: Response, secure: bool, user: str = "admin") -> None:
        response.set_cookie(COOKIE, self._signer.dumps({"user": user}), max_age=MAX_AGE_S,
                            httponly=True, samesite="strict", secure=secure)

    @staticmethod
    def end(response: Response) -> None:
        response.delete_cookie(COOKIE)

    def user(self, request: Request) -> str | None:
        token = request.cookies.get(COOKIE)
        if not token:
            return None
        try:
            return self._signer.loads(token, max_age=MAX_AGE_S).get("user")
        except BadSignature:
            return None

    def require(self, request: Request) -> str:
        """FastAPI dependency: the signed-in user, or 401/403."""
        if self.auth.check_bearer(request.headers.get("authorization")):
            return "api-token"
        user = self.user(request)
        if not user:
            raise HTTPException(401, "Authentication required.")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin") or request.headers.get("referer") or ""
            if urlsplit(origin).netloc != request.headers.get("host"):
                raise HTTPException(403, "Cross-origin request blocked.")
        return user
