"""
User accounts for the web UI (UC-01): register, verify the email with a
6-digit code, then log in. Targets and scans belong to the user who created
them (FR-03); the admin password and the API token still see everything.

Email: set LLM_INSPECTOR_SMTP_HOST, _PORT (587), _USER, _PASSWORD and _FROM to
send codes. Without SMTP the code is printed to the server console. For local
demos only, LLM_INSPECTOR_SHOW_VERIFICATION_CODE=1 also returns it to the UI.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import smtplib
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage

from fastapi import HTTPException
from pydantic import BaseModel, Field

from llm_inspector.api.auth import _hash
from llm_inspector.storage.database import Database

CODE_TTL_S = 600
MAX_CODE_ATTEMPTS = 5
SUPERUSERS = ("admin", "api-token")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class RegisterBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=8, max_length=500)


class VerifyBody(BaseModel):
    email: str = Field(max_length=320)
    code: str = Field(max_length=12)


class EmailBody(BaseModel):
    email: str = Field(max_length=320)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${_hash(password, salt)}"


def check_password(password: str, stored: str) -> bool:
    salt_hex, digest = stored.split("$", 1)
    return hmac.compare_digest(_hash(password, bytes.fromhex(salt_hex)), digest)


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def public_user(u: dict) -> dict:
    return {"id": u["id"], "name": u["name"], "email": u["email"], "emailVerified": bool(u["email_verified"])}


def send_code(email: str, code: str) -> dict:
    """Email the code, or print it when SMTP is not configured. Returns extra response fields."""
    host = os.getenv("LLM_INSPECTOR_SMTP_HOST")
    if host:
        msg = EmailMessage()
        msg["Subject"] = "Your LLM Inspector verification code"
        msg["From"] = os.getenv("LLM_INSPECTOR_SMTP_FROM") or os.getenv("LLM_INSPECTOR_SMTP_USER", "")
        msg["To"] = email
        msg.set_content(f"Your LLM Inspector verification code is {code}. It expires in 10 minutes.")
        try:
            with smtplib.SMTP(host, int(os.getenv("LLM_INSPECTOR_SMTP_PORT", "587")), timeout=20) as smtp:
                smtp.starttls()
                if os.getenv("LLM_INSPECTOR_SMTP_USER"):
                    smtp.login(os.environ["LLM_INSPECTOR_SMTP_USER"], os.getenv("LLM_INSPECTOR_SMTP_PASSWORD", ""))
                smtp.send_message(msg)
        except (OSError, smtplib.SMTPException) as e:
            print(f"[LLM Inspector] could not send email to {email}: {e}", flush=True)
            raise HTTPException(502, "We could not send the verification email. Try again in a minute.")
    else:
        print(f"[LLM Inspector] verification code for {email}: {code}", flush=True)
    return {"demoCode": code} if os.getenv("LLM_INSPECTOR_SHOW_VERIFICATION_CODE") == "1" else {}


def _new_code() -> tuple[str, str, float]:
    code = f"{secrets.randbelow(900000) + 100000}"
    return code, _code_hash(code), time.time() + CODE_TTL_S


def register(db: Database, body: RegisterBody) -> dict:
    email = body.email.strip()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, [{"loc": ["body", "email"], "msg": "Enter a valid email address."}])
    if db.get_user_by_email(email):
        raise HTTPException(409, "An account with this email already exists.")
    code, code_hash, expires = _new_code()
    user = {"id": uuid.uuid4().hex[:12], "name": body.name.strip(), "email": email,
            "password_hash": hash_password(body.password), "code_hash": code_hash,
            "code_expires": expires, "created_at": datetime.now(timezone.utc).isoformat()}
    extra = send_code(email, code)  # send first, so a failed email leaves no half-made account
    db.create_user(user)
    return {"user": public_user({**user, "email_verified": 0}), **extra}


def verify(db: Database, body: VerifyBody) -> None:
    u = db.get_user_by_email(body.email)
    if not u:
        raise HTTPException(404, "No account was found for this email.")
    if u["email_verified"]:
        return
    ok = (u["code_hash"] and u["code_expires"] and time.time() < u["code_expires"]
          and u["code_attempts"] < MAX_CODE_ATTEMPTS
          and hmac.compare_digest(u["code_hash"], _code_hash(body.code.strip())))
    if not ok:
        db.update_user(u["id"], code_attempts=u["code_attempts"] + 1)
        raise HTTPException(400, "That code is not correct or has expired. Check it or ask for a new one.")
    db.update_user(u["id"], email_verified=1, code_hash=None, code_expires=None, code_attempts=0)


def resend(db: Database, body: EmailBody) -> dict:
    u = db.get_user_by_email(body.email)
    if not u:
        raise HTTPException(404, "No account was found for this email.")
    if u["email_verified"]:
        raise HTTPException(400, "This email is already verified. You can log in.")
    code, code_hash, expires = _new_code()
    db.update_user(u["id"], code_hash=code_hash, code_expires=expires, code_attempts=0)
    return send_code(u["email"], code)


def can_see(db: Database, user: str, target_id: str) -> bool:
    """FR-03: a user sees only their own targets; admin and API token see all."""
    return user in SUPERUSERS or db.target_owner(target_id) == user
