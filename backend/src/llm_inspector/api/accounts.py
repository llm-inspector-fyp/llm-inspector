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
from pathlib import Path
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlencode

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


MASCOT = Path(__file__).parent / "assets" / "mascot-wave.jpg"


def _step(n: int, title: str, text: str) -> str:
    return f"""<tr><td style="padding:0 0 14px;">
      <table role="presentation" cellpadding="0" cellspacing="0"><tr>
        <td valign="top" style="width:34px;"><div style="width:26px;height:26px;line-height:26px;border-radius:13px;background:#a5ffd6;color:#2a1b3d;font-weight:700;font-size:13px;text-align:center;">{n}</div></td>
        <td style="font-size:14px;line-height:1.45;color:#2a1b3d;"><b>{title}</b><br><span style="color:#556b78;font-size:13px;">{text}</span></td>
      </tr></table></td></tr>"""


def verify_url(email: str, code: str = "") -> str:
    """Link to the verification page that works in any browser.

    The email address has to travel in the link: the verification page is
    opened from a mail app, so it has nothing from the browser the account was
    created in. Without it the page posts an empty email and the server answers
    "No account was found for this email". The code is carried too, so the page
    fills it in for the user.
    """
    app_url = os.getenv("LLM_INSPECTOR_APP_URL", "http://localhost:4200").rstrip("/")
    query = {"email": email} if not code else {"email": email, "code": code}
    return f"{app_url}/verify-email?{urlencode(query)}"


def _code_email_html(email: str, code: str, with_mascot: bool) -> str:
    """Verification email in the website's colours. Tables and inline styles only, so mail apps render it."""
    link = verify_url(email, code)
    mascot = ('<img src="cid:mascot" width="150" alt="LLM Inspector mascot waving" '
              'style="display:block;margin:0 auto 4px;width:150px;max-width:60%;height:auto;border:0;">') if with_mascot else ""
    digits = "".join(
        f'<td style="padding:0 3px;"><div style="width:40px;height:52px;line-height:52px;background:#ffffff;border:2px solid #4fd9a0;'
        f'border-radius:10px;font-size:28px;font-weight:700;color:#2a1b3d;text-align:center;font-family:Consolas,Menlo,monospace;">{d}</div></td>'
        for d in code)
    steps = "".join([
        _step(1, "Register your target LLM", "Add the chatbot or API you want to test and check that it answers."),
        _step(2, "Run a security scan", "Garak, promptfoo and PyRIT try prompt injection, data leaks and jailbreaks."),
        _step(3, "Read your report", "Every finding is mapped to the OWASP Top 10 for LLM Applications."),
    ])
    return f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f6f8f9;">
<div style="display:none;max-height:0;overflow:hidden;">Your verification code is {code}. It expires in 10 minutes.</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f6f8f9;padding:28px 10px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:1px solid #dfe4ec;border-radius:16px;overflow:hidden;font-family:Segoe UI,Arial,sans-serif;color:#2a1b3d;">
  <tr><td bgcolor="#2a1b3d" style="background:#2a1b3d;background-image:linear-gradient(135deg,#2a1b3d 0%,#4f2d7f 100%);padding:22px 28px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:21px;font-weight:700;color:#a5ffd6;">&#128269; LLM Inspector</span>
        <div style="font-size:12px;color:#d6cce8;margin-top:4px;">Security testing for LLM applications</div></td>
      <td align="right"><span style="display:inline-block;background:#a5ffd6;color:#2a1b3d;font-size:11px;font-weight:700;padding:5px 10px;border-radius:20px;">VERIFY EMAIL</span></td>
    </tr></table>
  </td></tr>
  <tr><td align="center" style="padding:26px 28px 6px;">
    {mascot}
    <div style="font-size:22px;font-weight:700;margin-top:6px;">Welcome aboard!</div>
    <div style="font-size:14px;line-height:1.55;color:#556b78;margin-top:6px;">One last step: enter this code on the verification page<br>to finish creating your account.</div>
  </td></tr>
  <tr><td align="center" style="padding:18px 20px 8px;">
    <table role="presentation" cellpadding="0" cellspacing="0" style="background:#effff7;border-radius:14px;padding:14px 12px;"><tr>{digits}</tr></table>
    <div style="font-size:12px;color:#556b78;margin-top:10px;">&#9201; Expires in <b style="color:#2a1b3d;">10 minutes</b></div>
  </td></tr>
  <tr><td align="center" style="padding:16px 28px 10px;">
    <a href="{link}" style="display:inline-block;background:#a5ffd6;color:#2a1b3d;font-size:15px;font-weight:700;text-decoration:none;padding:13px 30px;border-radius:10px;border:1px solid #4fd9a0;">Open LLM Inspector &rarr;</a>
    <div style="font-size:12px;color:#556b78;margin-top:12px;">The button opens the page with your email and code already filled in.</div>
  </td></tr>
  <tr><td align="center" style="padding:0 28px 24px;">
    <div style="font-size:12px;color:#556b78;">Or type the code yourself &mdash; copy it from here:</div>
    <div style="margin-top:6px;font-family:Consolas,Menlo,monospace;font-size:20px;font-weight:700;letter-spacing:6px;color:#2a1b3d;user-select:all;">{code}</div>
  </td></tr>
  <tr><td style="padding:0 28px;"><div style="border-top:1px solid #dfe4ec;"></div></td></tr>
  <tr><td style="padding:20px 28px 6px;">
    <div style="font-size:12px;font-weight:700;color:#7b4bb3;letter-spacing:1px;margin-bottom:14px;">WHAT YOU CAN DO NEXT</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0">{steps}</table>
  </td></tr>
  <tr><td style="padding:6px 28px 22px;">
    <div style="background:#f1eaf9;border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.5;color:#4f2d7f;">
      &#128274; Didn't sign up? Ignore this email. No account is created until the code is entered.</div>
  </td></tr>
  <tr><td bgcolor="#2a1b3d" style="background:#2a1b3d;padding:14px 28px;font-size:11px;color:#a9a0bd;text-align:center;">
    LLM Inspector &middot; Final Year Project, FAST-NUCES
  </td></tr>
</table>
</td></tr></table>
</body></html>"""


def send_code(email: str, code: str) -> dict:
    """Email the code, or print it when SMTP is not configured. Returns extra response fields."""
    host = os.getenv("LLM_INSPECTOR_SMTP_HOST")
    if host:
        msg = EmailMessage()
        msg["Subject"] = "Your LLM Inspector verification code"
        msg["From"] = os.getenv("LLM_INSPECTOR_SMTP_FROM") or os.getenv("LLM_INSPECTOR_SMTP_USER", "")
        msg["To"] = email
        msg.set_content(
            f"Your LLM Inspector verification code is {code}.\n\n"
            f"Open this link to verify in any browser:\n{verify_url(email, code)}\n\n"
            "It expires in 10 minutes. If you did not create an account, you can ignore this email.\n"
        )
        with_mascot = MASCOT.exists()
        msg.add_alternative(_code_email_html(email, code, with_mascot), subtype="html")
        if with_mascot:
            msg.get_payload()[1].add_related(MASCOT.read_bytes(), "image", "jpeg", cid="<mascot>")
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
