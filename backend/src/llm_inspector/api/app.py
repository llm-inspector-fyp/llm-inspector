"""
LLM Inspector JSON API (FastAPI), version 1.

Run:  llm-inspector-api            (http://127.0.0.1:8000, docs at /docs)

Every route except /api/v1/auth/login needs a session cookie or an API
bearer token. Scans run as background jobs (see llm_inspector.jobs):
POST /scans returns at once with a job id; progress streams from
/scans/{id}/events; scans can be cancelled and retried.
The OpenAPI schema at /openapi.json is the contract the TypeScript UI is
generated from.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_inspector.api import accounts, models, outbound, profiles, queries
from llm_inspector.api.models import JobCreated
from llm_inspector.api.security import SessionManager
from llm_inspector.config import Settings, get_settings
from llm_inspector.jobs import TERMINAL_STATUSES, ScanJobRunner
from llm_inspector.storage.database import Database
from llm_inspector.target.manager import TargetManager
from llm_inspector.target.target import RestTargetConfig, Target
from llm_inspector.api.auth import WebAuth
from llm_inspector.api.schemas import (
    ID_PATTERN,
    ScanConfigBody,
    ScanRequest,
    TargetRegister,
    TargetSpec,
)
from llm_inspector.api.url_guard import BlockedURLError, check_url


MASKED = "•"  # the bullet the UI shows instead of a saved API key


def keep_saved_secrets(sent: dict[str, str], stored: dict[str, str]) -> dict[str, str]:
    """Headers for an edited target: a value the UI could not fill in (empty, or
    only the bullets it shows for a saved key) keeps the stored value."""
    out = dict(sent)
    for name, value in sent.items():
        blank = not value.strip() or MASKED in value
        if blank and name in stored:
            out[name] = stored[name]
        elif blank:
            out.pop(name)
    return out


class BrainBody(BaseModel):
    """FR-28: the Brain LLM the Context Agent and the Critic use."""

    provider: str = Field(min_length=1, max_length=40)
    endpoint: str = Field(default="", max_length=2000)
    model: str = Field(min_length=1, max_length=200)
    apiKey: str = Field(default="", max_length=500)  # blank keeps the stored key


class LoginBody(BaseModel):
    email: str = Field(default="", max_length=320)  # empty: the admin password
    password: str = Field(min_length=1, max_length=500)


def create_app(settings: Settings | None = None, runner: ScanJobRunner | None = None) -> FastAPI:
    settings = settings or get_settings()
    db = Database(settings.db_path)
    auth = WebAuth(settings.data_dir)
    sessions = SessionManager(auth)
    state: dict[str, Any] = {"runner": runner}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if state["runner"] is None:
            state["runner"] = ScanJobRunner(settings, db)
        state["runner"].recover_interrupted()
        yield
        await state["runner"].shutdown()

    app = FastAPI(title="LLM Inspector API", version="1.0.0", lifespan=lifespan)
    app.state.auth = auth

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    public = APIRouter(prefix="/api/v1")
    api = APIRouter(prefix="/api/v1", dependencies=[Depends(sessions.require)])

    def runner() -> ScanJobRunner:
        return state["runner"]

    def scan_id_or_404(scan_id: str, user: str = "admin") -> str:
        if not re.match(ID_PATTERN, scan_id):
            raise HTTPException(404, "Scan not found.")
        scan, job = db.get_scan(scan_id), db.get_job(scan_id)
        request = (job or {}).get("request") or {}
        if isinstance(request, str):
            request = json.loads(request)
        target_id = (scan or {}).get("target_id") or request.get("target_id")
        if target_id and not accounts.can_see(db, user, target_id):
            raise HTTPException(404, "Scan not found.")  # FR-03: other users' scans do not exist for you
        return scan_id

    def target_or_404(target_id: str, user: str) -> str:
        if not db.get_target(target_id) or not accounts.can_see(db, user, target_id):
            raise HTTPException(404, "Target not found.")
        return target_id

    # ---- auth --------------------------------------------------------------
    @public.post("/auth/login")
    def login(body: LoginBody, request: Request, response: Response) -> models.User:
        client = request.client.host if request.client else "?"
        if auth.is_locked_out(client):
            raise HTTPException(429, "Too many failed attempts. Wait a few minutes and try again.")
        account = db.get_user_by_email(body.email) if body.email.strip() else None
        if account and accounts.check_password(body.password, account["password_hash"]):
            if not account["email_verified"]:
                raise HTTPException(403, "Verify your email before logging in.")
            sessions.start(response, secure=request.url.scheme == "https", user=account["id"])
            return models.User(user=account["id"], name=account["name"], email=account["email"])
        if not auth.check_password(body.password, client):  # also counts the failure for lockout
            raise HTTPException(401, "Wrong password.")
        sessions.start(response, secure=request.url.scheme == "https")
        return models.User(user="admin", name="Admin")

    @public.post("/auth/register", status_code=201)
    def register(body: accounts.RegisterBody) -> dict:
        return accounts.register(db, body)

    @public.post("/auth/verify-email", status_code=204)
    def verify_email(body: accounts.VerifyBody) -> None:
        accounts.verify(db, body)

    @public.post("/auth/resend-verification")
    def resend_verification(body: accounts.EmailBody) -> dict:
        return accounts.resend(db, body)

    @public.post("/auth/logout")
    def logout(response: Response) -> models.Ok:
        sessions.end(response)
        return models.Ok()

    @api.get("/auth/me")
    def me(user: str = Depends(sessions.require)) -> models.User:
        account = db.get_user(user)
        return models.User(user=user, name=account["name"], email=account["email"]) if account else models.User(user=user)

    # ---- Brain LLM settings (FR-28) ----------------------------------------
    def brain_public(saved: dict | None) -> dict | None:
        """What the browser is allowed to see: never the API key itself."""
        if not saved:
            return None
        return {"provider": saved.get("provider", ""), "endpoint": saved.get("endpoint", ""),
                "model": saved.get("model", ""), "hasApiKey": bool(saved.get("apiKey"))}

    @api.get("/settings/brain")
    def get_brain_settings() -> dict | None:
        raw = db.get_setting(profiles.BRAIN_SETTING)
        return brain_public(json.loads(raw) if raw else None)

    @api.put("/settings/brain")
    def save_brain_settings(body: BrainBody) -> dict:
        raw = db.get_setting(profiles.BRAIN_SETTING)
        stored = json.loads(raw) if raw else {}
        # a blank key box keeps the stored key, but only while the provider is
        # the same one: another provider's key would only fail confusingly
        keep = stored.get("apiKey", "") if stored.get("provider") == body.provider else ""
        saved = {"provider": body.provider, "endpoint": body.endpoint, "model": body.model,
                 "apiKey": body.apiKey or keep}
        db.save_setting(profiles.BRAIN_SETTING, json.dumps(saved))
        return brain_public(saved) or {}

    # ---- catalog & targets ---------------------------------------------------
    @api.get("/catalog")
    def get_catalog() -> models.Catalog:
        return queries.catalog()

    @api.get("/targets")
    def list_targets(user: str = Depends(sessions.require)) -> list[models.Target]:
        return [t.to_dict() for t in TargetManager(db).list() if accounts.can_see(db, user, t.id)]

    @api.post("/targets", status_code=201)
    def register_target(body: TargetRegister, user: str = Depends(sessions.require)) -> models.TargetCreated:
        try:
            check_url(body.url)
        except BlockedURLError as e:
            raise HTTPException(400, str(e)) from e
        target = TargetManager(db).register(
            name=body.name, description=body.description, uri=body.url, method=body.method,
            headers=body.headers, request_template=body.body_template,
            response_text_path=body.response_path or "response",
            authorized_by=body.authorized_by, tags=body.tags,
        )
        db.set_target_owner(target.id, user)
        return models.TargetCreated(target_id=target.id, name=target.name)

    @api.put("/targets/{target_id}")
    def update_target(target_id: str, body: TargetRegister,
                      user: str = Depends(sessions.require)) -> models.TargetCreated:
        """UC-02: edit one of your own targets. Same body as POST /targets.

        The stored API key is never sent to the browser, so the edit form sends
        back a masked or empty value for it; such a header keeps the key that is
        already stored (see keep_saved_secrets).
        """
        stored = db.get_target(target_or_404(target_id, user))
        try:
            check_url(body.url)
        except BlockedURLError as e:
            raise HTTPException(400, str(e)) from e
        target = Target.from_dict(stored)
        target.name, target.description = body.name, body.description
        target.authorized_by = body.authorized_by or target.authorized_by
        target.tags = body.tags
        target.rest_config = RestTargetConfig(
            uri=body.url, method=body.method,  # type: ignore[arg-type]
            headers=keep_saved_secrets(body.headers, target.rest_config.headers),
            request_template=body.body_template,
            response_text_path=body.response_path or "response",
            timeout_seconds=target.rest_config.timeout_seconds,
        )
        db.upsert_target(target.id, target.to_dict(), target.created_at)  # created_at is never overwritten
        return models.TargetCreated(target_id=target.id, name=target.name)

    @api.delete("/targets/{target_id}", status_code=204)
    def delete_target(target_id: str, user: str = Depends(sessions.require)) -> None:
        """UC-02: remove one of your own targets. Its scans are kept as history."""
        target_or_404(target_id, user)
        if db.target_has_unfinished_scan(target_id):
            raise HTTPException(409, "Stop the running scan first.")
        db.delete_target(target_id)

    @api.post("/targets/test-connection")
    async def test_connection(body: TargetSpec) -> models.ConnectionResult:
        try:
            return await outbound.test_connection(body)
        except BlockedURLError as e:
            raise HTTPException(400, str(e)) from e

    # ---- target profile (UC-03) -------------------------------------------
    @api.get("/targets/{target_id}/profile")
    def get_profile(target_id: str, user: str = Depends(sessions.require)) -> dict | None:
        return db.get_profile(target_or_404(target_id, user))

    @api.post("/targets/{target_id}/profile/generate")
    async def generate_profile(target_id: str, body: profiles.ProfileInput,
                               user: str = Depends(sessions.require)) -> dict:
        brain = profiles.brain_settings(db, settings)  # FR-28: saved settings win over .env
        return await profiles.generate(brain, db.get_target(target_or_404(target_id, user)), body)

    @api.put("/targets/{target_id}/profile")
    def approve_profile(target_id: str, body: profiles.Profile, user: str = Depends(sessions.require)) -> dict:
        saved = {**body.model_dump(), "targetId": target_or_404(target_id, user), "approved": True,
                 "createdAt": datetime.now(timezone.utc).isoformat()}
        db.save_profile(target_id, saved)
        return saved

    # ---- saved test selection (UC-04) -------------------------------------
    @api.get("/targets/{target_id}/scan-config")
    def get_scan_config(target_id: str, user: str = Depends(sessions.require)) -> dict | None:
        """The tests and tools saved for this target, or null if none are saved."""
        return db.get_scan_config(target_or_404(target_id, user))

    @api.put("/targets/{target_id}/scan-config")
    def save_scan_config(target_id: str, body: ScanConfigBody,
                         user: str = Depends(sessions.require)) -> dict:
        saved = {**body.model_dump(), "targetId": target_or_404(target_id, user),
                 "savedAt": datetime.now(timezone.utc).isoformat()}
        db.save_scan_config(target_id, saved)
        return saved

    @api.get("/ollama/models")
    async def ollama_models(url: str = "http://localhost:11434") -> models.OllamaModels:
        try:
            return {"models": await outbound.ollama_models(url)}
        except BlockedURLError as e:
            raise HTTPException(400, str(e)) from e
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"Could not list models: {type(e).__name__}") from e

    # ---- scans ---------------------------------------------------------------
    @api.get("/scans")
    def list_scans(user: str = Depends(sessions.require)) -> list[models.ScanSummary]:
        return [s for s in queries.scan_summaries(db) if accounts.can_see(db, user, s["target_id"])]

    @api.post("/scans", status_code=202)
    async def start_scan(body: ScanRequest, user: str = Depends(sessions.require)) -> JobCreated:
        try:
            body.check_mode()
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        target_or_404(body.target_id, user)
        job_id = runner().submit(body.model_dump())
        return JobCreated(job_id=job_id, status="queued")

    @api.get("/scans/{scan_id}")
    def get_scan(scan_id: str, user: str = Depends(sessions.require)) -> models.ScanDetail:
        detail = queries.scan_detail(db, settings, scan_id_or_404(scan_id, user))
        if detail is None:
            raise HTTPException(404, "Scan not found.")
        return detail

    @api.post("/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str, user: str = Depends(sessions.require)) -> models.Ok:
        if not runner().cancel(scan_id_or_404(scan_id, user)):
            raise HTTPException(409, "Scan is not queued or running.")
        return models.Ok()

    @api.post("/scans/{scan_id}/retry", status_code=202)
    async def retry_scan(scan_id: str, user: str = Depends(sessions.require)) -> JobCreated:
        new_id = runner().retry(scan_id_or_404(scan_id, user))
        if new_id is None:
            raise HTTPException(409, "Only failed, cancelled or interrupted scans can be retried.")
        return JobCreated(job_id=new_id, status="queued")

    @api.get("/scans/{scan_id}/events", response_class=StreamingResponse,
             responses={200: {"description": "Server-sent events; each `data:` line is a ScanEvent.",
                              "content": {"text/event-stream": {
                                  "schema": {"$ref": "#/components/schemas/ScanEvent"}}}}})
    async def scan_events(scan_id: str, after: int = 0, user: str = Depends(sessions.require)) -> StreamingResponse:
        """Server-sent events. Replays stored events after `after`, then follows
        live ones until the job ends. Each event carries its `seq` so a client
        can reconnect with ?after=<last seq>."""
        scan_id_or_404(scan_id, user)
        if not db.get_job(scan_id):
            raise HTTPException(404, "No job for this scan.")

        async def stream():
            last = after
            while True:
                for event in db.list_job_events(scan_id, last):
                    last = event["seq"]
                    yield f"id: {last}\ndata: {json.dumps(event)}\n\n"
                job = db.get_job(scan_id)
                if job and job["status"] in TERMINAL_STATUSES and not db.list_job_events(scan_id, last):
                    yield "event: end\ndata: {}\n\n"
                    return
                await asyncio.sleep(0.5)

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache"})

    app.include_router(public)
    app.include_router(api)
    _serve_ui(app)

    def openapi_with_event_schema() -> dict[str, Any]:
        # The SSE payload model is not a route's return type, so add it to the
        # shared schemas by hand; the TypeScript UI gets a typed ScanEvent.
        if app.openapi_schema is None:
            schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
            schema["components"]["schemas"]["ScanEvent"] = models.ScanEvent.model_json_schema()
            app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = openapi_with_event_schema  # type: ignore[method-assign]
    return app


UI_DIST = Path(os.getenv("LLM_INSPECTOR_UI_DIST") or Path(__file__).resolve().parents[3] / "web-ui" / "dist")
UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
          "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


FRONTEND_URL = os.getenv("LLM_INSPECTOR_FRONTEND_URL", "http://localhost:4200")


def _serve_ui(app: FastAPI) -> None:
    """Serve the built TypeScript UI (web-ui/dist) at "/". Any non-API path
    returns index.html so client-side routes like /scans/abc work on reload."""
    index = UI_DIST / "index.html"
    if not index.is_file():
        # No built UI here: the Angular app in frontend/ is the UI, so send
        # anyone who opens the backend address in a browser to it.
        @app.get("/", include_in_schema=False)
        def to_frontend() -> RedirectResponse:
            return RedirectResponse(FRONTEND_URL)
        return
    app.mount("/assets", StaticFiles(directory=UI_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(404, "Not found.")
        return FileResponse(index, headers={"Content-Security-Policy": UI_CSP, "Cache-Control": "no-cache"})


def main() -> None:
    import uvicorn

    host = os.getenv("LLM_INSPECTOR_API_HOST", "127.0.0.1")
    port = int(os.getenv("LLM_INSPECTOR_API_PORT", "8000"))
    app = create_app()
    if app.state.auth.generated_password:
        print(f"First start: admin password is  {app.state.auth.generated_password}", flush=True)
    print(f"LLM Inspector -> http://{host}:{port}  (API docs: /docs)", flush=True)
    if not (UI_DIST / "index.html").is_file():
        print(f"Open the app at {FRONTEND_URL} (run `npm start` in frontend/)", flush=True)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
