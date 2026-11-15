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
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_inspector.api import models, outbound, queries
from llm_inspector.api.models import JobCreated
from llm_inspector.api.security import SessionManager
from llm_inspector.config import Settings, get_settings
from llm_inspector.jobs import TERMINAL_STATUSES, ScanJobRunner
from llm_inspector.storage.database import Database
from llm_inspector.target.manager import TargetManager
from llm_inspector.api.auth import WebAuth
from llm_inspector.api.schemas import (
    ID_PATTERN,
    ScanRequest,
    TargetRegister,
    TargetSpec,
)
from llm_inspector.api.url_guard import BlockedURLError, check_url


class LoginBody(BaseModel):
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

    def scan_id_or_404(scan_id: str) -> str:
        if not re.match(ID_PATTERN, scan_id):
            raise HTTPException(404, "Scan not found.")
        return scan_id

    # ---- auth --------------------------------------------------------------
    @public.post("/auth/login")
    def login(body: LoginBody, request: Request, response: Response) -> models.User:
        client = request.client.host if request.client else "?"
        if auth.is_locked_out(client):
            raise HTTPException(429, "Too many failed attempts. Wait a few minutes and try again.")
        if not auth.check_password(body.password, client):
            raise HTTPException(401, "Wrong password.")
        sessions.start(response, secure=request.url.scheme == "https")
        return models.User(user="admin")

    @public.post("/auth/logout")
    def logout(response: Response) -> models.Ok:
        sessions.end(response)
        return models.Ok()

    @api.get("/auth/me")
    def me(user: str = Depends(sessions.require)) -> models.User:
        return models.User(user=user)

    # ---- catalog & targets ---------------------------------------------------
    @api.get("/catalog")
    def get_catalog() -> models.Catalog:
        return queries.catalog()

    @api.get("/targets")
    def list_targets() -> list[models.Target]:
        return [t.to_dict() for t in TargetManager(db).list()]

    @api.post("/targets", status_code=201)
    def register_target(body: TargetRegister) -> models.TargetCreated:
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
        return models.TargetCreated(target_id=target.id, name=target.name)

    @api.post("/targets/test-connection")
    async def test_connection(body: TargetSpec) -> models.ConnectionResult:
        try:
            return await outbound.test_connection(body)
        except BlockedURLError as e:
            raise HTTPException(400, str(e)) from e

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
    def list_scans() -> list[models.ScanSummary]:
        return queries.scan_summaries(db)

    @api.post("/scans", status_code=202)
    async def start_scan(body: ScanRequest) -> JobCreated:
        try:
            body.check_mode()
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if not db.get_target(body.target_id):
            raise HTTPException(404, "Target not found.")
        job_id = runner().submit(body.model_dump())
        return JobCreated(job_id=job_id, status="queued")

    @api.get("/scans/{scan_id}")
    def get_scan(scan_id: str) -> models.ScanDetail:
        detail = queries.scan_detail(db, settings, scan_id_or_404(scan_id))
        if detail is None:
            raise HTTPException(404, "Scan not found.")
        return detail

    @api.post("/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str) -> models.Ok:
        if not runner().cancel(scan_id_or_404(scan_id)):
            raise HTTPException(409, "Scan is not queued or running.")
        return models.Ok()

    @api.post("/scans/{scan_id}/retry", status_code=202)
    async def retry_scan(scan_id: str) -> JobCreated:
        new_id = runner().retry(scan_id_or_404(scan_id))
        if new_id is None:
            raise HTTPException(409, "Only failed, cancelled or interrupted scans can be retried.")
        return JobCreated(job_id=new_id, status="queued")

    @api.get("/scans/{scan_id}/events", response_class=StreamingResponse,
             responses={200: {"description": "Server-sent events; each `data:` line is a ScanEvent.",
                              "content": {"text/event-stream": {
                                  "schema": {"$ref": "#/components/schemas/ScanEvent"}}}}})
    async def scan_events(scan_id: str, after: int = 0) -> StreamingResponse:
        """Server-sent events. Replays stored events after `after`, then follows
        live ones until the job ends. Each event carries its `seq` so a client
        can reconnect with ?after=<last seq>."""
        scan_id_or_404(scan_id)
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


def _serve_ui(app: FastAPI) -> None:
    """Serve the built TypeScript UI (web-ui/dist) at "/". Any non-API path
    returns index.html so client-side routes like /scans/abc work on reload."""
    index = UI_DIST / "index.html"
    if not index.is_file():
        return  # UI not built: API only (use `npm run dev` in web-ui/)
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
        print("UI not built yet: run `npm install && npm run build` in web-ui/", flush=True)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
