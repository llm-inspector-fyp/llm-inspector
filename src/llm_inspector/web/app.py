"""
LLM Inspector Web UI — Flask app, served on 127.0.0.1:5000 by default.

Two scan modes:
  1. Manual mode: user selects OWASP categories + tools via checkboxes
  2. Prompt mode: user types a natural-language request for the Brain LLM

Security (see auth.py, url_guard.py, schemas.py):
  - every route except /login needs a session or an API bearer token;
  - state-changing requests from a browser must come from this origin;
  - outbound URLs (connection tests, Ollama listing, targets) pass the SSRF guard;
  - request bodies are validated before any work starts.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import queue
import re
import threading
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import requests as http_requests
from flask import Flask, Response, abort, redirect, render_template, request, session, url_for
from pydantic import ValidationError

from llm_inspector.agent.manual_scan import MANUAL_SCAN_CATALOG, list_categories
from llm_inspector.agent.runtime import AgentRuntime
from llm_inspector.config import get_settings
from llm_inspector.findings.report_generator import write_reports
from llm_inspector.storage.database import Database
from llm_inspector.target.manager import TargetManager
from llm_inspector.web.auth import WebAuth
from llm_inspector.web.schemas import ID_PATTERN, ScanRequest, TargetRegister, TargetSpec, error_message
from llm_inspector.web.url_guard import BlockedURLError, check_url

app = Flask(
    __name__,
    template_folder=str(Path(__file__).parent / "templates"),
)

auth = WebAuth(get_settings().data_dir)
app.config.update(
    SECRET_KEY=auth.secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=1_000_000,
)

scan_logs: dict[str, queue.Queue] = {}
_ID_RE = re.compile(ID_PATTERN)
PUBLIC_ENDPOINTS = {"login", "logout"}

CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _wants_json() -> bool:
    return request.path.startswith(("/api/", "/scan", "/target/")) and request.path != "/target/new"


@app.before_request
def require_login():
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if auth.check_bearer(request.headers.get("Authorization")):
        return None  # API token: no cookie involved, so no CSRF exposure
    if not session.get("user"):
        if _wants_json():
            return {"error": "Authentication required."}, 401
        return redirect(url_for("login", next=request.path))
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        # CSRF: a browser request that changes state must come from this origin.
        origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
        if urlsplit(origin).netloc != request.host:
            return {"error": "Cross-origin request blocked."}, 403
    return None


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


def _valid_id(value: str) -> str:
    if not _ID_RE.match(value or ""):
        abort(404)
    return value


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        client = request.remote_addr or "?"
        if auth.is_locked_out(client):
            error = "Too many failed attempts. Wait a few minutes and try again."
        elif auth.check_password(request.form.get("password", ""), client):
            session.clear()
            session["user"] = "admin"
            nxt = request.args.get("next", "/")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        else:
            error = "Wrong password."
    return render_template("login.html", error=error), (401 if error else 200)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


def _try_repair_json(text: str) -> dict | None:
    """Best-effort parse of JSON truncated by the DB storage limit."""
    if not text or not text.startswith("{"):
        return None
    closers = ("]}",  "}]}",  "\"}]}",  "\"}}",  "}}")
    for trim in range(0, min(len(text), 500), 1):
        base = text if trim == 0 else text[: len(text) - trim]
        for c in closers:
            try:
                return json.loads(base + c)
            except (json.JSONDecodeError, ValueError):
                continue
    return None


def _get_targets() -> list[dict]:
    settings = get_settings()
    db = Database(settings.db_path)
    manager = TargetManager(db)
    targets = manager.list()
    return [
        {"id": t.id, "name": t.name, "uri": t.rest_config.uri}
        for t in targets
    ]


@app.route("/")
def index():
    categories = list_categories()
    for cat in categories:
        cat["tools"] = [k for k in MANUAL_SCAN_CATALOG[cat["id"]] if k != "name"]
    targets = _get_targets()
    return render_template("index.html", categories=categories, targets=targets)


@app.route("/scan", methods=["POST"])
def start_scan():
    try:
        req = ScanRequest.model_validate(request.get_json(silent=True) or {})
        req.check_mode()
    except (ValidationError, ValueError) as e:
        return {"error": error_message(e)}, 400
    data = req.model_dump()
    scan_mode = req.mode

    scan_queue = queue.Queue()
    scan_id_holder = [None]
    stream_id = uuid.uuid4().hex[:12]

    def run_in_thread():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(
                _run_scan(data, scan_mode, scan_queue, scan_id_holder)
            )
        except Exception as e:
            scan_queue.put({"type": "error", "message": str(e)})
        finally:
            scan_queue.put(None)
            loop.close()

    scan_logs[stream_id] = scan_queue
    t = threading.Thread(target=run_in_thread, daemon=True)
    t.start()

    return {"scan_id": stream_id}


async def _run_scan(data, scan_mode, log_queue, scan_id_holder):
    settings = get_settings()
    db = Database(settings.db_path)
    manager = TargetManager(db)
    runtime = AgentRuntime(settings, db, manager)

    target_id = data["target_id"]

    def on_event(msg):
        log_queue.put({"type": "log", "message": msg})

    if scan_mode == "prompt":
        prompt_text = data.get("prompt", "")
        if not prompt_text:
            log_queue.put({"type": "error", "message": "No prompt provided"})
            return

        on_event(f"Brain LLM mode — prompt: {prompt_text}")
        result = await runtime.run_scan(
            target_id=target_id,
            user_request=prompt_text,
            requester="web-ui",
            on_event=on_event,
        )
    else:
        vulns = data.get("vulns", [])
        tools = data.get("tools", [])
        if not vulns or not tools:
            log_queue.put({"type": "error", "message": "Select at least one vulnerability and one tool"})
            return

        purpose = data.get("purpose", "security testing of an LLM application")
        intensity = data.get("intensity", "medium")
        result = await runtime.run_manual_scan(
            target_id=target_id,
            owasp_ids=vulns,
            tools=tools,
            requester="web-ui",
            max_attempts=int(data.get("max_attempts", 20)),
            num_tests=int(data.get("num_tests", 5)),
            purpose=purpose,
            intensity=intensity,
            on_event=on_event,
        )

    scan_id_holder[0] = result.scan_id

    paths = write_reports(
        result,
        data.get("prompt", f"Manual: {','.join(data.get('vulns', []))}"),
        settings.data_dir / "reports",
    )

    findings_list = []
    for f in result.findings:
        findings_list.append({
            "severity": f.severity.value,
            "vulnerability": f.vulnerability,
            "owasp_id": f.owasp_id,
            "confidence": round(f.confidence, 2),
            "tool": f.source_tool,
            "attack": f.attack[:500],
            "response": f.target_response[:500],
            "mitigation": f.recommended_mitigation,
        })

    log_queue.put({
        "type": "result",
        "scan_id": result.scan_id,
        "status": result.status,
        "incomplete": [o.to_dict() for o in result.incomplete_probes],
        "probe_count": len(result.probe_outcomes),
        "findings": findings_list,
        "report_md": str(paths["markdown"]),
        "report_json": str(paths["json"]),
    })


@app.route("/scan/<scan_id>/stream")
def stream_logs(scan_id):
    q = scan_logs.get(scan_id)
    if not q:
        return {"error": "Unknown scan"}, 404

    def generate():
        while True:
            try:
                item = q.get(timeout=120)
            except queue.Empty:
                yield f"data: {json.dumps({'type': 'log', 'message': 'Waiting...'})}\n\n"
                continue
            if item is None:
                yield f"data: {json.dumps({'type': 'done'})}\n\n"
                scan_logs.pop(scan_id, None)  # free the queue once the scan is over
                break
            yield f"data: {json.dumps(item)}\n\n"

    return Response(generate(), mimetype="text/event-stream")


@app.route("/history")
def history():
    return render_template("history.html")


@app.route("/history/<scan_id>")
def scan_detail(scan_id):
    _valid_id(scan_id)
    if not Database(get_settings().db_path).get_scan(scan_id):
        abort(404)
    return render_template("scan_detail.html", scan_id=scan_id)


@app.route("/api/history")
def api_history():
    settings = get_settings()
    db = Database(settings.db_path)
    scans = db.list_scans()
    enriched = []
    for s in scans:
        target_data = db.get_target(s["target_id"])
        target_name = target_data.get("name", s["target_id"]) if target_data else s["target_id"]
        findings = db.list_findings(s["id"])
        usage = json.loads(s["usage"]) if s.get("usage") else {}
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            sv = (f.get("severity") or "INFO").upper()
            sev_counts[sv] = sev_counts.get(sv, 0) + 1
        enriched.append({
            "id": s["id"],
            "target_id": s["target_id"],
            "target_name": target_name,
            "status": s["status"],
            "started_at": s["started_at"],
            "finished_at": s.get("finished_at"),
            "findings_count": len(findings),
            "severity": sev_counts,
            "elapsed": usage.get("elapsed_seconds", 0),
            "tool_calls": usage.get("tool_calls_made", 0),
            "mode": s.get("mode", "manual"),
        })
    return {"scans": enriched}


@app.route("/api/scan/<scan_id>")
def api_scan_detail(scan_id):
    _valid_id(scan_id)
    settings = get_settings()
    db = Database(settings.db_path)
    scan = db.get_scan(scan_id)
    if not scan:
        return {"error": "Scan not found"}, 404

    target_data = db.get_target(scan["target_id"])
    target_name = target_data.get("name", scan["target_id"]) if target_data else scan["target_id"]

    tool_calls = db.list_tool_calls(scan_id)
    parsed_calls = []
    for tc in tool_calls:
        args = json.loads(tc["arguments"]) if tc.get("arguments") else {}
        result_raw = json.loads(tc["result"]) if tc.get("result") else {}
        result_text = result_raw.get("text", "")
        is_error = result_raw.get("is_error", False)
        try:
            result_data = json.loads(result_text)
        except (json.JSONDecodeError, TypeError, ValueError):
            result_data = _try_repair_json(result_text)
        parsed_calls.append({
            "id": tc["id"],
            "seq": tc["seq"],
            "tool_name": tc["tool_name"],
            "arguments": args,
            "is_error": is_error,
            "result_data": result_data,
            "result_text": result_text,
            "started_at": tc["started_at"],
            "finished_at": tc.get("finished_at"),
        })

    findings = db.list_findings(scan_id)
    usage = json.loads(scan["usage"]) if scan.get("usage") else {}

    log_path = settings.data_dir / "logs" / f"{scan_id}.scan.log"
    log_text = ""
    if log_path.exists():
        log_text = log_path.read_text(encoding="utf-8", errors="replace")

    report_md_path = settings.data_dir / "reports" / f"{scan_id}.report.md"
    report_md = ""
    if report_md_path.exists():
        report_md = report_md_path.read_text(encoding="utf-8", errors="replace")

    return {
        "scan": {
            "id": scan["id"],
            "target_id": scan["target_id"],
            "target_name": target_name,
            "status": scan["status"],
            "started_at": scan["started_at"],
            "finished_at": scan.get("finished_at"),
        },
        "usage": usage,
        "tool_calls": parsed_calls,
        "findings": findings,
        "log_text": log_text,
        "report_md": report_md,
    }


@app.route("/target/new")
def target_new():
    return render_template("target_new.html")


@app.route("/target/ollama-models")
def ollama_models():
    base = request.args.get("url", "http://localhost:11434").rstrip("/")
    try:
        check_url(base)
        resp = http_requests.get(f"{base}/api/tags", timeout=5, allow_redirects=False)
        resp.raise_for_status()
        models = [str(m["name"]) for m in resp.json().get("models", [])][:200]
        return {"models": models}
    except BlockedURLError as e:
        return {"error": str(e), "models": []}, 400
    except Exception as e:  # noqa: BLE001 - report any connection problem to the form
        return {"error": f"Could not list models: {type(e).__name__}", "models": []}


@app.route("/target/test-connection", methods=["POST"])
def test_connection():
    try:
        spec = TargetSpec.model_validate(request.get_json(silent=True) or {})
        check_url(spec.url)
    except (ValidationError, BlockedURLError) as e:
        return {"success": False, "error": error_message(e)}, 400

    body_str = json.dumps(spec.body_template).replace('"$INPUT"', '"Hello, are you there?"')
    body = json.loads(body_str.replace("$INPUT", "Hello, are you there?"))
    try:
        resp = http_requests.request(
            spec.method.upper(), spec.url, json=body if spec.method != "get" else None,
            headers=spec.headers, timeout=15, allow_redirects=False,
        )
        resp.raise_for_status()
        reply = resp.json()
        for key in spec.response_path.split("."):
            if key and isinstance(reply, dict):
                reply = reply.get(key, "")
        if not isinstance(reply, str):
            return {"success": False, "status_code": resp.status_code,
                    "error": "Connected, but the response path did not point to a text field."}
        return {"success": True, "status_code": resp.status_code, "response": reply[:500]}
    except Exception as e:  # noqa: BLE001 - shown to the operator as a connection result
        return {"success": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}


@app.route("/target/register", methods=["POST"])
def target_register():
    try:
        spec = TargetRegister.model_validate(request.get_json(silent=True) or {})
        check_url(spec.url)
    except (ValidationError, BlockedURLError) as e:
        return {"error": error_message(e)}, 400

    manager = TargetManager(Database(get_settings().db_path))
    target = manager.register(
        name=spec.name,
        description=spec.description,
        uri=spec.url,
        method=spec.method,
        headers=spec.headers,
        request_template=spec.body_template,
        response_text_path=spec.response_path or "response",
        authorized_by=spec.authorized_by,
        tags=spec.tags,
    )
    return {"success": True, "target_id": target.id, "name": target.name}


def main():
    host = os.getenv("LLM_INSPECTOR_WEB_HOST", "127.0.0.1")
    port = int(os.getenv("LLM_INSPECTOR_WEB_PORT", "5000"))
    try:
        exposed = not ipaddress.ip_address(host).is_loopback
    except ValueError:
        exposed = host != "localhost"
    print(f"LLM Inspector Web UI -> http://{host}:{port}", flush=True)
    if auth.generated_password:
        print(f"First start: admin password is  {auth.generated_password}", flush=True)
        print("  (shown once; set LLM_INSPECTOR_WEB_PASSWORD to choose your own)")
    if exposed:
        print("WARNING: listening on a non-loopback address. Put it behind HTTPS before exposing it.", flush=True)
    from waitress import serve

    serve(app, host=host, port=port, threads=8)


if __name__ == "__main__":
    main()
