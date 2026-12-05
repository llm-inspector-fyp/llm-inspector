"""
Read models shared by the JSON API and the legacy Flask pages:
scan summaries, scan detail, and the scan option catalog.
"""

from __future__ import annotations

import json
from typing import Any

from llm_inspector.agent.manual_scan import MANUAL_SCAN_CATALOG, SCAN_INTENSITIES
from llm_inspector.config import Settings
from llm_inspector.storage.database import Database

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TOOLS = {
    "garak": "Garak",
    "promptfoo": "Promptfoo (local)",
    "promptfoo_redteam": "Promptfoo Redteam (LLM)",
    "giskard": "Giskard Scan",
    "pyrit": "PyRIT (adaptive attacks)",
}


def catalog() -> dict[str, Any]:
    return {
        "categories": [
            {"id": cid, "name": info["name"], "tools": [k for k in info if k != "name"]}
            for cid, info in MANUAL_SCAN_CATALOG.items()
        ],
        "tools": [{"id": k, "name": v} for k, v in TOOLS.items()],
        "intensities": [
            {"id": k, "label": v.label, "description": v.description}
            for k, v in SCAN_INTENSITIES.items()
        ],
    }


def _target_name(db: Database, target_id: str) -> str:
    data = db.get_target(target_id)
    return data.get("name", target_id) if data else target_id


def scan_summaries(db: Database) -> list[dict[str, Any]]:
    jobs = {j["id"]: j for j in db.list_jobs()}
    out = []
    for s in db.list_scans():
        findings = db.list_findings(s["id"])
        usage = json.loads(s["usage"]) if s.get("usage") else {}
        counts = dict.fromkeys(SEVERITIES, 0)
        for f in findings:
            sev = (f.get("severity") or "INFO").upper()
            counts[sev] = counts.get(sev, 0) + 1
        job = jobs.get(s["id"])
        out.append({
            "id": s["id"],
            "target_id": s["target_id"],
            "target_name": _target_name(db, s["target_id"]),
            "status": s["status"],
            "job_status": job["status"] if job else None,
            "started_at": s["started_at"],
            "finished_at": s.get("finished_at"),
            "findings_count": len(findings),
            "severity": counts,
            "elapsed": usage.get("elapsed_seconds", 0),
            "tool_calls": usage.get("tool_calls_made", 0),
        })
    # queued jobs have no scan row yet; show them too
    for job in jobs.values():
        if job["status"] == "queued" and not any(o["id"] == job["id"] for o in out):
            out.insert(0, {
                "id": job["id"], "target_id": job["request"]["target_id"],
                "target_name": _target_name(db, job["request"]["target_id"]),
                "status": "queued", "job_status": "queued", "started_at": job["created_at"],
                "finished_at": None, "findings_count": 0, "severity": dict.fromkeys(SEVERITIES, 0),
                "elapsed": 0, "tool_calls": 0,
            })
    return out


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def scan_detail(db: Database, settings: Settings, scan_id: str) -> dict[str, Any] | None:
    scan = db.get_scan(scan_id)
    job = db.get_job(scan_id)
    if not scan and not job:
        return None

    calls = []
    for tc in db.list_tool_calls(scan_id):
        raw = _parse_json(tc.get("result") or "") or {}
        text = raw.get("text", "")
        calls.append({
            "id": tc["id"], "seq": tc["seq"], "tool_name": tc["tool_name"],
            "arguments": _parse_json(tc.get("arguments") or "") or {},
            "is_error": raw.get("is_error", False),
            "result_data": _parse_json(text), "result_text": text,
            "started_at": tc["started_at"], "finished_at": tc.get("finished_at"),
        })

    def read(path):
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    return {
        "scan": {
            "id": scan_id,
            "target_id": (scan or {}).get("target_id") or job["request"]["target_id"],
            "target_name": _target_name(db, (scan or {}).get("target_id") or job["request"]["target_id"]),
            "status": scan["status"] if scan else job["status"],
            "started_at": (scan or {}).get("started_at") or job["created_at"],
            "finished_at": (scan or {}).get("finished_at"),
        },
        "job": {"status": job["status"], "error": job.get("error"), "request": job["request"]} if job else None,
        "usage": _parse_json((scan or {}).get("usage") or "") or {},
        "tool_calls": calls,
        "findings": db.list_findings(scan_id),
        "log_text": read(settings.data_dir / "logs" / f"{scan_id}.scan.log"),
        "report_md": read(settings.data_dir / "reports" / f"{scan_id}.report.md"),
    }
