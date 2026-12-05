"""
Scan job runner.

Each scan request becomes a job (job id == scan id). Jobs run as asyncio
tasks in the API process, at most LLM_INSPECTOR_MAX_CONCURRENT_SCANS at a
time; the rest wait in "queued". Every progress message is stored in the
`job_events` table, so a browser can reconnect (or a page reload can
replay) without losing anything.

Lifecycle:  queued -> running -> succeeded | failed | cancelled
            queued/running at shutdown -> interrupted (on next start)
Retry creates a new job from the same request.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from llm_inspector.config import Settings
from llm_inspector.storage.database import Database

ACTIVE_STATUSES = ("queued", "running")
TERMINAL_STATUSES = ("succeeded", "failed", "cancelled", "interrupted")

ScanFn = Callable[[str, dict[str, Any], Callable[[str], None]], Any]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScanJobRunner:
    def __init__(self, settings: Settings, db: Database, scan_fn: ScanFn | None = None,
                 max_concurrent: int | None = None) -> None:
        self.settings = settings
        self.db = db
        self._scan_fn = scan_fn or self._run_real_scan
        limit = max_concurrent or int(os.getenv("LLM_INSPECTOR_MAX_CONCURRENT_SCANS", "2"))
        self._slots = asyncio.Semaphore(limit)
        self._tasks: dict[str, asyncio.Task] = {}

    # ---- public API --------------------------------------------------------
    def recover_interrupted(self) -> int:
        """Mark jobs that were queued/running when the process stopped."""
        stale = self.db.list_jobs(ACTIVE_STATUSES)
        for job in stale:
            self.db.update_job(job["id"], status="interrupted", finished_at=_now(),
                               error="The server stopped before this scan finished. Retry it.")
            if self.db.get_scan(job["id"]):
                self.db.set_scan_status(job["id"], "interrupted", _now())
        return len(stale)

    def submit(self, request: dict[str, Any]) -> str:
        job_id = uuid.uuid4().hex[:12]
        self.db.create_job(job_id, request, _now())
        self._emit(job_id, {"type": "status", "status": "queued"})
        self._tasks[job_id] = asyncio.create_task(self._run(job_id, request))
        return job_id

    def cancel(self, job_id: str) -> bool:
        task = self._tasks.get(job_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    def retry(self, job_id: str) -> str | None:
        job = self.db.get_job(job_id)
        if not job or job["status"] not in ("failed", "cancelled", "interrupted"):
            return None
        return self.submit(job["request"])

    async def wait(self, job_id: str) -> None:
        task = self._tasks.get(job_id)
        if task:
            await asyncio.gather(task, return_exceptions=True)

    async def shutdown(self) -> None:
        for task in self._tasks.values():
            task.cancel()
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)

    # ---- internals ---------------------------------------------------------
    def _emit(self, job_id: str, data: dict[str, Any]) -> None:
        self.db.add_job_event(job_id, data, _now())

    async def _run(self, job_id: str, request: dict[str, Any]) -> None:
        try:
            async with self._slots:
                self.db.update_job(job_id, status="running", started_at=_now())
                self._emit(job_id, {"type": "status", "status": "running"})
                result = await self._scan_fn(
                    job_id, request, lambda msg: self._emit(job_id, {"type": "log", "message": msg})
                )
            self.db.update_job(job_id, status="succeeded", finished_at=_now())
            self._emit(job_id, {"type": "result", **(result or {})})
            self._emit(job_id, {"type": "status", "status": "succeeded"})
        except asyncio.CancelledError:
            self.db.update_job(job_id, status="cancelled", finished_at=_now())
            if self.db.get_scan(job_id):
                self.db.set_scan_status(job_id, "cancelled", _now())
            self._emit(job_id, {"type": "status", "status": "cancelled"})
        except Exception as e:  # noqa: BLE001 - any scan failure is recorded on the job
            message = f"{type(e).__name__}: {str(e)[:500]}"
            self.db.update_job(job_id, status="failed", finished_at=_now(), error=message)
            if self.db.get_scan(job_id):
                self.db.set_scan_status(job_id, "failed", _now())
            self._emit(job_id, {"type": "error", "message": message})
            self._emit(job_id, {"type": "status", "status": "failed"})
        finally:
            self._tasks.pop(job_id, None)

    async def _run_real_scan(self, job_id: str, request: dict[str, Any], on_event) -> dict[str, Any]:
        from llm_inspector.agent.runtime import AgentRuntime
        from llm_inspector.findings.report_generator import write_reports
        from llm_inspector.target.manager import TargetManager

        runtime = AgentRuntime(self.settings, self.db, TargetManager(self.db))
        if request["mode"] == "prompt":
            result = await runtime.run_scan(
                target_id=request["target_id"], user_request=request["prompt"],
                requester="api", on_event=on_event, scan_id=job_id,
            )
            title = request["prompt"]
        else:
            result = await runtime.run_manual_scan(
                target_id=request["target_id"], owasp_ids=request["vulns"], tools=request["tools"],
                requester="api", max_attempts=request["max_attempts"], num_tests=request["num_tests"],
                purpose=request["purpose"], intensity=request["intensity"],
                on_event=on_event, scan_id=job_id,
            )
            title = f"Manual: {', '.join(request['vulns'])}"
        write_reports(result, title, self.settings.data_dir / "reports")
        return {
            "scan_status": result.status,
            "findings": len(result.findings),
            "probes": len(result.probe_outcomes),
            "incomplete": len(result.incomplete_probes),
        }
