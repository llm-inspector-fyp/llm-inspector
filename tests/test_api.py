"""FastAPI backend + scan job queue (fake scan function, no real tools)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from llm_inspector.api.app import create_app
from llm_inspector.config import Settings
from llm_inspector.jobs import ScanJobRunner
from llm_inspector.storage.database import Database
from llm_inspector.target.manager import TargetManager

PASSWORD = "api test password"
TOKEN = "api-test-token"
BASE = "http://testserver"
SAME_ORIGIN = {"Origin": BASE}
SCAN = {"target_id": "", "mode": "manual", "vulns": ["LLM01"], "tools": ["garak"], "intensity": "very_small"}


def fake_scan(delay: float = 0.0):
    async def run(job_id, request, on_event):
        on_event("probe 1 running")
        await asyncio.sleep(delay)
        on_event("probe 1 done")
        return {"scan_status": "completed", "findings": 1, "probes": 1, "incomplete": 0}
    return run


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_INSPECTOR_WEB_PASSWORD", PASSWORD)
    monkeypatch.setenv("LLM_INSPECTOR_API_TOKEN", TOKEN)
    settings = Settings(provider="ollama", model="m", data_dir=tmp_path)
    db = Database(settings.db_path)
    target = TargetManager(db).register(
        name="local", description="", uri="http://localhost:11434/api/chat", method="post",
        headers={}, request_template={"input": "$INPUT"}, response_text_path="response",
        authorized_by="tester", tags=[])
    return settings, db, target.id


def make_client(settings, db, delay=0.0, max_concurrent=2):
    runner = ScanJobRunner(settings, db, scan_fn=fake_scan(delay), max_concurrent=max_concurrent)
    app = create_app(settings, runner=runner)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE)
    return client, runner


async def login(client):
    r = await client.post("/api/v1/auth/login", json={"password": PASSWORD})
    assert r.status_code == 200


async def wait_status(db, job_id, wanted, timeout=5.0):
    for _ in range(int(timeout / 0.02)):
        job = db.get_job(job_id)
        if job and job["status"] == wanted:
            return job
        await asyncio.sleep(0.02)
    raise AssertionError(f"job {job_id} never reached {wanted}: {db.get_job(job_id)}")


# ---- auth ------------------------------------------------------------------

async def test_auth_required_and_login(env):
    client, _ = make_client(*env[:2])
    async with client:
        assert (await client.get("/api/v1/catalog")).status_code == 401
        assert (await client.post("/api/v1/auth/login", json={"password": "no"})).status_code == 401
        await login(client)
        assert (await client.get("/api/v1/auth/me")).json() == {"user": "admin"}
        await client.post("/api/v1/auth/logout")
        assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_bearer_token_and_csrf(env):
    settings, db, target_id = env
    client, _ = make_client(settings, db)
    async with client:
        r = await client.get("/api/v1/scans", headers={"Authorization": f"Bearer {TOKEN}"})
        assert r.status_code == 200
        await login(client)
        r = await client.post("/api/v1/scans", json={**SCAN, "target_id": target_id},
                              headers={"Origin": "http://evil.example"})
        assert r.status_code == 403


async def test_catalog_and_validation(env):
    settings, db, target_id = env
    client, _ = make_client(settings, db)
    async with client:
        await login(client)
        cat = (await client.get("/api/v1/catalog")).json()
        assert "giskard" in {t["id"] for t in cat["tools"]}
        bad = await client.post("/api/v1/scans", headers=SAME_ORIGIN,
                                json={**SCAN, "target_id": target_id, "tools": ["nmap"]})
        assert bad.status_code == 422
        missing = await client.post("/api/v1/scans", headers=SAME_ORIGIN,
                                    json={**SCAN, "target_id": "nosuch"})
        assert missing.status_code == 404
        blocked = await client.post("/api/v1/targets", headers=SAME_ORIGIN, json={
            "name": "x", "url": "http://169.254.169.254/", "authorized_by": "me"})
        assert blocked.status_code == 400


# ---- jobs ------------------------------------------------------------------

async def test_scan_job_runs_and_streams_events(env):
    settings, db, target_id = env
    client, runner = make_client(settings, db)
    async with client:
        await login(client)
        r = await client.post("/api/v1/scans", headers=SAME_ORIGIN, json={**SCAN, "target_id": target_id})
        assert r.status_code == 202
        job_id = r.json()["job_id"]
        await runner.wait(job_id)
        assert db.get_job(job_id)["status"] == "succeeded"

        body = (await client.get(f"/api/v1/scans/{job_id}/events")).text
        assert "probe 1 done" in body and '"type": "result"' in body and "event: end" in body
        # reconnecting after the last seen event replays nothing new
        last = max(e["seq"] for e in db.list_job_events(job_id))
        tail = (await client.get(f"/api/v1/scans/{job_id}/events?after={last}")).text
        assert "probe" not in tail and "event: end" in tail

        listed = (await client.get("/api/v1/scans")).json()
        detail = (await client.get(f"/api/v1/scans/{job_id}")).json()
        assert detail["job"]["status"] == "succeeded"
        assert isinstance(listed, list)


async def test_cancel_and_retry(env):
    settings, db, target_id = env
    client, runner = make_client(settings, db, delay=5)
    async with client:
        await login(client)
        job_id = (await client.post("/api/v1/scans", headers=SAME_ORIGIN,
                                    json={**SCAN, "target_id": target_id})).json()["job_id"]
        await wait_status(db, job_id, "running")
        assert (await client.post(f"/api/v1/scans/{job_id}/cancel", headers=SAME_ORIGIN)).status_code == 200
        await runner.wait(job_id)
        assert db.get_job(job_id)["status"] == "cancelled"
        assert (await client.post(f"/api/v1/scans/{job_id}/cancel", headers=SAME_ORIGIN)).status_code == 409

        retry = await client.post(f"/api/v1/scans/{job_id}/retry", headers=SAME_ORIGIN)
        assert retry.status_code == 202 and retry.json()["job_id"] != job_id
        await runner.shutdown()


async def test_concurrency_limit_keeps_extra_jobs_queued(env):
    settings, db, target_id = env
    runner = ScanJobRunner(settings, db, scan_fn=fake_scan(5), max_concurrent=1)
    req = {**SCAN, "target_id": target_id}
    first, second = runner.submit(req), runner.submit(req)
    await wait_status(db, first, "running")
    await asyncio.sleep(0.1)
    assert db.get_job(second)["status"] == "queued"
    await runner.shutdown()


async def test_failed_scan_is_recorded(env):
    settings, db, target_id = env

    async def boom(job_id, request, on_event):
        raise RuntimeError("tool crashed")

    runner = ScanJobRunner(settings, db, scan_fn=boom)
    job_id = runner.submit({**SCAN, "target_id": target_id})
    await runner.wait(job_id)
    job = db.get_job(job_id)
    assert job["status"] == "failed" and "tool crashed" in job["error"]


def test_restart_marks_unfinished_jobs_interrupted(env):
    settings, db, target_id = env
    db.create_job("abc123", {**SCAN, "target_id": target_id}, "2026-01-01T00:00:00Z")
    db.update_job("abc123", status="running")
    db.create_scan("abc123", target_id, "2026-01-01T00:00:00Z", {})
    assert ScanJobRunner(settings, db).recover_interrupted() == 1
    assert db.get_job("abc123")["status"] == "interrupted"
    assert db.get_scan("abc123")["status"] == "interrupted"
