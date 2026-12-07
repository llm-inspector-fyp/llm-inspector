"""UC-01 accounts (register, verify email, login) and FR-03 per-user targets and scans."""

from __future__ import annotations

import pytest

from llm_inspector.api import accounts
from llm_inspector.api.app import create_app
from tests.test_api import BASE, SAME_ORIGIN, env, fake_scan  # noqa: F401  (env is a fixture)

import httpx
from llm_inspector.jobs import ScanJobRunner

TARGET = {"url": "http://localhost:11434/api/chat", "name": "bot", "authorized_by": "me",
          "body_template": {"input": "$INPUT"}, "response_path": "response"}


def client_for(settings, db):
    app = create_app(settings, runner=ScanJobRunner(settings, db, scan_fn=fake_scan()))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=SAME_ORIGIN)


async def signup(c, email, monkeypatch):
    monkeypatch.setenv("LLM_INSPECTOR_SHOW_VERIFICATION_CODE", "1")
    monkeypatch.delenv("LLM_INSPECTOR_SMTP_HOST", raising=False)  # never send real email from tests
    r = await c.post("/api/v1/auth/register", json={"name": "A", "email": email, "password": "password123"})
    assert r.status_code == 201 and r.json()["user"]["emailVerified"] is False
    return r.json()["demoCode"]


@pytest.mark.asyncio
async def test_register_verify_login(env, monkeypatch):
    settings, db, _ = env
    async with client_for(settings, db) as c:
        code = await signup(c, "a@x.io", monkeypatch)
        assert (await c.post("/api/v1/auth/register", json={"name": "B", "email": "A@x.io", "password": "password123"})).status_code == 409
        login = {"email": "a@x.io", "password": "password123"}
        assert (await c.post("/api/v1/auth/login", json=login)).status_code == 403  # not verified yet
        assert (await c.post("/api/v1/auth/verify-email", json={"email": "a@x.io", "code": "000000"})).status_code == 400
        assert (await c.post("/api/v1/auth/verify-email", json={"email": "a@x.io", "code": code})).status_code == 204
        assert (await c.post("/api/v1/auth/login", json={**login, "password": "wrong-password"})).status_code == 401
        r = await c.post("/api/v1/auth/login", json=login)
        assert r.status_code == 200 and r.json()["email"] == "a@x.io"
        assert (await c.get("/api/v1/auth/me")).json()["name"] == "A"


def test_verification_link_carries_the_email_and_code(monkeypatch):
    """The link in the email is opened from a mail app, so it must identify the
    account by itself; otherwise the page posts an empty email and gets a 404."""
    monkeypatch.setenv("LLM_INSPECTOR_APP_URL", "http://localhost:4200/")
    link = accounts.verify_url("a+b@x.io", "123456")
    assert link == "http://localhost:4200/verify-email?email=a%2Bb%40x.io&code=123456"
    assert link in accounts._code_email_html("a+b@x.io", "123456", with_mascot=False)


@pytest.mark.asyncio
async def test_users_only_see_their_own_targets_and_scans(env, monkeypatch):
    settings, db, legacy_target = env
    async with client_for(settings, db) as alice, client_for(settings, db) as bob:
        for c, email in ((alice, "alice@x.io"), (bob, "bob@x.io")):
            code = await signup(c, email, monkeypatch)
            await c.post("/api/v1/auth/verify-email", json={"email": email, "code": code})
            assert (await c.post("/api/v1/auth/login", json={"email": email, "password": "password123"})).status_code == 200
        tid = (await alice.post("/api/v1/targets", json=TARGET)).json()["target_id"]
        assert [t["id"] for t in (await alice.get("/api/v1/targets")).json()] == [tid]
        assert (await bob.get("/api/v1/targets")).json() == []  # neither alice's nor the admin's old target
        scan = {"target_id": tid, "mode": "manual", "vulns": ["LLM01"], "tools": ["garak"], "intensity": "very_small"}
        assert (await bob.post("/api/v1/scans", json=scan)).status_code == 404
        job = (await alice.post("/api/v1/scans", json=scan)).json()["job_id"]
        assert (await bob.post(f"/api/v1/scans/{job}/cancel")).status_code == 404
        assert all(s["target_id"] != tid for s in (await bob.get("/api/v1/scans")).json())
        assert (await bob.post("/api/v1/scans", json={**scan, "target_id": legacy_target})).status_code == 404


@pytest.mark.asyncio
async def test_target_profile_generate_and_approve(env, monkeypatch):
    settings, db, _ = env
    async with client_for(settings, db) as c:
        code = await signup(c, "p@x.io", monkeypatch)
        await c.post("/api/v1/auth/verify-email", json={"email": "p@x.io", "code": code})
        await c.post("/api/v1/auth/login", json={"email": "p@x.io", "password": "password123"})
        tid = (await c.post("/api/v1/targets", json=TARGET)).json()["target_id"]
        assert (await c.get(f"/api/v1/targets/{tid}/profile")).json() is None
        body = {"targetType": "chatbot", "selectedFeatures": ["pii"], "context": {"purpose": "Answers order questions."}}
        assert (await c.post(f"/api/v1/targets/{tid}/profile/generate", json={**body, "context": {"purpose": "short"}})).status_code == 422
        draft = (await c.post(f"/api/v1/targets/{tid}/profile/generate", json=body)).json()
        assert draft["approved"] is False and draft["profile"]  # no Brain LLM in tests: template fallback
        saved = (await c.put(f"/api/v1/targets/{tid}/profile", json={**draft, "profile": "Edited."})).json()
        assert saved["approved"] and saved["profile"] == "Edited."
        assert (await c.get(f"/api/v1/targets/{tid}/profile")).json()["profile"] == "Edited."
        assert (await c.get("/api/v1/targets/nope1/profile")).status_code == 404


@pytest.mark.asyncio
async def test_delete_target(env, monkeypatch):
    """UC-02: the owner can delete a target; nobody else can even see it."""
    settings, db, _ = env
    async with client_for(settings, db) as alice, client_for(settings, db) as bob:
        for c, email in ((alice, "del-a@x.io"), (bob, "del-b@x.io")):
            code = await signup(c, email, monkeypatch)
            await c.post("/api/v1/auth/verify-email", json={"email": email, "code": code})
            await c.post("/api/v1/auth/login", json={"email": email, "password": "password123"})
        tid = (await alice.post("/api/v1/targets", json=TARGET)).json()["target_id"]
        await alice.put(f"/api/v1/targets/{tid}/profile", json={
            "targetType": "chatbot", "selectedFeatures": [], "profile": "A profile.",
            "context": {"purpose": "Answers order questions."}})

        assert (await bob.delete(f"/api/v1/targets/{tid}")).status_code == 404
        assert [t["id"] for t in (await alice.get("/api/v1/targets")).json()] == [tid]

        assert (await alice.delete(f"/api/v1/targets/{tid}")).status_code == 204
        assert (await alice.get("/api/v1/targets")).json() == []
        assert (await alice.get(f"/api/v1/targets/{tid}/profile")).status_code == 404
        assert (await alice.delete(f"/api/v1/targets/{tid}")).status_code == 404


@pytest.mark.asyncio
async def test_delete_target_refuses_while_a_scan_runs(env, monkeypatch):
    settings, db, _ = env
    async with client_for(settings, db) as c:
        code = await signup(c, "del-r@x.io", monkeypatch)
        await c.post("/api/v1/auth/verify-email", json={"email": "del-r@x.io", "code": code})
        await c.post("/api/v1/auth/login", json={"email": "del-r@x.io", "password": "password123"})
        tid = (await c.post("/api/v1/targets", json=TARGET)).json()["target_id"]
        scan = {"target_id": tid, "mode": "manual", "vulns": ["LLM01"], "tools": ["garak"], "intensity": "very_small"}
        job = (await c.post("/api/v1/scans", json=scan)).json()["job_id"]
        db.update_job(job, status="running")
        r = await c.delete(f"/api/v1/targets/{tid}")
        assert r.status_code == 409 and "running scan" in r.json()["detail"]
        db.update_job(job, status="succeeded")
        assert (await c.delete(f"/api/v1/targets/{tid}")).status_code == 204


@pytest.mark.asyncio
async def test_edit_target(env, monkeypatch):
    """UC-02: editing keeps the id, the created_at and the saved API key."""
    settings, db, _ = env
    async with client_for(settings, db) as alice, client_for(settings, db) as bob:
        for c, email in ((alice, "ed-a@x.io"), (bob, "ed-b@x.io")):
            code = await signup(c, email, monkeypatch)
            await c.post("/api/v1/auth/verify-email", json={"email": email, "code": code})
            await c.post("/api/v1/auth/login", json={"email": email, "password": "password123"})
        secret = {**TARGET, "headers": {"Content-Type": "application/json", "Authorization": "Bearer real-key"}}
        tid = (await alice.post("/api/v1/targets", json=secret)).json()["target_id"]
        created_at = db.get_target(tid)["created_at"]

        edited = {**secret, "name": "renamed bot", "body_template": {"model": "qwen2.5:0.5b", "input": "$INPUT"},
                  "headers": {"Content-Type": "application/json", "Authorization": "Bearer ••••••••"}}
        assert (await bob.put(f"/api/v1/targets/{tid}", json=edited)).status_code == 404
        assert (await alice.put(f"/api/v1/targets/{tid}", json=edited)).status_code == 200

        after = db.get_target(tid)
        assert after["name"] == "renamed bot" and after["created_at"] == created_at
        assert after["rest_config"]["request_template"]["model"] == "qwen2.5:0.5b"
        assert after["rest_config"]["headers"]["Authorization"] == "Bearer real-key"  # masked value kept the key

        listed = (await alice.get("/api/v1/targets")).json()
        assert [t["id"] for t in listed] == [tid] and listed[0]["name"] == "renamed bot"
        assert (await alice.put("/api/v1/targets/nope1", json=edited)).status_code == 404
