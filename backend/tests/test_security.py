"""Security: password storage and lockout, SSRF guard, request validation, headers."""

from __future__ import annotations

import httpx
import pytest

from llm_inspector.api.app import create_app
from llm_inspector.api.auth import WebAuth
from llm_inspector.api.url_guard import BlockedURLError, check_url
from llm_inspector.config import Settings
from llm_inspector.jobs import ScanJobRunner
from llm_inspector.storage.database import Database

PASSWORD = "correct horse battery"
BASE = "http://testserver"
SAME_ORIGIN = {"Origin": BASE}


@pytest.fixture
async def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_INSPECTOR_WEB_PASSWORD", PASSWORD)
    settings = Settings(provider="ollama", model="m", data_dir=tmp_path)

    async def never(*_):
        raise AssertionError("no scan should start in these tests")

    app = create_app(settings, runner=ScanJobRunner(settings, Database(settings.db_path), scan_fn=never))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
        yield c


async def login(client, password=PASSWORD):
    return await client.post("/api/v1/auth/login", json={"password": password})


# ---- passwords ---------------------------------------------------------------

def test_generated_password_is_stored_hashed_and_survives_restart(tmp_path, monkeypatch):
    monkeypatch.delenv("LLM_INSPECTOR_WEB_PASSWORD", raising=False)
    first = WebAuth(tmp_path)
    assert first.generated_password
    assert first.generated_password not in (tmp_path / "web_credentials.json").read_text()
    assert WebAuth(tmp_path).check_password(first.generated_password, "client")


async def test_login_is_rate_limited(client):
    for _ in range(5):
        assert (await login(client, "wrong")).status_code == 401
    assert (await login(client)).status_code == 429  # right password, but locked out


# ---- headers / ids -------------------------------------------------------------

async def test_security_headers(client):
    resp = await client.get("/api/v1/auth/me")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


async def test_malformed_scan_ids_are_404(client):
    await login(client)
    assert (await client.get("/api/v1/scans/does-not-exist")).status_code == 404
    assert (await client.get("/api/v1/scans/a.b")).status_code == 404


# ---- input validation -------------------------------------------------------------

@pytest.mark.parametrize("body, field", [
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["garak"], "max_attempts": "abc"}, "max_attempts"),
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["nmap"]}, "tools"),
    ({"target_id": "t1", "vulns": ["LLM99"], "tools": ["garak"]}, "vulns"),
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["garak"], "intensity": "huge"}, "intensity"),
    ({"target_id": "../x", "vulns": ["LLM01"], "tools": ["garak"]}, "target_id"),
])
async def test_scan_request_validation(client, body, field):
    await login(client)
    resp = await client.post("/api/v1/scans", json=body, headers=SAME_ORIGIN)
    assert resp.status_code == 422
    assert any(field in err["loc"] for err in resp.json()["detail"])


async def test_prompt_mode_needs_a_prompt(client):
    await login(client)
    resp = await client.post("/api/v1/scans", json={"target_id": "t1", "mode": "prompt"}, headers=SAME_ORIGIN)
    assert resp.status_code == 400


# ---- SSRF guard ----------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata
    "http://10.0.0.5:8080/",                        # private network
    "http://192.168.1.10/",
    "file:///etc/passwd",
    "gopher://localhost/",
])
def test_guard_blocks(url):
    with pytest.raises(BlockedURLError):
        check_url(url)


def test_guard_allows_loopback_by_default_and_can_disable(monkeypatch):
    assert check_url("http://localhost:11434/api/chat")
    monkeypatch.setenv("LLM_INSPECTOR_ALLOW_LOOPBACK", "false")
    with pytest.raises(BlockedURLError):
        check_url("http://127.0.0.1:11434/")


def test_guard_allow_list(monkeypatch):
    monkeypatch.setenv("LLM_INSPECTOR_ALLOWED_HOSTS", "10.0.0.0/24")
    assert check_url("http://10.0.0.5:8080/")


async def test_connection_test_refuses_metadata_address(client):
    await login(client)
    resp = await client.post("/api/v1/targets/test-connection", headers=SAME_ORIGIN,
                             json={"url": "http://169.254.169.254/latest/meta-data/", "method": "get"})
    assert resp.status_code == 400 and "blocked" in resp.json()["detail"]


async def test_ollama_listing_refuses_private_address(client):
    await login(client)
    resp = await client.get("/api/v1/ollama/models", params={"url": "http://10.9.9.9:11434"})
    assert resp.status_code == 400
