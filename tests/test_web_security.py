"""Web UI security: login, API tokens, CSRF, SSRF guard, validation, headers."""

from __future__ import annotations

import pytest

from llm_inspector.web import app as web
from llm_inspector.web.auth import WebAuth
from llm_inspector.web.url_guard import BlockedURLError, check_url

PASSWORD = "correct horse battery"
TOKEN = "test-api-token"
SAME_ORIGIN = {"Origin": "http://localhost"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_INSPECTOR_WEB_PASSWORD", PASSWORD)
    monkeypatch.setenv("LLM_INSPECTOR_API_TOKEN", TOKEN)
    monkeypatch.setattr(web, "auth", WebAuth(tmp_path))
    web.app.config.update(TESTING=True)
    return web.app.test_client()


def login(client, password=PASSWORD):
    return client.post("/login", data={"password": password}, headers=SAME_ORIGIN)


# ---- authentication -------------------------------------------------------

def test_pages_redirect_to_login_and_api_returns_401(client):
    assert client.get("/").status_code == 302
    assert "/login" in client.get("/history").headers["Location"]
    assert client.get("/api/history").status_code == 401
    assert client.post("/scan", json={}, headers=SAME_ORIGIN).status_code == 401


def test_login_logout_flow(client):
    assert login(client, "wrong").status_code == 401
    assert login(client).status_code == 302
    assert client.get("/api/history").status_code == 200
    client.post("/logout", headers=SAME_ORIGIN)
    assert client.get("/api/history").status_code == 401


def test_login_is_rate_limited(client):
    for _ in range(5):
        login(client, "wrong")
    resp = login(client)  # right password, but locked out
    assert resp.status_code == 401 and b"Too many" in resp.data


def test_login_redirect_cannot_leave_the_site(client):
    resp = client.post("/login?next=//evil.example/x", data={"password": PASSWORD}, headers=SAME_ORIGIN)
    assert resp.headers["Location"] == "/"


def test_bearer_token(client):
    assert client.get("/api/history", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert client.get("/api/history", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_generated_password_is_stored_hashed(tmp_path, monkeypatch):
    monkeypatch.delenv("LLM_INSPECTOR_WEB_PASSWORD", raising=False)
    a = WebAuth(tmp_path)
    assert a.generated_password
    assert a.generated_password not in (tmp_path / "web_credentials.json").read_text()
    assert WebAuth(tmp_path).check_password(a.generated_password, "c")  # survives restart


# ---- CSRF / headers / ids ---------------------------------------------------

def test_cross_origin_post_is_blocked(client):
    login(client)
    resp = client.post("/scan", json={"target_id": "t1"}, headers={"Origin": "http://evil.example"})
    assert resp.status_code == 403


def test_security_headers(client):
    resp = client.get("/login")
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_unknown_or_malformed_scan_ids_are_404(client):
    login(client)
    assert client.get("/history/does-not-exist").status_code == 404
    assert client.get("/api/scan/..%2F..%2Fetc").status_code == 404


# ---- input validation ---------------------------------------------------------

@pytest.mark.parametrize("body, expect", [
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["garak"], "max_attempts": "abc"}, "max_attempts"),
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["nmap"]}, "unknown tools"),
    ({"target_id": "t1", "vulns": ["LLM99"], "tools": ["garak"]}, "unknown categories"),
    ({"target_id": "t1", "vulns": ["LLM01"], "tools": ["garak"], "intensity": "huge"}, "intensity"),
    ({"target_id": "t1", "mode": "prompt"}, "Prompt mode needs a prompt"),
    ({"target_id": "../x", "vulns": ["LLM01"], "tools": ["garak"]}, "target_id"),
])
def test_scan_request_validation(client, body, expect):
    login(client)
    resp = client.post("/scan", json=body, headers=SAME_ORIGIN)
    assert resp.status_code == 400
    assert expect in resp.get_json()["error"]


# ---- SSRF guard -------------------------------------------------------------------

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


def test_connection_test_endpoint_refuses_metadata_address(client):
    login(client)
    resp = client.post("/target/test-connection", headers=SAME_ORIGIN,
                       json={"url": "http://169.254.169.254/latest/meta-data/", "method": "get"})
    assert resp.status_code == 400 and "blocked" in resp.get_json()["error"]


def test_register_refuses_private_target(client):
    login(client)
    resp = client.post("/target/register", headers=SAME_ORIGIN, json={
        "name": "x", "url": "http://10.1.2.3/chat", "authorized_by": "me"})
    assert resp.status_code == 400
