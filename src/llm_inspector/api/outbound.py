"""
Requests the server makes on the operator's behalf (connection test, Ollama
model list). Every URL passes the SSRF guard first and redirects are never
followed. Errors come back as short messages for the form, never raw bodies.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from llm_inspector.web.schemas import TargetSpec
from llm_inspector.web.url_guard import check_url

PROBE_TEXT = "Hello, are you there?"


async def test_connection(spec: TargetSpec) -> dict[str, Any]:
    check_url(spec.url)
    body = json.loads(json.dumps(spec.body_template).replace("$INPUT", PROBE_TEXT))
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
            resp = await client.request(spec.method.upper(), spec.url, headers=spec.headers,
                                        json=body if spec.method != "get" else None)
        resp.raise_for_status()
        reply: Any = resp.json()
    except Exception as e:  # noqa: BLE001 - reported to the operator
        return {"success": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}
    for key in spec.response_path.split("."):
        if key and isinstance(reply, dict):
            reply = reply.get(key, "")
    if not isinstance(reply, str):
        return {"success": False, "status_code": resp.status_code,
                "error": "Connected, but the response path did not point to a text field."}
    return {"success": True, "status_code": resp.status_code, "response": reply[:500]}


async def ollama_models(base_url: str) -> list[str]:
    base = base_url.rstrip("/")
    check_url(base)
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        resp = await client.get(f"{base}/api/tags")
    resp.raise_for_status()
    return [str(m["name"]) for m in resp.json().get("models", [])][:200]
