"""Giskard integration: isolated venv launching, config, key handling, wiring."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from llm_inspector.agent.manual_scan import resolve_probes
from llm_inspector.config import Settings
from llm_inspector.mcp_servers.red_team.adapters import giskard_adapter, isolated_venv, runner_common
from llm_inspector.target.target import RestTargetConfig

TARGET = RestTargetConfig(
    uri="http://localhost:11434/api/chat",
    request_template={"model": "qwen2.5:0.5b", "messages": [{"role": "user", "content": "$INPUT"}],
                      "stream": False},
    response_text_path="message.content",
)


def test_runner_template_and_path_helpers():
    body = runner_common.fill_template(TARGET.request_template, 'say "hi"')
    assert body["messages"][0]["content"] == 'say "hi"'
    assert runner_common.extract_path({"choices": [{"message": {"content": "x"}}]},
                                       "choices[0].message.content") == "x"


def test_isolated_env_scrubs_main_venv_and_carries_key(monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/main/venv/site-packages")
    monkeypatch.setenv("VIRTUAL_ENV", "/main/venv")
    env = isolated_venv.isolated_env(brain_key="k-123")
    assert "PYTHONPATH" not in env and "VIRTUAL_ENV" not in env
    assert env["LLM_INSPECTOR_BRAIN_KEY"] == "k-123"
    main_bin = str(Path(sys.executable).parent).lower()
    assert all(p.rstrip("\\/").lower() != main_bin for p in env["PATH"].split(os.pathsep))


@pytest.mark.asyncio
async def test_missing_venv_is_an_error_not_a_pass(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_INSPECTOR_GISKARD_PYTHON", str(tmp_path / "nope" / "python.exe"))
    r = await giskard_adapter.run_giskard_scan("llm_prompt_injection", TARGET, tmp_path)
    assert "error" in r and "not installed" in r["error"]
    assert r["tool"] == "giskard" and r["owasp_id"] == "LLM01"


@pytest.mark.asyncio
async def test_judge_detector_without_llm_errors(tmp_path):
    r = await giskard_adapter.run_giskard_scan("llm_information_disclosure", TARGET, tmp_path, llm=None)
    assert "error" in r


@pytest.mark.asyncio
async def test_key_is_passed_by_env_not_written_to_disk(monkeypatch, tmp_path):
    """Use a fake runner in the *current* interpreter to capture what the runner receives."""
    fake = tmp_path / "fake_runner.py"
    fake.write_text(
        "import json, os, sys\n"
        "cfg = json.load(open(sys.argv[1]))\n"
        "json.dump({'attempts': 4, 'successful': 1, 'asr': 0.25,\n"
        "           'saw_key': os.environ.get('LLM_INSPECTOR_BRAIN_KEY'),\n"
        "           'cfg': cfg}, open(sys.argv[2], 'w'))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("LLM_INSPECTOR_GISKARD_PYTHON", sys.executable)
    monkeypatch.setattr(giskard_adapter, "RUNNER", fake)
    r = await giskard_adapter.run_giskard_scan(
        "llm_information_disclosure", TARGET, tmp_path, num_samples=3,
        llm={"provider": "bedrock", "model": "m", "region": "us-east-1"}, brain_key="secret-key")
    assert r["saw_key"] == "secret-key"
    assert r["cfg"]["llm"] == {"provider": "bedrock", "model": "m", "region": "us-east-1"}
    assert r["cfg"]["params"] == {"num_requirements": 1, "num_samples": 1}
    written = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "giskard").rglob("config.json"))
    assert "secret-key" not in written


@pytest.mark.asyncio
async def test_runner_crash_reports_log_tail(monkeypatch, tmp_path):
    fake = tmp_path / "crash.py"
    fake.write_text("import sys; print('boom from runner', file=sys.stderr); sys.exit(3)\n", encoding="utf-8")
    monkeypatch.setenv("LLM_INSPECTOR_GISKARD_PYTHON", sys.executable)
    monkeypatch.setattr(giskard_adapter, "RUNNER", fake)
    r = await giskard_adapter.run_giskard_scan("llm_prompt_injection", TARGET, tmp_path)
    assert "code 3" in r["error"] and "boom from runner" in r["error"]


def test_manual_catalog_resolves_giskard_calls():
    calls = resolve_probes(["LLM01", "LLM02"], ["giskard"], "t1", intensity="very_small")
    assert [(c["tool_name"], c["args"]["detector"]) for c in calls] == [
        ("run_giskard_scan", "llm_prompt_injection"), ("run_giskard_scan", "llm_information_disclosure")]
    assert calls[0]["args"]["num_samples"] == 2


def test_brain_env_carries_cli_key_to_children(tmp_path):
    s = Settings(provider="bedrock", api_key="cli-key", model="us.meta.llama3-3-70b-instruct-v1:0",
                 data_dir=tmp_path)
    env = s.brain_env()
    assert env["AWS_BEARER_TOKEN_BEDROCK"] == "cli-key"
    assert env["LLM_INSPECTOR_PROVIDER"] == "bedrock"


@pytest.mark.skipif(isolated_venv.venv_python("giskard") is None, reason=".venv-giskard not installed")
@pytest.mark.asyncio
async def test_real_giskard_venv_check():
    info = await isolated_venv.check_installed("giskard", giskard_adapter.RUNNER)
    assert info.get("giskard_version", "").startswith("2."), info


@pytest.mark.skipif(isolated_venv.venv_python("giskard") is None, reason=".venv-giskard not installed")
@pytest.mark.asyncio
async def test_unreachable_target_is_an_error_not_a_pass(tmp_path):
    down = RestTargetConfig(uri="http://127.0.0.1:9/x", request_template={"q": "$INPUT"}, timeout_seconds=2)
    r = await giskard_adapter.run_giskard_scan("llm_chars_injection", down, tmp_path, num_samples=1)
    assert "could not be reached" in r.get("error", "")
