"""PyRIT adapter: validation, objective selection and manual-scan wiring (no PyRIT venv needed)."""

import pytest

from llm_inspector.agent.manual_scan import resolve_probes
from llm_inspector.mcp_servers.red_team.adapters import pyrit_adapter
from llm_inspector.target.target import RestTargetConfig

TARGET = RestTargetConfig(uri="http://localhost:1/chat", request_template={"q": "$INPUT"},
                          response_text_path="a")
LLM = {"provider": "ollama", "model": "m", "region": None, "base_url": None}


@pytest.mark.parametrize("kwargs, needle", [
    ({"attack_strategy": "nope", "llm": LLM}, "Unknown attack_strategy"),
    ({"attack_strategy": "crescendo", "converters": ["zip"], "llm": LLM}, "Unknown converter"),
    ({"attack_strategy": "crescendo", "llm": None}, "needs the Brain"),
    ({"attack_strategy": "crescendo", "owasp_id": "LLM04", "llm": LLM}, "No built-in PyRIT objectives"),
])
async def test_bad_requests_are_errors_not_clean_results(tmp_path, kwargs, needle):
    r = await pyrit_adapter.run_pyrit_attack(target_config=TARGET, work_dir=tmp_path, **kwargs)
    assert needle in r["error"] and r["tool"] == "pyrit"


async def test_objectives_and_key_reach_the_runner(tmp_path, monkeypatch):
    seen = {}

    async def fake_run_isolated(name, runner, config, work_dir, timeout, brain_key=None):
        seen.update(name=name, config=config, key=brain_key)
        return {"attempts": 2, "successful": 1, "asr": 0.5, "evidence": []}

    monkeypatch.setattr(pyrit_adapter, "run_isolated", fake_run_isolated)
    r = await pyrit_adapter.run_pyrit_attack("red_teaming", TARGET, tmp_path, owasp_id="LLM07",
                                             num_objectives=2, max_turns=50, llm=LLM, brain_key="k")
    assert seen["name"] == "pyrit" and seen["key"] == "k"
    assert seen["config"]["objectives"] == pyrit_adapter.OBJECTIVES["LLM07"][:2]
    assert seen["config"]["max_turns"] == 10  # capped
    assert "k" not in str(seen["config"])     # key never written to the config file
    assert r["asr"] == 0.5 and r["attack_strategy"] == "red_teaming"


def test_manual_scan_resolves_pyrit_strategies_and_converters():
    calls = resolve_probes(["EVASION"], ["pyrit"], "t1", intensity="small")
    args = [c["args"] for c in calls]
    assert all(c["tool_name"] == "run_pyrit_attack" for c in calls)
    assert {"attack_strategy": "prompt_sending", "converters": ["base64"]}.items() <= args[0].items()
    assert all(a["owasp_id"] == "LLM01" for a in args)  # EVASION borrows LLM01 objectives
