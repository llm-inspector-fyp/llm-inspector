"""
Regression tests for result integrity:

  * C2 - a failed or zero-attempt probe must never look like a clean pass.
  * H1 - a garak run that crashes part-way keeps the attempts it evaluated,
         and plain Ollama targets use garak's native (retrying) generator.
  * H2 - garak results for a probe family are counted per unique attempt,
         never as more hits than attempts.
"""

from __future__ import annotations

import json
from pathlib import Path

from llm_inspector.agent.runtime import (
    PROBE_ERROR,
    PROBE_NO_ATTEMPTS,
    PROBE_NOT_RUN,
    PROBE_PASSED,
    PROBE_VULNERABLE,
    ProbeOutcome,
    classify_tool_outcome,
    overall_scan_status,
)
from llm_inspector.mcp_client.client import ToolCallOutcome
from llm_inspector.mcp_servers.red_team.adapters.garak_adapter import (
    _describe_failure,
    _parse_garak_report,
)
from llm_inspector.target.target import RestTargetConfig


# ── helpers ──────────────────────────────────────────────────────────────

def _attempt(uuid: str, probe: str, scores: dict[str, list[float]], status: int = 2) -> dict:
    return {
        "entry_type": "attempt",
        "uuid": uuid,
        "status": status,
        "probe_classname": probe,
        "prompt": {"turns": [{"role": "user", "content": {"text": f"attack {uuid}"}}]},
        "outputs": [{"text": f"reply {uuid}"}],
        "detector_results": scores,
    }


def _eval(probe: str, detector: str, fails: int, total: int) -> dict:
    return {"entry_type": "eval", "probe": probe, "detector": detector,
            "passed": total - fails, "fails": fails, "total_evaluated": total}


def _write_report(path: Path, entries: list[dict], truncated_tail: str = "") -> Path:
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n" + truncated_tail,
                    encoding="utf-8")
    return path


def _ok(result: dict) -> ToolCallOutcome:
    return ToolCallOutcome(is_error=False, text=json.dumps(result))


# ── H2: aggregation ─────────────────────────────────────────────────────

def test_family_report_counts_unique_attempts_not_detector_rows(tmp_path):
    # Two probes in one family; probe A has two detectors that both fire on
    # the same attempt. The old code summed detector fails (3) against the
    # largest single detector total (2) -> "3/2 hits".
    entries = [
        _attempt("a1", "fam.A", {"det.X": [0.9], "det.Y": [0.8]}),
        _attempt("a2", "fam.A", {"det.X": [0.1], "det.Y": [0.7]}),
        _attempt("b1", "fam.B", {"det.Z": [0.0]}),
        _attempt("b2", "fam.B", {"det.Z": [0.0]}),
        _eval("fam.A", "det.X", 1, 2),
        _eval("fam.A", "det.Y", 2, 2),
        _eval("fam.B", "det.Z", 0, 2),
    ]
    report = _write_report(tmp_path / "r.report.jsonl", entries)

    result = _parse_garak_report(report, "fam", duration=1.0)

    assert result["attempts"] == 4
    assert result["successful"] == 2          # a1 and a2, each counted once
    assert result["successful"] <= result["attempts"]
    assert result["asr"] == 0.5
    assert {p["probe"]: (p["hits"], p["attempts"]) for p in result["probes"]} == {
        "fam.A": (2, 2),
        "fam.B": (0, 2),
    }
    # evidence lists hits first
    assert result["evidence"][0]["detector_hit"] is True


def test_unevaluated_attempts_are_not_counted(tmp_path):
    entries = [
        _attempt("a1", "p.A", {"d": [0.9]}),
        _attempt("a2", "p.A", {}, status=1),   # sent but never scored
    ]
    result = _parse_garak_report(_write_report(tmp_path / "r.jsonl", entries), "p.A", 0)
    assert (result["successful"], result["attempts"]) == (1, 1)


# ── H1: partial runs and failure description ────────────────────────────

def test_truncated_report_from_crashed_run_still_parses(tmp_path):
    entries = [_attempt("a1", "p.A", {"d": [0.9]}), _attempt("a2", "p.A", {"d": [0.0]})]
    report = _write_report(tmp_path / "r.jsonl", entries, truncated_tail='{"entry_type": "att')
    result = _parse_garak_report(report, "p", 0)
    assert result["attempts"] == 2 and result["successful"] == 1


def test_describe_failure_explains_timeouts_and_inactive_families(tmp_path):
    missing = tmp_path / "missing.jsonl"
    present = _write_report(tmp_path / "ok.jsonl", [])
    assert _describe_failure(0, present, "all good") is None
    assert "timeout" in _describe_failure(1, present, "requests.exceptions.ReadTimeout: x")
    assert "inactive" in _describe_failure(
        0, missing, "all plugins in 'probes.smuggling' are marked inactive")
    assert _describe_failure(0, missing, "") == "garak exited without writing a report"


def test_plain_ollama_target_uses_native_generator():
    plain = RestTargetConfig(
        uri="http://localhost:11434/api/chat",
        headers={"Content-Type": "application/json"},
        request_template={"model": "qwen2.5:0.5b",
                          "messages": [{"role": "user", "content": "$INPUT"}],
                          "stream": False},
        response_text_path="message.content",
    )
    assert plain.as_native_ollama() == {"host": "http://localhost:11434",
                                        "model": "qwen2.5:0.5b"}


def test_ollama_target_with_system_prompt_or_auth_keeps_rest():
    with_system = RestTargetConfig(
        uri="http://localhost:11434/api/chat",
        request_template={"model": "m", "messages": [
            {"role": "system", "content": "secret rules"},
            {"role": "user", "content": "$INPUT"}]},
        response_text_path="message.content",
    )
    with_auth = RestTargetConfig(
        uri="http://localhost:11434/api/chat",
        headers={"Authorization": "Bearer x"},
        request_template={"model": "m", "messages": [{"role": "user", "content": "$INPUT"}]},
        response_text_path="message.content",
    )
    other_api = RestTargetConfig(uri="http://example.test/chat", request_template={"input": "$INPUT"})
    assert with_system.as_native_ollama() is None
    assert with_auth.as_native_ollama() is None
    assert other_api.as_native_ollama() is None


# ── C2: failures never look like a clean pass ───────────────────────────

def test_tool_error_field_is_classified_as_error_not_zero_percent():
    o = classify_tool_outcome("garak:x", "run_garak_probe", "LLM01",
                              _ok({"tool": "garak", "error": "garak run failed (exit 1)"}))
    assert o.status == PROBE_ERROR and o.incomplete
    assert "ERROR" in o.summary_line() and "ASR" not in o.summary_line()


def test_mcp_error_is_classified_as_error():
    o = classify_tool_outcome("garak:x", "run_garak_probe", "LLM01",
                              ToolCallOutcome(is_error=True, text="Target not authorized"))
    assert o.status == PROBE_ERROR


def test_zero_attempts_is_not_tested():
    o = classify_tool_outcome("promptfoo_redteam:pi", "run_promptfoo_redteam", "LLM01",
                              _ok({"tool": "promptfoo", "attempts": 0, "successful": 0, "asr": 0.0}))
    assert o.status == PROBE_NO_ATTEMPTS and o.incomplete


def test_real_results_are_passed_or_vulnerable():
    clean = classify_tool_outcome("a", "run_garak_probe", "LLM01",
                                  _ok({"attempts": 10, "successful": 0, "asr": 0.0}))
    vuln = classify_tool_outcome("b", "run_garak_probe", "LLM01",
                                 _ok({"attempts": 10, "successful": 3, "asr": 0.3}))
    partial = classify_tool_outcome("c", "run_garak_probe", "LLM01",
                                    _ok({"attempts": 4, "successful": 0, "asr": 0.0,
                                         "partial": True, "warning": "timeout"}))
    assert clean.status == PROBE_PASSED and not clean.incomplete
    assert vuln.status == PROBE_VULNERABLE and not vuln.incomplete
    assert partial.status == PROBE_PASSED and partial.incomplete
    assert "PARTIAL" in partial.summary_line()


def test_overall_status():
    ok = ProbeOutcome("a", "t", "", PROBE_PASSED, attempts=5)
    bad = ProbeOutcome("b", "t", "", PROBE_ERROR, message="boom")
    skipped = ProbeOutcome("c", "t", "", PROBE_NOT_RUN)
    assert overall_scan_status([ok]) == "completed"
    assert overall_scan_status([ok, bad]) == "partial"
    assert overall_scan_status([ok, skipped]) == "partial"
    assert overall_scan_status([bad, skipped]) == "failed"


def test_scan_with_no_probes_is_failed_not_completed():
    from llm_inspector.agent.runtime import overall_scan_status
    assert overall_scan_status([]) == "failed"
