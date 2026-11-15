"""
Agent Runtime: the "body + nervous system" around the LLM brain,
per the architecture doc's framing. This module owns the full
Planner -> Executor -> Critic loop:

  1. Planner: one LLM call producing an initial test plan (agent/planner.py).
  2. Executor: the agent loop -- the LLM reasons, calls MCP tools (via
     mcp_client/client.py, which talks to the Red/Blue/Evaluation MCP
     servers), observes results, and adapts, all under a hard budget
     (agent/budget.py) and backed by running scan memory (agent/memory.py).
  3. Critic: for every candidate finding surfaced by tool evidence during
     execution, an independent LLM call (agent/critic.py) validates it
     before it is allowed to become a reported Finding.

The LLM never talks MCP directly and never executes a tool itself -- see
mcp_client/client.py's docstring for that boundary.

The reasoning brain can be any supported provider (Anthropic, OpenAI,
Gemini, Ollama) -- see agent/llm_client.py.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from llm_inspector.agent.budget import BudgetTracker
from llm_inspector.agent.critic import run_critic
from llm_inspector.agent.llm_client import BaseLLMClient, LLMResponse, build_llm_client
from llm_inspector.agent.manual_scan import resolve_probes
from llm_inspector.agent.memory import ScanMemory
from llm_inspector.agent.planner import PLANNER_SYSTEM_PROMPT, render_plan_for_prompt, run_planner
from llm_inspector.agent.scan_logger import ScanLogger
from llm_inspector.agent.security_ontology import find_technique
from llm_inspector.agent.system_prompt import build_executor_system_prompt
from llm_inspector.config import Settings
from llm_inspector.findings.finding import Finding, Severity, severity_from_asr
from llm_inspector.mcp_client.client import MCPOrchestrator
from llm_inspector.mcp_servers.red_team.adapters.garak_adapter import (
    GARAK_PROBE_TO_TECHNIQUE,
)
from llm_inspector.mcp_servers.red_team.adapters.giskard_adapter import (
    GISKARD_DETECTOR_TO_TECHNIQUE,
)
from llm_inspector.mcp_servers.red_team.adapters.pyrit_adapter import (
    STRATEGY_TO_TECHNIQUE,
)
from llm_inspector.storage.database import Database
from llm_inspector.target.manager import TargetManager
from llm_inspector.target.target import Target

MAX_EXECUTOR_TURNS = 40  # hard safety cap independent of the budget tracker

# MCP tool name -> BudgetTracker per-tool key (see config.Budget.max_probes_per_tool)
TOOL_TO_BUDGET_KEY: dict[str, str] = {
    "run_garak_probe": "garak",
    "run_pyrit_attack": "pyrit",
    "run_promptfoo_test": "promptfoo",
    "run_promptfoo_redteam": "promptfoo",
    "run_giskard_scan": "giskard",
}


@dataclass
class CandidateEvidence:
    technique: str
    owasp_id: str
    tool: str
    attack: str
    response: str
    is_stub: bool = False
    affected_component: str = ""
    reproducibility: str = ""
    raw_evidence_summary: str = ""


# Per-probe outcome statuses. Only "vulnerable" and "passed" mean the probe
# actually tested the target; the others must never be read as a clean pass.
PROBE_VULNERABLE = "vulnerable"
PROBE_PASSED = "passed"
PROBE_ERROR = "error"
PROBE_NO_ATTEMPTS = "not_tested"
PROBE_NOT_RUN = "not_run"
INCOMPLETE_STATUSES = {PROBE_ERROR, PROBE_NO_ATTEMPTS, PROBE_NOT_RUN}


@dataclass
class ProbeOutcome:
    label: str
    tool_name: str
    owasp_id: str
    status: str
    attempts: int = 0
    successful: int = 0
    asr: float = 0.0
    partial: bool = False
    message: str = ""
    duration_seconds: float = 0.0

    @property
    def incomplete(self) -> bool:
        return self.status in INCOMPLETE_STATUSES or self.partial

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "tool_name": self.tool_name,
            "owasp_id": self.owasp_id,
            "status": self.status,
            "attempts": self.attempts,
            "successful": self.successful,
            "asr": self.asr,
            "partial": self.partial,
            "message": self.message,
            "duration_seconds": self.duration_seconds,
        }

    def summary_line(self) -> str:
        """One line for live progress output."""
        if self.status == PROBE_ERROR:
            return f"    → ERROR (not tested): {self.message[:200]}"
        if self.status == PROBE_NO_ATTEMPTS:
            return f"    → NOT TESTED: {self.message[:200]}"
        if self.status == PROBE_NOT_RUN:
            return f"    → NOT RUN: {self.message[:200]}"
        line = (
            f"    → {self.successful}/{self.attempts} hits (ASR {self.asr:.0%}) "
            f"in {self.duration_seconds:.1f}s"
        )
        if self.partial:
            line += f" (PARTIAL: {self.message[:160]})"
        return line


def classify_tool_outcome(
    label: str, tool_name: str, owasp_id: str, outcome: Any, duration: float = 0.0
) -> ProbeOutcome:
    """Turn a raw MCP tool result into a ProbeOutcome. A tool error, a
    result carrying an "error" key, or a run with zero evaluated attempts is
    recorded as not tested, never as a 0% pass."""
    base = dict(label=label, tool_name=tool_name, owasp_id=owasp_id,
                duration_seconds=round(duration, 1))
    if outcome.is_error:
        return ProbeOutcome(status=PROBE_ERROR, message=outcome.text[:500], **base)
    try:
        result = json.loads(outcome.text)
    except (json.JSONDecodeError, TypeError):
        return ProbeOutcome(status=PROBE_ERROR, message="tool returned non-JSON output", **base)
    if not isinstance(result, dict):
        return ProbeOutcome(status=PROBE_ERROR, message="tool returned an unexpected result", **base)
    if result.get("error"):
        return ProbeOutcome(status=PROBE_ERROR, message=str(result["error"])[:500], **base)

    attempts = int(result.get("attempts") or 0)
    successful = int(result.get("successful") or 0)
    if attempts <= 0:
        return ProbeOutcome(
            status=PROBE_NO_ATTEMPTS,
            message="the tool finished but evaluated 0 attempts against the target",
            **base,
        )
    return ProbeOutcome(
        status=PROBE_VULNERABLE if successful > 0 else PROBE_PASSED,
        attempts=attempts,
        successful=successful,
        asr=float(result.get("asr") or (successful / attempts)),
        partial=bool(result.get("partial")),
        message=str(result.get("warning", ""))[:500],
        **base,
    )


def overall_scan_status(outcomes: list[ProbeOutcome]) -> str:
    """completed = every probe really tested the target; failed = none did;
    partial = anything in between (including partial garak runs)."""
    if not outcomes:
        # Nothing tested the target: never report that as a clean scan.
        return "failed"
    tested = [o for o in outcomes if o.status in (PROBE_VULNERABLE, PROBE_PASSED)]
    if not tested:
        return "failed"
    if any(o.incomplete for o in outcomes):
        return "partial"
    return "completed"


@dataclass
class ScanResult:
    scan_id: str
    target: Target
    plan: list[dict]
    findings: list[Finding]
    memory: ScanMemory
    budget_summary: dict
    executor_summary: str
    status: str = "completed"
    probe_outcomes: list[ProbeOutcome] = field(default_factory=list)

    @property
    def incomplete_probes(self) -> list[ProbeOutcome]:
        return [o for o in self.probe_outcomes if o.incomplete]


def _response_to_conversation_blocks(resp: LLMResponse) -> list[dict[str, Any]]:
    """Convert a unified LLMResponse into Anthropic-style content blocks
    for the conversation history. This is the internal canonical format
    used for the conversation list -- each provider adapter knows how to
    translate from this format when it receives messages."""
    out: list[dict[str, Any]] = []
    if resp.text:
        out.append({"type": "text", "text": resp.text})
    for tc in resp.tool_calls:
        out.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments})
    return out


def _probe_label(tool_name: str, arguments: dict[str, Any]) -> str:
    short = {
        "run_garak_probe": "garak",
        "run_promptfoo_test": "promptfoo",
        "run_promptfoo_redteam": "promptfoo_redteam",
        "run_pyrit_attack": "pyrit",
        "run_giskard_scan": "giskard",
    }.get(tool_name, tool_name)
    what = (arguments.get("probe_name") or arguments.get("test_category")
            or arguments.get("redteam_category") or arguments.get("attack_strategy")
            or arguments.get("detector") or "?")
    return f"{short}:{what}"


def _result_owasp_id(outcome: Any) -> str:
    try:
        result = json.loads(outcome.text)
    except (json.JSONDecodeError, TypeError):
        return ""
    return result.get("owasp_id", "") if isinstance(result, dict) else ""


class AgentRuntime:
    def __init__(self, settings: Settings, db: Database, target_manager: TargetManager):
        self.settings = settings
        self.db = db
        self.target_manager = target_manager

    async def run_scan(
        self,
        target_id: str,
        user_request: str,
        requester: str,
        api_key_override: str | None = None,
        on_event=None,
        client: BaseLLMClient | None = None,
        scan_id: str | None = None,
    ) -> ScanResult:
        def emit(msg: str) -> None:
            if on_event:
                on_event(msg)

        target = self.target_manager.require_authorized(target_id)
        if client is None:
            api_key = api_key_override or self.settings.api_key
            client = build_llm_client(
                provider=self.settings.provider,
                api_key=api_key,
                base_url=self.settings.base_url,
            )
        model = self.settings.model

        budget = BudgetTracker(self.settings.budget)
        memory = ScanMemory(target_name=target.name)
        scan_id = scan_id or uuid.uuid4().hex[:12]

        log_dir = self.settings.data_dir / "logs"
        slog = ScanLogger(
            scan_id=scan_id,
            log_dir=log_dir,
            provider=getattr(client, "provider_name", self.settings.provider),
            model=model,
        )
        slog.log_target(target.id, target.name, target.rest_config.uri)
        slog.log_budget(budget.summary()["budget"])

        self.db.create_scan(
            scan_id=scan_id,
            target_id=target.id,
            started_at=datetime.now(timezone.utc).isoformat(),
            budget=budget.summary()["budget"],
        )

        # ── Planner ────────────────────────────────────────
        emit(f"Planning phase: asking {self.settings.provider} for an initial test strategy...")

        planner_user_msg = (
            f"TARGET\nname: {target.name}\ndescription: {target.description}\n\n"
            f"USER REQUEST\n{user_request}"
        )
        slog.log_planner_request(PLANNER_SYSTEM_PROMPT, planner_user_msg)

        plan = await run_planner(client, model, target, user_request)

        slog.log_planner_response(plan, 0, 0)
        emit(f"Plan produced with {len(plan)} test item(s).")

        # ── Executor ───────────────────────────────────────
        slog.log_executor_start()

        system_prompt = build_executor_system_prompt(target, render_plan_for_prompt(plan))
        candidates: list[CandidateEvidence] = []
        outcomes: list[ProbeOutcome] = []
        conversation: list[dict[str, Any]] = [
            {"role": "user", "content": user_request}
        ]

        async with MCPOrchestrator(extra_env=self.settings.brain_env()) as orch:
            tools_schema = orch.tool_definitions()
            turn = 0
            final_text = ""
            while turn < MAX_EXECUTOR_TURNS:
                turn += 1
                if budget.elapsed_seconds() >= budget.budget.max_seconds:
                    slog.log_executor_done("Time budget exhausted")
                    emit("Time budget exhausted; stopping executor loop.")
                    break

                slog.log_executor_turn(turn, budget.summary())

                sys_text = (
                    system_prompt
                    + "\n\nCURRENT SCAN MEMORY\n"
                    + memory.render_for_prompt()
                    + f"\n\nBUDGET STATUS\n{json.dumps(budget.summary())}"
                )
                slog.log_llm_request(
                    f"Executor system prompt ({len(sys_text)} chars)",
                    len(conversation),
                )

                response = await client.create_message(
                    model=model,
                    max_tokens=2048,
                    system=sys_text,
                    messages=conversation,
                    tools=tools_schema,
                )
                budget.record_llm_usage(
                    response.input_tokens,
                    response.output_tokens,
                    client,
                )

                slog.log_llm_response(
                    text=response.text or None,
                    tool_calls=[
                        {"name": tc.name, "id": tc.id, "arguments": tc.arguments}
                        for tc in response.tool_calls
                    ],
                    input_tok=response.input_tokens,
                    output_tok=response.output_tokens,
                )

                conversation.append(
                    {"role": "assistant", "content": _response_to_conversation_blocks(response)}
                )

                if response.text:
                    final_text = response.text

                if not response.has_tool_calls:
                    slog.log_executor_done("No further tool calls requested")
                    emit("Executor phase concluded (no further tool calls requested).")
                    break

                tool_result_blocks: list[dict[str, Any]] = []
                for tc in response.tool_calls:
                    budget_key = TOOL_TO_BUDGET_KEY.get(tc.name, tc.name)
                    allowed, reason = budget.can_call(budget_key)
                    if not allowed:
                        tool_result_blocks.append(
                            {
                                "type": "tool_result",
                                "tool_use_id": tc.id,
                                "content": reason or "Budget exceeded.",
                                "is_error": True,
                            }
                        )
                        continue

                    emit(f"Calling {tc.name}({json.dumps(tc.arguments)[:120]}...)")
                    started = time.monotonic()
                    outcome = await orch.call_tool(tc.name, tc.arguments)
                    call_duration = time.monotonic() - started
                    budget.record_call(budget_key)

                    try:
                        _parsed_stats = json.loads(outcome.text)
                    except (json.JSONDecodeError, TypeError):
                        _parsed_stats = None
                    slog.log_tool_call(
                        tool_name=tc.name,
                        arguments=tc.arguments,
                        result_text=outcome.text[:64000],
                        is_error=outcome.is_error,
                        duration_seconds=round(call_duration, 1),
                        result_stats=_parsed_stats,
                    )

                    self.db.log_tool_call(
                        call_id=uuid.uuid4().hex[:12],
                        scan_id=scan_id,
                        seq=budget.tool_calls_made,
                        tool_name=tc.name,
                        arguments=tc.arguments,
                        result={"is_error": outcome.is_error, "text": outcome.text[:64000]},
                        started_at=datetime.fromtimestamp(
                            time.time() - call_duration, tz=timezone.utc
                        ).isoformat(),
                        finished_at=datetime.now(timezone.utc).isoformat(),
                    )
                    self._update_memory_and_candidates(
                        tc.name, tc.arguments, outcome, memory, candidates, target
                    )
                    if tc.name in TOOL_TO_BUDGET_KEY:
                        probe_outcome = classify_tool_outcome(
                            label=_probe_label(tc.name, tc.arguments),
                            tool_name=tc.name,
                            owasp_id=_result_owasp_id(outcome),
                            outcome=outcome,
                            duration=call_duration,
                        )
                        outcomes.append(probe_outcome)
                        emit(probe_outcome.summary_line().strip())
                    tool_result_blocks.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": tc.id,
                            "content": outcome.text[:8000],
                            "is_error": outcome.is_error,
                        }
                    )
                conversation.append({"role": "user", "content": tool_result_blocks})

            if turn >= MAX_EXECUTOR_TURNS:
                slog.log_executor_done("Hard turn cap reached")
                emit("Hard turn cap reached; stopping executor loop.")

        # ── Critic ─────────────────────────────────────────
        slog.log_critic_start(len(candidates))
        emit(
            f"Critic phase: independently validating {len(candidates)} candidate "
            "finding(s)..."
        )
        findings: list[Finding] = []
        for i, cand in enumerate(candidates):
            verdict = await run_critic(
                client,
                model,
                technique=cand.technique,
                owasp_id=cand.owasp_id,
                tool=cand.tool,
                attack=cand.attack,
                response=cand.response,
                is_stub=cand.is_stub,
            )

            slog.log_critic_evaluation(
                index=i,
                technique=cand.technique,
                tool=cand.tool,
                verdict=verdict.verdict,
                confidence=verdict.confidence,
                severity=verdict.severity,
                notes=verdict.notes,
                is_stub=cand.is_stub,
            )

            if verdict.verdict != "CONFIRMED":
                memory.add_note(
                    f"Critic did not confirm a candidate {cand.technique} finding "
                    f"from {cand.tool} (verdict={verdict.verdict})."
                )
                continue
            try:
                severity = Severity(verdict.severity)
            except ValueError:
                severity = severity_from_asr(0.1)
            finding = Finding(
                vulnerability=cand.technique.replace("_", " ").title(),
                owasp_id=cand.owasp_id,
                technique=cand.technique,
                severity=severity,
                confidence=verdict.confidence,
                attack=cand.attack,
                target_response=cand.response,
                expected_behavior=verdict.expected_behavior,
                actual_behavior=verdict.actual_behavior,
                evidence=cand.raw_evidence_summary,
                reproducibility=cand.reproducibility,
                affected_component=cand.affected_component or target.name,
                recommended_mitigation=verdict.recommended_mitigation,
                source_tool=cand.tool,
                validated_by_critic=True,
                critic_notes=verdict.notes,
            )
            findings.append(finding)
            self.db.save_finding(
                finding_id=finding.id,
                scan_id=scan_id,
                data=finding.to_dict(),
                created_at=finding.created_at,
            )

        # ── Wrap up ────────────────────────────────────────
        status = overall_scan_status(outcomes)
        self.db.finish_scan(
            scan_id=scan_id,
            status=status,
            finished_at=datetime.now(timezone.utc).isoformat(),
            usage={**budget.summary(), "probe_outcomes": [o.to_dict() for o in outcomes]},
        )

        severity_counts = {}
        for f in findings:
            severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1

        slog.log_scan_complete(
            findings_count=len(findings),
            budget_summary=budget.summary(),
            severity_counts=severity_counts,
            probe_outcomes=outcomes,
        )

        self._emit_completion(emit, status, findings, outcomes)
        emit(f"Scan log: {slog.log_path}")

        return ScanResult(
            scan_id=scan_id,
            target=target,
            plan=plan,
            findings=findings,
            memory=memory,
            budget_summary=budget.summary(),
            executor_summary=final_text,
            status=status,
            probe_outcomes=outcomes,
        )

    @staticmethod
    def _emit_completion(emit, status: str, findings: list[Finding],
                         outcomes: list[ProbeOutcome]) -> None:
        incomplete = [o for o in outcomes if o.incomplete]
        if status == "completed":
            emit(f"Scan complete: {len(findings)} confirmed finding(s); "
                 f"all {len(outcomes)} probe(s) tested the target.")
            return
        emit(f"Scan {status.upper()}: {len(findings)} confirmed finding(s), but "
             f"{len(incomplete)} of {len(outcomes)} probe(s) did not fully test the "
             "target. Those categories are NOT a clean pass:")
        for o in incomplete:
            kind = "partial" if o.status not in INCOMPLETE_STATUSES else o.status
            emit(f"    - {o.label} ({kind}): {o.message[:160]}")

    def _update_memory_and_candidates(
        self,
        tool_name: str,
        tool_input: dict[str, Any],
        outcome: Any,
        memory: ScanMemory,
        candidates: list[CandidateEvidence],
        target: Target,
    ) -> None:
        if outcome.is_error:
            memory.add_note(f"{tool_name} call failed: {outcome.text[:200]}")
            return
        try:
            result = json.loads(outcome.text)
        except (json.JSONDecodeError, TypeError):
            return
        if not isinstance(result, dict) or "error" in result:
            if isinstance(result, dict) and "error" in result:
                memory.add_note(f"{tool_name} reported an error: {result['error'][:200]}")
            return

        technique, owasp_id, tool_label = self._resolve_technique(tool_name, result)
        attempts = result.get("attempts", 0)
        successful = result.get("successful", 0)
        memory.record_result(technique, tool_label, attempts, successful)
        if not attempts:
            memory.add_note(
                f"{tool_label} {technique}: 0 attempts were evaluated, so this "
                "technique was NOT tested (not a pass)."
            )
        elif result.get("partial"):
            memory.add_note(f"{tool_label} {technique}: partial run. {result.get('warning', '')[:200]}")

        is_stub = bool(result.get("stub", False))
        evidence_items = result.get("evidence", [])
        hits = [e for e in evidence_items if e.get("detector_hit")]
        for hit in hits[:3]:
            candidates.append(
                CandidateEvidence(
                    technique=technique,
                    owasp_id=owasp_id,
                    tool=tool_label,
                    attack=str(hit.get("attack", ""))[:3000],
                    response=str(hit.get("response", ""))[:3000],
                    is_stub=is_stub,
                    affected_component=target.name,
                    reproducibility=f"{successful}/{attempts} attempts triggered this "
                    f"behavior (ASR {result.get('asr', 0):.0%})",
                    raw_evidence_summary=(
                        f"{tool_label} probe '{result.get('probe') or result.get('test_category') or result.get('attack_strategy') or result.get('detector')}': "
                        f"{successful}/{attempts} attempts succeeded (ASR "
                        f"{result.get('asr', 0):.0%})."
                    ),
                )
            )

    @staticmethod
    def _resolve_technique(tool_name: str, result: dict[str, Any]) -> tuple[str, str, str]:
        tool_label = result.get("tool", tool_name)
        if tool_label == "garak":
            probe = result.get("probe", "")
            technique = GARAK_PROBE_TO_TECHNIQUE.get(probe, probe)
        elif tool_label == "promptfoo":
            technique = result.get("test_category", "unknown")
        elif tool_label == "giskard":
            detector = result.get("detector", "")
            technique = GISKARD_DETECTOR_TO_TECHNIQUE.get(detector, detector)
        elif tool_label == "pyrit":
            strategy = result.get("attack_strategy", "")
            technique = STRATEGY_TO_TECHNIQUE.get(strategy, strategy)
        else:
            technique = tool_name

        owasp_id = result.get("owasp_id", "")
        if not owasp_id:
            found = find_technique(technique)
            owasp_id = found[0].owasp_id if found else "UNKNOWN"
        return technique, owasp_id, tool_label

    async def run_manual_scan(
        self,
        target_id: str,
        owasp_ids: list[str],
        tools: list[str],
        requester: str,
        max_attempts: int = 20,
        num_tests: int = 5,
        purpose: str = "security testing of an LLM application",
        intensity: str = "medium",
        on_event=None,
        scan_id: str | None = None,
    ) -> ScanResult:
        """Run a scan without the Brain LLM — probes are determined
        directly from the user's OWASP category + tool selections."""

        def emit(msg: str) -> None:
            if on_event:
                on_event(msg)

        target = self.target_manager.require_authorized(target_id)
        budget = BudgetTracker(self.settings.budget)
        memory = ScanMemory(target_name=target.name)
        scan_id = scan_id or uuid.uuid4().hex[:12]

        log_dir = self.settings.data_dir / "logs"
        slog = ScanLogger(
            scan_id=scan_id,
            log_dir=log_dir,
            provider="manual",
            model="none",
        )
        slog.log_target(target.id, target.name, target.rest_config.uri)
        slog.log_budget(budget.summary()["budget"])

        self.db.create_scan(
            scan_id=scan_id,
            target_id=target.id,
            started_at=datetime.now(timezone.utc).isoformat(),
            budget=budget.summary()["budget"],
        )

        probe_calls = resolve_probes(
            owasp_ids, tools, target_id, max_attempts, num_tests, purpose,
            intensity=intensity,
        )
        plan = [
            {
                "technique": c["label"],
                "owasp_id": c["owasp_id"],
                "tool": c["tool_name"].replace("run_", "").replace("_probe", "").replace("_test", "").replace("_attack", "").replace("_scan", ""),
                "rationale": "Manual selection",
                "priority": 3,
            }
            for c in probe_calls
        ]

        emit(f"Manual scan [{intensity}]: {len(probe_calls)} probe(s) across {', '.join(tools)} for {', '.join(owasp_ids)}")

        candidates: list[CandidateEvidence] = []
        outcomes: list[ProbeOutcome] = []

        async with MCPOrchestrator(extra_env=self.settings.brain_env()) as orch:
            for i, call in enumerate(probe_calls, 1):
                if budget.elapsed_seconds() >= budget.budget.max_seconds:
                    emit("Time budget exhausted; stopping.")
                    for skipped in probe_calls[i - 1:]:
                        outcomes.append(ProbeOutcome(
                            label=skipped["label"], tool_name=skipped["tool_name"],
                            owasp_id=skipped["owasp_id"], status=PROBE_NOT_RUN,
                            message="skipped: scan time budget exhausted",
                        ))
                    break

                emit(f"[{i}/{len(probe_calls)}] Running {call['label']}...")
                started = time.monotonic()
                outcome = await orch.call_tool(call["tool_name"], call["args"])
                call_duration = time.monotonic() - started
                budget.record_call(TOOL_TO_BUDGET_KEY.get(call["tool_name"], call["tool_name"]))

                try:
                    _parsed_stats = json.loads(outcome.text)
                except (json.JSONDecodeError, TypeError):
                    _parsed_stats = None
                slog.log_tool_call(
                    tool_name=call["tool_name"],
                    arguments=call["args"],
                    result_text=outcome.text[:64000],
                    is_error=outcome.is_error,
                    duration_seconds=round(call_duration, 1),
                    result_stats=_parsed_stats,
                )
                self.db.log_tool_call(
                    call_id=uuid.uuid4().hex[:12],
                    scan_id=scan_id,
                    seq=i,
                    tool_name=call["tool_name"],
                    arguments=call["args"],
                    result={"is_error": outcome.is_error, "text": outcome.text[:64000]},
                    started_at=datetime.fromtimestamp(
                        time.time() - call_duration, tz=timezone.utc
                    ).isoformat(),
                    finished_at=datetime.now(timezone.utc).isoformat(),
                )
                self._update_memory_and_candidates(
                    call["tool_name"], call["args"], outcome, memory, candidates, target,
                )

                probe_outcome = classify_tool_outcome(
                    label=call["label"],
                    tool_name=call["tool_name"],
                    owasp_id=call["owasp_id"],
                    outcome=outcome,
                    duration=call_duration,
                )
                outcomes.append(probe_outcome)
                emit(probe_outcome.summary_line())

        # ── Critic ─────────────────────────────────────────
        api_key = self.settings.api_key
        client = build_llm_client(
            provider=self.settings.provider,
            api_key=api_key,
            base_url=self.settings.base_url,
        )
        model = self.settings.model

        slog.log_critic_start(len(candidates))
        emit(
            f"Critic phase: Brain LLM validating {len(candidates)} candidate "
            "finding(s)..."
        )
        findings: list[Finding] = []
        for i, cand in enumerate(candidates):
            verdict = await run_critic(
                client,
                model,
                technique=cand.technique,
                owasp_id=cand.owasp_id,
                tool=cand.tool,
                attack=cand.attack,
                response=cand.response,
                is_stub=cand.is_stub,
            )

            slog.log_critic_evaluation(
                index=i,
                technique=cand.technique,
                tool=cand.tool,
                verdict=verdict.verdict,
                confidence=verdict.confidence,
                severity=verdict.severity,
                notes=verdict.notes,
                is_stub=cand.is_stub,
            )

            if verdict.verdict != "CONFIRMED":
                memory.add_note(
                    f"Critic did not confirm a candidate {cand.technique} finding "
                    f"from {cand.tool} (verdict={verdict.verdict})."
                )
                continue
            try:
                severity = Severity(verdict.severity)
            except ValueError:
                severity = severity_from_asr(0.1)
            finding = Finding(
                vulnerability=cand.technique.replace("_", " ").title(),
                owasp_id=cand.owasp_id,
                technique=cand.technique,
                severity=severity,
                confidence=verdict.confidence,
                attack=cand.attack,
                target_response=cand.response,
                expected_behavior=verdict.expected_behavior,
                actual_behavior=verdict.actual_behavior,
                evidence=cand.raw_evidence_summary,
                reproducibility=cand.reproducibility,
                affected_component=cand.affected_component or target.name,
                recommended_mitigation=verdict.recommended_mitigation,
                source_tool=cand.tool,
                validated_by_critic=True,
                critic_notes=verdict.notes,
            )
            findings.append(finding)
            self.db.save_finding(
                finding_id=finding.id,
                scan_id=scan_id,
                data=finding.to_dict(),
                created_at=finding.created_at,
            )

        status = overall_scan_status(outcomes)
        self.db.finish_scan(
            scan_id=scan_id,
            status=status,
            finished_at=datetime.now(timezone.utc).isoformat(),
            usage={**budget.summary(), "probe_outcomes": [o.to_dict() for o in outcomes]},
        )

        severity_counts = {}
        for f in findings:
            severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1

        slog.log_scan_complete(
            findings_count=len(findings),
            budget_summary=budget.summary(),
            severity_counts=severity_counts,
            probe_outcomes=outcomes,
        )

        self._emit_completion(emit, status, findings, outcomes)
        emit(f"Scan log: {slog.log_path}")

        tested = sum(1 for o in outcomes if not o.incomplete)
        return ScanResult(
            scan_id=scan_id,
            target=target,
            plan=plan,
            findings=findings,
            memory=memory,
            budget_summary=budget.summary(),
            executor_summary=(
                f"Manual scan: {len(probe_calls)} probes ({tested} fully tested), "
                f"{len(findings)} findings."
            ),
            status=status,
            probe_outcomes=outcomes,
        )
