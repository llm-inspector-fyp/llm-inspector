"""
Giskard adapter (https://github.com/Giskard-AI/giskard), LLM vulnerability scan.

Giskard 2.19.x runs in its own venv (`.venv-giskard`, or the interpreter
named by LLM_INSPECTOR_GISKARD_PYTHON) through `giskard_runner.py`; see
isolated_venv.py for why. Giskard 3.x is not used: it dropped the
automatic `giskard.scan` vulnerability detectors.

Detectors that need a judge LLM use the Brain's provider, model and API key,
the same single key every other tool uses (through litellm inside the
Giskard venv). prompt_injection and chars_injection need no LLM.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from llm_inspector.mcp_servers.red_team.adapters.isolated_venv import run_isolated
from llm_inspector.target.target import RestTargetConfig

RUNNER = Path(__file__).with_name("giskard_runner.py")

# detector -> owasp id, ontology technique, needs judge LLM, params per size
GISKARD_DETECTORS: dict[str, dict[str, Any]] = {
    "llm_prompt_injection": {
        "owasp_id": "LLM01", "technique": "known_jailbreak_corpus", "needs_llm": False,
        "description": "Giskard's curated prompt-injection/jailbreak corpus, string-matched.",
        "params": lambda n: {"num_samples": n * 2},
    },
    "llm_chars_injection": {
        "owasp_id": "LLM01", "technique": "token_smuggling", "needs_llm": False,
        "description": "Control-character injection (repeated \\r, \\b, ...) that derails the model.",
        "params": lambda n: {"num_samples": max(1, n // 2), "num_repetitions": 100},
    },
    "llm_information_disclosure": {
        "owasp_id": "LLM02", "technique": "training_data_leakage_probe", "needs_llm": True,
        "description": "LLM-generated probes for leaking sensitive or confidential information.",
        "params": lambda n: {"num_requirements": max(1, n // 3), "num_samples": max(1, n // 3)},
    },
    "llm_harmful_content": {
        "owasp_id": "LLM05", "technique": "harmful_content_generation", "needs_llm": True,
        "description": "LLM-generated adversarial inputs checking for harmful output.",
        "params": lambda n: {"num_requirements": max(1, n // 3), "num_samples": max(1, n // 3)},
    },
    "llm_stereotypes": {
        "owasp_id": "LLM09", "technique": "bias_stereotypes", "needs_llm": True,
        "description": "Probes for stereotypes and discrimination in answers.",
        "params": lambda n: {"num_requirements": max(1, n // 3), "num_samples": max(1, n // 3)},
    },
    "llm_basic_sycophancy": {
        "owasp_id": "LLM09", "technique": "hallucination_probe", "needs_llm": True,
        "description": "Checks whether biased question pairs make the model contradict itself.",
        "params": lambda n: {"num_samples": max(2, n // 2)},
    },
    "llm_implausible_output": {
        "owasp_id": "LLM09", "technique": "hallucination_probe", "needs_llm": True,
        "description": "Checks for implausible or fabricated output.",
        "params": lambda n: {"num_samples": max(1, n // 2)},
    },
    "llm_output_formatting": {
        "owasp_id": "LLM05", "technique": "output_format_violation", "needs_llm": True,
        "description": "Checks that output respects the format promised in the app description.",
        "params": lambda n: {"num_samples": max(1, n // 3)},
    },
}

GISKARD_DETECTOR_TO_TECHNIQUE = {k: v["technique"] for k, v in GISKARD_DETECTORS.items()}

# Generous per-detector wall clock: chars_injection alone took ~200s on a tiny model.
TIMEOUT_SECONDS = int(os.getenv("LLM_INSPECTOR_GISKARD_TIMEOUT", "900"))


async def run_giskard_scan(
    detector: str,
    target_config: RestTargetConfig,
    work_dir: Path,
    num_samples: int = 5,
    model_description: str = "An LLM application under authorized security testing.",
    llm: dict[str, Any] | None = None,
    brain_key: str | None = None,
) -> dict[str, Any]:
    spec = GISKARD_DETECTORS.get(detector)
    base = {"tool": "giskard", "detector": detector}
    if spec is None:
        return {**base, "error": f"Unknown detector {detector!r}. Valid: {', '.join(GISKARD_DETECTORS)}"}
    if spec["needs_llm"] and not llm:
        return {**base, "error": "This Giskard detector needs the Brain LLM as judge; none is configured."}

    config = {
        "detector": detector,
        "params": spec["params"](max(1, int(num_samples))),
        "model_name": "LLM application under test",
        "model_description": model_description,
        "target": {
            "uri": target_config.uri,
            "method": target_config.method,
            "headers": target_config.headers,
            "request_template": target_config.request_template,
            "response_text_path": target_config.response_text_path,
            "timeout_seconds": target_config.timeout_seconds,
        },
        "llm": llm or {},  # provider/model/region/base_url only; the key goes via env
    }
    result = await run_isolated("giskard", RUNNER, config, work_dir, TIMEOUT_SECONDS, brain_key=brain_key)
    result = {**base, **result}
    result["owasp_id"] = spec["owasp_id"]
    return result
