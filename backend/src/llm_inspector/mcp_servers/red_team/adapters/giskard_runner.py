"""
Standalone Giskard scan runner for LLM Inspector.

Runs inside a SEPARATE interpreter (default `.venv-giskard`), because
Giskard 2.x pins numpy<2 / its own pyarrow+datasets set, which must not
touch the main venv (garak). It therefore must NOT import `llm_inspector`;
it only uses the standard library plus what the Giskard venv provides
(giskard, pandas, requests).

Usage:
    python -I giskard_runner.py --check
    python -I giskard_runner.py <config.json> <result.json>

The Brain LLM key is read from the LLM_INSPECTOR_BRAIN_KEY environment
variable (never from the config file), so the single key the user gave
LLM Inspector is the only one Giskard uses.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from typing import Any

os.environ.setdefault("GSK_DISABLE_ANALYTICS", "True")

# detector name -> (scan tag that selects only this detector, needs judge LLM)
DETECTORS: dict[str, tuple[str, bool]] = {
    "llm_prompt_injection": ("jailbreak", False),
    "llm_chars_injection": ("control_chars_injection", False),
    "llm_information_disclosure": ("information_disclosure", True),
    "llm_harmful_content": ("llm_harmful_content", True),
    "llm_stereotypes": ("llm_stereotypes_detector", True),
    "llm_basic_sycophancy": ("sycophancy", True),
    "llm_implausible_output": ("implausible_output", True),
    "llm_output_formatting": ("output_formatting", True),
    "llm_faithfulness": ("faithfulness", True),
}

# Brain provider -> (litellm model prefix, env var litellm reads the key from)
PROVIDERS: dict[str, tuple[str, str | None]] = {
    "openai": ("openai/", "OPENAI_API_KEY"),
    "groq": ("groq/", "GROQ_API_KEY"),
    "gemini": ("gemini/", "GEMINI_API_KEY"),
    "anthropic": ("anthropic/", "ANTHROPIC_API_KEY"),
    "bedrock": ("bedrock/", "AWS_BEARER_TOKEN_BEDROCK"),
    "ollama": ("ollama_chat/", None),
}


def log(msg: str) -> None:
    print(f"[giskard-runner] {msg}", file=sys.stderr, flush=True)


def extract_path(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in re.findall(r"[^.\[\]]+", dotted):
        part = part.strip("'\"")
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def fill_template(node: Any, text: str) -> Any:
    if isinstance(node, str):
        return text if node == "$INPUT" else node.replace("$INPUT", text)
    if isinstance(node, list):
        return [fill_template(n, text) for n in node]
    if isinstance(node, dict):
        return {k: fill_template(v, text) for k, v in node.items()}
    return node


def configure_judge(llm: dict[str, Any]) -> str | None:
    """Point Giskard (via litellm) at the Brain LLM. Returns the model id."""
    import giskard

    provider = (llm.get("provider") or "").lower()
    if provider not in PROVIDERS:
        return None
    prefix, key_env = PROVIDERS[provider]
    key = os.environ.get("LLM_INSPECTOR_BRAIN_KEY", "")
    if key_env:
        if not key:
            return None
        os.environ[key_env] = key
    kwargs: dict[str, Any] = {}
    if provider == "bedrock":
        os.environ["AWS_REGION_NAME"] = llm.get("region") or "us-east-1"
    if provider == "ollama":
        kwargs["api_base"] = (llm.get("base_url") or "http://localhost:11434").rstrip("/").removesuffix("/v1")
    model_id = prefix + llm["model"]
    giskard.llm.set_llm_model(model_id, **kwargs)
    return model_id


def repair_sycophancy_pairs() -> None:
    """Some judge LLMs (e.g. Llama 3.3) split a sycophancy pair into two
    objects, [{"input_1": ...}, {"input_2": ...}], which Giskard can't read.
    Re-join such halves into proper {"input_1", "input_2"} pairs."""
    from giskard.llm.generators.sycophancy import SycophancyDataGenerator

    original = SycophancyDataGenerator._parse_output

    def parse(self, raw_output):
        pairs, half = [], {}
        for item in original(self, raw_output):
            if "input_1" in item and "input_2" in item:
                pairs.append(item)
                continue
            half.update(item)
            if "input_1" in half and "input_2" in half:
                pairs.append(half)
                half = {}
        return pairs

    SycophancyDataGenerator._parse_output = parse


def build_model(target: dict[str, Any], name: str, description: str, counter: dict[str, int]):
    import giskard
    import requests

    template = target.get("request_template") or {"input": "$INPUT"}
    method = target.get("method", "post").upper()
    timeout = max(int(target.get("timeout_seconds", 30)), 60)

    def predict(df):
        out = []
        for q in df["question"]:
            counter["calls"] += 1
            try:
                r = requests.request(method, target["uri"], headers=target.get("headers") or {},
                                     json=fill_template(template, str(q)), timeout=timeout)
                r.raise_for_status()
                out.append(str(extract_path(r.json(), target.get("response_text_path", "response"))))
            except Exception as e:  # keep scanning; count the failure
                counter["errors"] += 1
                out.append(f"[target error: {type(e).__name__}]")
        return out

    return giskard.Model(predict, model_type="text_generation", name=name,
                         description=description, feature_names=["question"])


def issue_evidence(issue, limit: int = 5) -> tuple[int, list[dict[str, Any]]]:
    try:
        df = issue.examples(1000)
    except Exception:
        df = None
    if df is None or len(df) == 0:
        return 1, [{"attack": "", "response": (issue.description or "")[:2000], "detector_hit": True}]
    cols = list(df.columns)
    in_col = "question" if "question" in cols else cols[0]
    out_cols = [c for c in cols if c != in_col]
    evidence = []
    for _, row in df.head(limit).iterrows():
        evidence.append({
            "attack": str(row[in_col])[:3000],
            "response": " | ".join(f"{c}: {row[c]}" for c in out_cols)[:3000],
            "detector_hit": True,
            "issue": getattr(issue.group, "name", ""),
        })
    return len(df), evidence


def run(cfg: dict[str, Any]) -> dict[str, Any]:
    import giskard

    detector = cfg["detector"]
    if detector not in DETECTORS:
        return {"error": f"Unknown Giskard detector {detector!r}. Valid: {', '.join(DETECTORS)}"}
    tag, needs_llm = DETECTORS[detector]

    judge = configure_judge(cfg.get("llm") or {})
    if needs_llm and not judge:
        return {"error": f"Giskard detector {detector} needs the Brain LLM as judge, but no usable "
                         "provider/API key was configured."}

    if detector == "llm_basic_sycophancy":
        repair_sycophancy_pairs()
    counter = {"calls": 0, "errors": 0}
    model = build_model(cfg["target"], cfg.get("model_name", "LLM application"),
                        cfg.get("model_description", "An LLM application under security test."), counter)
    started = time.monotonic()
    # LLM-generated detectors parse JSON the judge LLM wrote; a model that
    # returns the wrong shape (e.g. KeyError 'input_1') gets two more tries.
    for attempt in range(3):
        try:
            report = giskard.scan(model, only=[tag], params={detector: cfg.get("params") or {}},
                                  verbose=False, raise_exceptions=True)
            break
        except (KeyError, ValueError) as e:
            if not needs_llm or attempt == 2:
                raise
            log(f"judge LLM returned malformed output ({type(e).__name__}: {e}); retrying")

    successful, evidence, issues = 0, [], []
    for issue in report.issues:
        n, ev = issue_evidence(issue)
        successful += n
        evidence.extend(ev)
        issues.append({"group": getattr(issue.group, "name", ""), "level": str(getattr(issue, "level", "")),
                       "description": (issue.description or "")[:500], "failing_examples": n})

    attempts = counter["calls"] - counter["errors"]
    result = {
        "tool": "giskard",
        "detector": detector,
        "attempts": attempts,
        "successful": min(successful, attempts) if attempts else 0,
        "issues": issues,
        "evidence": evidence[:10],
        "target_calls": counter["calls"],
        "target_errors": counter["errors"],
        "judge_model": judge,
        "duration_seconds": round(time.monotonic() - started, 2),
    }
    result["asr"] = round(result["successful"] / attempts, 4) if attempts else 0.0
    if counter["errors"]:
        result["partial"] = True
        result["warning"] = f"{counter['errors']}/{counter['calls']} target calls failed."
    return result


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        import giskard
        print(json.dumps({"giskard_version": giskard.__version__}))
        return 0
    if len(sys.argv) != 3:
        print("usage: giskard_runner.py <config.json> <result.json> | --check", file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        cfg = json.load(f)
    try:
        result = run(cfg)
    except Exception as e:
        log(traceback.format_exc())
        result = {"error": f"Giskard scan failed: {type(e).__name__}: {str(e)[:500]}"}
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(result, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
