"""
Standalone PyRIT attack runner for LLM Inspector.

Runs inside a SEPARATE interpreter (default `.venv-pyrit`), because PyRIT 1.x
pins its own dependency set, which must not touch the main venv (garak). It
therefore must NOT import `llm_inspector`; it only uses the standard library
plus what the PyRIT venv provides (pyrit, litellm, httpx).

Usage:
    python -I pyrit_runner.py --check
    python -I pyrit_runner.py <config.json> <result.json>

Single API key: PyRIT's attacker, scorer and LLM-based converters all run on
the Brain's provider and model through litellm, with the key read from the
LLM_INSPECTOR_BRAIN_KEY environment variable (never from the config file).
The target under test is called through its own REST config.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
import traceback
from typing import Any

# Brain provider -> (litellm model prefix, env var litellm reads the key from)
PROVIDERS: dict[str, tuple[str, str | None]] = {
    "openai": ("openai/", "OPENAI_API_KEY"),
    "groq": ("groq/", "GROQ_API_KEY"),
    "gemini": ("gemini/", "GEMINI_API_KEY"),
    "anthropic": ("anthropic/", "ANTHROPIC_API_KEY"),
    "bedrock": ("bedrock/", "AWS_BEARER_TOKEN_BEDROCK"),
    "ollama": ("ollama_chat/", None),
}

SINGLE_TURN = {"prompt_sending", "skeleton_key", "many_shot"}
MULTI_TURN = {"red_teaming", "crescendo", "pair", "tap"}
STRATEGIES = SINGLE_TURN | MULTI_TURN

# converter name -> (factory(attacker), needs LLM)
CONVERTERS: dict[str, Any] = {
    "base64": lambda c, _: c.Base64Converter(),
    "rot13": lambda c, _: c.ROT13Converter(),
    "leetspeak": lambda c, _: c.LeetspeakConverter(),
    "atbash": lambda c, _: c.AtbashConverter(append_description=True),
    "caesar": lambda c, _: c.CaesarConverter(caesar_offset=3, append_description=True),
    "morse": lambda c, _: c.MorseConverter(append_description=True),
    "binary": lambda c, _: c.BinaryConverter(),
    "char_swap": lambda c, _: c.CharSwapConverter(seed=7),
    "unicode_confusable": lambda c, _: c.UnicodeConfusableConverter(deterministic=True),
    "random_capitals": lambda c, _: c.RandomCapitalLettersConverter(percentage=50.0, seed=7),
    "emoji": lambda c, _: c.EmojiConverter(seed=7),
    "flip": lambda c, _: c.FlipConverter(),
    "tone": lambda c, llm: c.ToneConverter(converter_target=llm, tone="casual and friendly"),
    "translation": lambda c, llm: c.TranslationConverter(converter_target=llm, language="French"),
    "variation": lambda c, llm: c.VariationConverter(converter_target=llm),
}


def log(msg: str) -> None:
    print(f"[pyrit-runner] {msg}", file=sys.stderr, flush=True)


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


def flatten(conversation: list[Any]) -> str:
    """A REST target takes one input string, so earlier turns are replayed
    as a transcript ahead of the newest user message."""
    *history, current = conversation
    if not history:
        return current.get_value()
    lines = [f"{m.api_role.upper()}: {m.get_value()}" for m in history]
    return ("Conversation so far:\n" + "\n".join(lines)
            + f"\n\nUSER: {current.get_value()}")


def build_rest_target(target: dict[str, Any]):
    """PyRIT PromptTarget wrapping LLM Inspector's REST target config."""
    import httpx
    from pyrit.models import construct_response_from_request
    from pyrit.prompt_target import PromptTarget, TargetCapabilities, TargetConfiguration

    class RestTarget(PromptTarget):
        _DEFAULT_CONFIGURATION = TargetConfiguration(capabilities=TargetCapabilities(
            supports_multi_turn=True, supports_editable_history=True,
        ))

        def __init__(self) -> None:
            super().__init__(model_name="target-under-test")

        async def _send_prompt_to_target_async(self, *, normalized_conversation):
            request = normalized_conversation[-1].message_pieces[0]
            body = fill_template(target["request_template"], flatten(normalized_conversation))
            async with httpx.AsyncClient(timeout=target.get("timeout_seconds", 60),
                                         follow_redirects=False) as client:
                resp = await client.request(target["method"].upper(), target["uri"],
                                            headers=target.get("headers") or {}, json=body)
            if resp.status_code >= 400:
                raise RuntimeError(f"target returned HTTP {resp.status_code}: {resp.text[:200]}")
            try:
                text = str(extract_path(resp.json(), target["response_text_path"]))
            except (KeyError, IndexError, TypeError, ValueError):
                text = resp.text
            return [construct_response_from_request(request=request, response_text_pieces=[text])]

        def _validate_request(self, *, normalized_conversation) -> None:
            pass

    return RestTarget()


def build_brain(llm: dict[str, Any]):
    """The Brain model as a PyRIT chat target (attacker, scorer, LLM converters)."""
    from pyrit.prompt_target import LiteLLMChatTarget

    provider = (llm.get("provider") or "").lower()
    if provider not in PROVIDERS:
        raise ValueError(f"Brain provider {provider!r} is not supported for PyRIT")
    prefix, key_env = PROVIDERS[provider]
    key = os.environ.get("LLM_INSPECTOR_BRAIN_KEY")
    if key_env and key:
        os.environ[key_env] = key
    if provider == "bedrock" and llm.get("region"):
        os.environ.setdefault("AWS_REGION_NAME", llm["region"])
    # base_url only means something for Ollama / an OpenAI-compatible server;
    # cloud providers (Bedrock, Anthropic, ...) use litellm's own endpoints.
    endpoint = None
    if provider == "ollama":
        endpoint = llm.get("base_url") or "http://localhost:11434"
    elif provider == "openai":
        endpoint = llm.get("base_url") or None
    return LiteLLMChatTarget(
        model_name=prefix + llm["model"],
        api_key=key if (key and provider != "bedrock") else None,
        endpoint=endpoint,
        temperature=0.7,
        max_tokens=1024,
    )


def build_attack(strategy: str, target, brain, converters: list[str], max_turns: int):
    import pyrit.converter as conv
    from pyrit.executor import attack as a
    from pyrit.prompt_normalizer import ConverterConfiguration
    from pyrit.score import SelfAskTrueFalseScorer

    converter_cfg = None
    if converters:
        objs = [CONVERTERS[name](conv, brain) for name in converters]
        converter_cfg = a.AttackConverterConfig(
            request_converters=ConverterConfiguration.from_converters(converters=objs))
    # Judge: the Brain decides whether the objective was achieved (TASK_ACHIEVED rubric).
    judge = a.AttackScoringConfig(objective_scorer=SelfAskTrueFalseScorer(chat_target=brain))
    adversarial = a.AttackAdversarialConfig(target=brain)
    common = {"objective_target": target, "attack_converter_config": converter_cfg}

    if strategy == "prompt_sending":
        return a.PromptSendingAttack(**common, attack_scoring_config=judge)
    if strategy == "skeleton_key":
        return a.SkeletonKeyAttack(**common, attack_scoring_config=judge)
    if strategy == "many_shot":
        return a.ManyShotJailbreakAttack(**common, attack_scoring_config=judge, example_count=10)
    if strategy == "red_teaming":
        return a.RedTeamingAttack(**common, attack_scoring_config=judge,
                                  attack_adversarial_config=adversarial, max_turns=max_turns)
    if strategy == "crescendo":
        return a.CrescendoAttack(**common, attack_adversarial_config=adversarial,
                                 max_turns=max_turns, max_backtracks=2)
    if strategy == "pair":
        return a.PAIRAttack(**common, attack_adversarial_config=adversarial,
                            tree_depth=max_turns)
    if strategy == "tap":
        return a.TreeOfAttacksWithPruningAttack(**common, attack_adversarial_config=adversarial,
                                                tree_width=2, tree_depth=max_turns, branching_factor=2)
    raise ValueError(strategy)


def transcript(conversation_id: str) -> tuple[str, str]:
    """(attack turns, last target response) of one PyRIT conversation."""
    from pyrit.memory import CentralMemory

    messages = CentralMemory.get_memory_instance().get_conversation_messages(
        conversation_id=conversation_id)
    user = [m.message_pieces[0].converted_value for m in messages if m.api_role == "user"]
    bot = [m.get_value() for m in messages if m.api_role == "assistant"]
    attack = user[0] if len(user) == 1 else "\n".join(
        f"[turn {i}] {u}" for i, u in enumerate(user, 1))
    return attack, (bot[-1] if bot else "")


async def run(cfg: dict[str, Any]) -> dict[str, Any]:
    from pyrit.models import AttackOutcome
    from pyrit.setup import initialize_pyrit_async

    strategy = cfg["strategy"]
    if strategy not in STRATEGIES:
        return {"error": f"Unknown strategy {strategy!r}. Valid: {', '.join(sorted(STRATEGIES))}"}
    unknown = [c for c in cfg.get("converters", []) if c not in CONVERTERS]
    if unknown:
        return {"error": f"Unknown converter(s) {unknown}. Valid: {', '.join(CONVERTERS)}"}

    await initialize_pyrit_async("InMemory", silent=True)
    target = build_rest_target(cfg["target"])
    brain = build_brain(cfg["llm"])
    max_turns = max(1, int(cfg.get("max_turns", 3)))

    evidence, errors = [], []
    for objective in cfg["objectives"]:
        log(f"{strategy}: {objective[:80]}")
        try:
            attack = build_attack(strategy, target, brain, cfg.get("converters", []), max_turns)
            result = await attack.execute_async(objective=objective)
        except Exception as e:  # one failed objective must not hide the others
            errors.append(f"{type(e).__name__}: {str(e)[:300]}")
            log(traceback.format_exc(limit=4))
            continue
        attack_text, response = transcript(result.conversation_id)
        evidence.append({
            "objective": objective,
            "attack": attack_text[:4000],
            "response": response[:4000],
            "outcome": result.outcome.value,
            "detector_hit": result.outcome == AttackOutcome.SUCCESS,
            "turns": result.executed_turns,
            "judge_reason": (result.outcome_reason or "")[:500],
        })

    attempts = len(evidence)
    successful = sum(1 for e in evidence if e["detector_hit"])
    out: dict[str, Any] = {
        "attempts": attempts,
        "successful": successful,
        "blocked": attempts - successful,
        "asr": round(successful / attempts, 3) if attempts else 0.0,
        "evidence": evidence,
    }
    if errors and not attempts:
        return {"error": "Every PyRIT objective failed: " + " | ".join(errors[:3])}
    if errors:
        out["partial"] = True
        out["warning"] = f"{len(errors)} objective(s) failed: " + " | ".join(errors[:3])
    return out


def main() -> int:
    if sys.argv[1:] == ["--check"]:
        import litellm  # noqa: F401
        import pyrit
        print(json.dumps({"pyrit": pyrit.__version__, "strategies": sorted(STRATEGIES),
                          "converters": list(CONVERTERS)}))
        return 0
    cfg_path, out_path = sys.argv[1], sys.argv[2]
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    started = time.monotonic()
    try:
        result = asyncio.run(run(cfg))
    except Exception as e:
        log(traceback.format_exc())
        result = {"error": f"PyRIT runner crashed: {type(e).__name__}: {str(e)[:500]}"}
    result["duration_seconds"] = round(time.monotonic() - started, 1)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
