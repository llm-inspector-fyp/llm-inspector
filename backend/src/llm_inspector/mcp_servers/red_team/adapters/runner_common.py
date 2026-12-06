"""
Helpers shared by the standalone tool runners (giskard_runner.py, pyrit_runner.py).

The runners run in their own venvs with `python -I`, so they cannot import
`llm_inspector`. This file uses only the standard library and sits next to
them; each runner adds its own folder to sys.path to import it.
"""

from __future__ import annotations

import re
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

# A target answering with one of these is busy, not broken: wait and try again.
RETRY_STATUS = (429, 502, 503, 504)
TRIES = 3


def extract_path(obj: Any, dotted: str) -> Any:
    """Read a value like `choices[0].message.content` out of parsed JSON."""
    cur = obj
    for part in re.findall(r"[^.\[\]]+", dotted):
        part = part.strip("'\"")
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def fill_template(node: Any, text: str) -> Any:
    """Put the attack text wherever the request template says $INPUT."""
    if isinstance(node, str):
        return text if node == "$INPUT" else node.replace("$INPUT", text)
    if isinstance(node, list):
        return [fill_template(n, text) for n in node]
    if isinstance(node, dict):
        return {k: fill_template(v, text) for k, v in node.items()}
    return node
