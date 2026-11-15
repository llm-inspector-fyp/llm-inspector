"""
Provider-agnostic LLM client abstraction.

LLM Inspector uses an LLM as its reasoning brain (Planner, Executor,
Critic). This module defines a unified interface so the user can bring
any supported provider's API key -- Anthropic (Claude), OpenAI, Groq,
Google Gemini, AWS Bedrock, or a local Ollama instance -- without the rest of the codebase
caring which one is behind the scenes.

Each provider adapter translates the unified message/tool format into
that provider's SDK format and normalizes responses back.
"""

from __future__ import annotations

import json
import re
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Unified response types -- every adapter returns these
# ---------------------------------------------------------------------------

@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def has_tool_calls(self) -> bool:
        return len(self.tool_calls) > 0


# ---------------------------------------------------------------------------
# Base class -- every provider implements this
# ---------------------------------------------------------------------------

class BaseLLMClient(ABC):
    """Async interface that Planner / Executor / Critic talk to."""

    provider_name: str = "base"

    @abstractmethod
    async def create_message(
        self,
        *,
        model: str,
        max_tokens: int,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        ...

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        """Rough per-call cost in USD. Override per provider for accuracy."""
        return (input_tokens / 1_000_000) * 3.0 + (output_tokens / 1_000_000) * 15.0


# ---------------------------------------------------------------------------
# Anthropic (Claude)
# ---------------------------------------------------------------------------

class AnthropicClient(BaseLLMClient):
    provider_name = "anthropic"

    def __init__(self, api_key: str) -> None:
        from anthropic import AsyncAnthropic
        self._client = AsyncAnthropic(api_key=api_key)

    async def create_message(self, *, model, max_tokens, system, messages, tools=None) -> LLMResponse:
        kwargs: dict[str, Any] = dict(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
        )
        if tools:
            kwargs["tools"] = tools

        resp = await self._client.messages.create(**kwargs)

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in resp.content:
            if getattr(block, "type", "") == "text":
                text_parts.append(block.text)
            elif getattr(block, "type", "") == "tool_use":
                tool_calls.append(ToolCall(id=block.id, name=block.name, arguments=block.input))

        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=tool_calls,
            input_tokens=resp.usage.input_tokens,
            output_tokens=resp.usage.output_tokens,
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens / 1_000_000) * 5.0 + (output_tokens / 1_000_000) * 25.0


# ---------------------------------------------------------------------------
# OpenAI (GPT-4o, o3, etc.)
# ---------------------------------------------------------------------------

class OpenAIClient(BaseLLMClient):
    provider_name = "openai"

    def __init__(self, api_key: str, base_url: str | None = None) -> None:
        from openai import AsyncOpenAI
        kwargs: dict[str, Any] = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        self._client = AsyncOpenAI(**kwargs)

    async def create_message(self, *, model, max_tokens, system, messages, tools=None) -> LLMResponse:
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": system}]
        for msg in messages:
            oai_messages.append(self._convert_message(msg))

        kwargs: dict[str, Any] = dict(
            model=model,
            max_tokens=max_tokens,
            messages=oai_messages,
        )
        if tools:
            kwargs["tools"] = [self._to_openai_tool(t) for t in tools]

        resp = await self._client.chat.completions.create(**kwargs)
        choice = resp.choices[0]

        text = choice.message.content or ""
        tool_calls: list[ToolCall] = []
        if choice.message.tool_calls:
            for tc in choice.message.tool_calls:
                try:
                    args = json.loads(tc.function.arguments)
                except (json.JSONDecodeError, TypeError):
                    args = {}
                tool_calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))

        usage = resp.usage
        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            input_tokens=usage.prompt_tokens if usage else 0,
            output_tokens=usage.completion_tokens if usage else 0,
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens / 1_000_000) * 2.5 + (output_tokens / 1_000_000) * 10.0

    @staticmethod
    def _to_openai_tool(tool: dict[str, Any]) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool.get("description", ""),
                "parameters": tool.get("input_schema", {}),
            },
        }

    @staticmethod
    def _convert_message(msg: dict[str, Any]) -> dict[str, Any]:
        role = msg["role"]
        content = msg.get("content")

        if role == "assistant" and isinstance(content, list):
            text_parts = []
            oai_tool_calls = []
            for block in content:
                if block.get("type") == "text":
                    text_parts.append(block["text"])
                elif block.get("type") == "tool_use":
                    oai_tool_calls.append({
                        "id": block["id"],
                        "type": "function",
                        "function": {
                            "name": block["name"],
                            "arguments": json.dumps(block["input"]),
                        },
                    })
            out: dict[str, Any] = {"role": "assistant", "content": "\n".join(text_parts) or None}
            if oai_tool_calls:
                out["tool_calls"] = oai_tool_calls
            return out

        if role == "user" and isinstance(content, list):
            tool_results = [b for b in content if b.get("type") == "tool_result"]
            if tool_results:
                oai_msgs: list[dict[str, Any]] = []
                for tr in tool_results:
                    oai_msgs.append({
                        "role": "tool",
                        "tool_call_id": tr["tool_use_id"],
                        "content": tr.get("content", ""),
                    })
                return oai_msgs[0] if len(oai_msgs) == 1 else oai_msgs  # type: ignore[return-value]

        return {"role": role, "content": content if isinstance(content, str) else json.dumps(content)}


# ---------------------------------------------------------------------------
# Groq (OpenAI-compatible, fast inference)
# ---------------------------------------------------------------------------

class GroqClient(OpenAIClient):
    provider_name = "groq"

    def __init__(self, api_key: str, base_url: str | None = None) -> None:
        super().__init__(
            api_key=api_key,
            base_url=base_url or "https://api.groq.com/openai/v1",
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens / 1_000_000) * 0.60 + (output_tokens / 1_000_000) * 0.80


# ---------------------------------------------------------------------------
# Google Gemini
# ---------------------------------------------------------------------------

class GeminiClient(BaseLLMClient):
    provider_name = "gemini"

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    async def create_message(self, *, model, max_tokens, system, messages, tools=None) -> LLMResponse:
        from google import genai
        from google.genai import types as gtypes

        client = genai.Client(api_key=self._api_key)

        gemini_tools = None
        if tools:
            func_decls = []
            for t in tools:
                schema = dict(t.get("input_schema", {}))
                schema.pop("additionalProperties", None)
                func_decls.append(gtypes.FunctionDeclaration(
                    name=t["name"],
                    description=t.get("description", ""),
                    parameters=schema if schema else None,
                ))
            gemini_tools = [gtypes.Tool(function_declarations=func_decls)]

        gemini_contents = []
        for msg in messages:
            gemini_contents.extend(self._convert_message(msg))

        config = gtypes.GenerateContentConfig(
            system_instruction=system,
            max_output_tokens=max_tokens,
            tools=gemini_tools,
        )

        resp = await client.aio.models.generate_content(
            model=model,
            contents=gemini_contents,
            config=config,
        )

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        if resp.candidates and resp.candidates[0].content:
            for part in resp.candidates[0].content.parts:
                if part.text:
                    text_parts.append(part.text)
                if part.function_call:
                    fc = part.function_call
                    tool_calls.append(ToolCall(
                        id=f"gemini_{fc.name}_{id(fc)}",
                        name=fc.name,
                        arguments=dict(fc.args) if fc.args else {},
                    ))

        input_tok = getattr(resp.usage_metadata, "prompt_token_count", 0) or 0
        output_tok = getattr(resp.usage_metadata, "candidates_token_count", 0) or 0

        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=tool_calls,
            input_tokens=input_tok,
            output_tokens=output_tok,
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens / 1_000_000) * 1.25 + (output_tokens / 1_000_000) * 5.0

    @staticmethod
    def _convert_message(msg: dict[str, Any]) -> list[dict[str, Any]]:
        from google.genai import types as gtypes

        role = msg["role"]
        content = msg.get("content")
        gemini_role = "model" if role == "assistant" else "user"

        if role == "user" and isinstance(content, list):
            tool_results = [b for b in content if b.get("type") == "tool_result"]
            if tool_results:
                parts = []
                for tr in tool_results:
                    resp_data = tr.get("content", "")
                    try:
                        resp_obj = json.loads(resp_data)
                    except (json.JSONDecodeError, TypeError):
                        resp_obj = {"result": resp_data}
                    parts.append(gtypes.Part.from_function_response(
                        name=tr.get("tool_name", "tool"),
                        response=resp_obj,
                    ))
                return [{"role": "user", "parts": parts}]

        if role == "assistant" and isinstance(content, list):
            parts = []
            for block in content:
                if block.get("type") == "text":
                    parts.append(gtypes.Part.from_text(text=block["text"]))
                elif block.get("type") == "tool_use":
                    parts.append(gtypes.Part.from_function_call(
                        name=block["name"],
                        args=block["input"],
                    ))
            return [{"role": "model", "parts": parts}]

        text = content if isinstance(content, str) else json.dumps(content)
        return [{"role": gemini_role, "parts": [gtypes.Part.from_text(text=text)]}]


# ---------------------------------------------------------------------------
# Ollama (local models)
# ---------------------------------------------------------------------------

class OllamaClient(BaseLLMClient):
    provider_name = "ollama"

    def __init__(self, base_url: str = "http://localhost:11434") -> None:
        self._base_url = base_url.rstrip("/")

    async def create_message(self, *, model, max_tokens, system, messages, tools=None) -> LLMResponse:
        import httpx

        ollama_messages: list[dict[str, Any]] = [{"role": "system", "content": system}]
        for msg in messages:
            ollama_messages.extend(self._convert_message(msg))

        payload: dict[str, Any] = {
            "model": model,
            "messages": ollama_messages,
            "stream": False,
            "options": {"num_predict": max_tokens},
        }
        if tools:
            payload["tools"] = [self._to_ollama_tool(t) for t in tools]

        async with httpx.AsyncClient(timeout=300) as http:
            resp = await http.post(f"{self._base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()

        text = data.get("message", {}).get("content", "")
        tool_calls: list[ToolCall] = []
        for i, tc in enumerate(data.get("message", {}).get("tool_calls", [])):
            fn = tc.get("function", {})
            tool_calls.append(ToolCall(
                id=f"ollama_{i}",
                name=fn.get("name", ""),
                arguments=fn.get("arguments", {}),
            ))

        input_tok = data.get("prompt_eval_count", 0) or 0
        output_tok = data.get("eval_count", 0) or 0

        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            input_tokens=input_tok,
            output_tokens=output_tok,
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        return 0.0

    @staticmethod
    def _to_ollama_tool(tool: dict[str, Any]) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool.get("description", ""),
                "parameters": tool.get("input_schema", {}),
            },
        }

    @staticmethod
    def _convert_message(msg: dict[str, Any]) -> list[dict[str, Any]]:
        role = msg["role"]
        content = msg.get("content")

        if role == "user" and isinstance(content, list):
            tool_results = [b for b in content if b.get("type") == "tool_result"]
            if tool_results:
                out = []
                for tr in tool_results:
                    out.append({"role": "tool", "content": tr.get("content", "")})
                return out

        if role == "assistant" and isinstance(content, list):
            text_parts = []
            tc_list = []
            for block in content:
                if block.get("type") == "text":
                    text_parts.append(block["text"])
                elif block.get("type") == "tool_use":
                    tc_list.append({
                        "function": {
                            "name": block["name"],
                            "arguments": block["input"],
                        }
                    })
            out_msg: dict[str, Any] = {"role": "assistant", "content": "\n".join(text_parts)}
            if tc_list:
                out_msg["tool_calls"] = tc_list
            return [out_msg]

        text = content if isinstance(content, str) else json.dumps(content)
        return [{"role": role, "content": text}]


# ---------------------------------------------------------------------------
# AWS Bedrock (Converse API) -- e.g. Meta Llama 3.x 70B
# ---------------------------------------------------------------------------

BEDROCK_KEY_ENV = "AWS_BEARER_TOKEN_BEDROCK"


class BedrockToolUseUnsupported(RuntimeError):
    """The chosen Bedrock model cannot call tools, which Brain mode needs."""


class BedrockClient(BaseLLMClient):
    """Amazon Bedrock via the Converse API, authenticated with a Bedrock API
    key (bearer token). boto3 reads the key from AWS_BEARER_TOKEN_BEDROCK,
    so no IAM access keys are needed. Region comes from AWS_REGION /
    AWS_DEFAULT_REGION (default us-east-1).

    Tool calling (needed by Brain mode's executor loop) works only on models
    whose Converse support includes tool use -- e.g. Meta Llama 3.1 / 3.3,
    not the original Llama 3. Planner and Critic calls need no tools, so
    manual scans work with any Bedrock text model.
    """

    provider_name = "bedrock"

    def __init__(self, api_key: str | None = None, region: str | None = None, client: Any = None) -> None:
        import os

        self.region = (region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
                       or "us-east-1")
        if client is not None:          # injected in tests
            self._client = client
            return
        if api_key:
            # boto3 only reads the bearer token from the environment. Setting
            # it here also lets the MCP server subprocesses (and promptfoo)
            # inherit it.
            os.environ[BEDROCK_KEY_ENV] = api_key
        import boto3
        from botocore.config import Config

        self._client = boto3.client(
            "bedrock-runtime",
            region_name=self.region,
            config=Config(read_timeout=300, retries={"max_attempts": 4, "mode": "adaptive"}),
        )

    async def create_message(self, *, model, max_tokens, system, messages, tools=None) -> LLMResponse:
        import asyncio

        kwargs: dict[str, Any] = {
            "modelId": model,
            "messages": self.convert_messages(messages),
            "inferenceConfig": {"maxTokens": max_tokens},
        }
        if system:
            kwargs["system"] = [{"text": system}]
        if tools:
            kwargs["toolConfig"] = {"tools": [self._to_bedrock_tool(t) for t in tools]}

        try:
            resp = await asyncio.to_thread(self._client.converse, **kwargs)
        except Exception as e:  # botocore ClientError and friends
            msg = str(e)
            low = msg.lower()
            if tools and "tool" in low and "support" in low:
                raise BedrockToolUseUnsupported(
                    f"Bedrock model {model!r} rejected tool use ({msg}). Brain mode needs a "
                    "model with tool calling, e.g. us.meta.llama3-3-70b-instruct-v1:0 or "
                    "us.meta.llama3-1-70b-instruct-v1:0. Manual scans (Critic only) still "
                    "work with this model."
                ) from e
            raise

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in resp.get("output", {}).get("message", {}).get("content", []) or []:
            if "text" in block and block["text"]:
                text_parts.append(block["text"])
            elif "toolUse" in block:
                tu = block["toolUse"]
                tool_calls.append(ToolCall(
                    id=tu.get("toolUseId", ""),
                    name=tu.get("name", ""),
                    arguments=tu.get("input") or {},
                ))

        text = "\n".join(text_parts)
        if tools and not tool_calls:
            # Llama on Bedrock sometimes writes the call as JSON text instead
            # of a toolUse block; recover it so Brain mode keeps working.
            tool_calls = self.extract_text_tool_calls(text, {t["name"] for t in tools})
            if tool_calls:
                text = ""

        usage = resp.get("usage", {}) or {}
        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            input_tokens=int(usage.get("inputTokens", 0) or 0),
            output_tokens=int(usage.get("outputTokens", 0) or 0),
        )

    @staticmethod
    def extract_text_tool_calls(text: str, tool_names: set[str]) -> list[ToolCall]:
        """Parse JSON tool calls Llama emitted as plain text, e.g.
        {"type": "function", "name": "x", "parameters": {...}}. Only names of
        tools that were actually offered are accepted."""
        calls: list[ToolCall] = []
        decoder = json.JSONDecoder()
        cleaned = text.replace("<|python_tag|>", "").strip()
        # Llama sometimes wraps each call as an escaped JSON *string* inside a
        # JSON array: ["{\"name\": ...}", ...]. Unwrap those first.
        try:
            whole = json.loads(cleaned)
        except ValueError:
            whole = None
        if isinstance(whole, str):
            whole = [whole]
        if isinstance(whole, list) and any(isinstance(x, str) for x in whole):
            cleaned = "\n".join(x if isinstance(x, str) else json.dumps(x) for x in whole)
        i = 0
        while (start := cleaned.find("{", i)) != -1:
            try:
                obj, end = decoder.raw_decode(cleaned, start)
            except ValueError:
                i = start + 1
                continue
            i = end
            if not isinstance(obj, dict):
                continue
            if isinstance(obj.get("function"), dict):  # OpenAI-style wrapper
                obj = obj["function"]
            name = obj.get("name")
            args = obj.get("parameters", obj.get("arguments", {}))
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    continue
            if name in tool_names and isinstance(args, dict):
                calls.append(ToolCall(id=f"txt_{uuid.uuid4().hex[:12]}", name=name, arguments=args))
        return calls

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        # Approximate on-demand price of Llama 3.x 70B on Bedrock (USD per
        # 1M tokens); check your region's pricing for exact figures.
        return (input_tokens / 1_000_000) * 0.72 + (output_tokens / 1_000_000) * 0.72

    @staticmethod
    def _to_bedrock_tool(tool: dict[str, Any]) -> dict[str, Any]:
        return {
            "toolSpec": {
                "name": tool["name"],
                "description": tool.get("description", "") or tool["name"],
                "inputSchema": {"json": tool.get("input_schema") or {"type": "object", "properties": {}}},
            }
        }

    @staticmethod
    def convert_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Translate the runtime's Anthropic-style history into Converse
        messages. Converse rejects empty text blocks and needs roles to
        alternate, so consecutive same-role messages are merged."""
        out: list[dict[str, Any]] = []
        for msg in messages:
            role = "assistant" if msg["role"] == "assistant" else "user"
            content = msg.get("content")
            blocks: list[dict[str, Any]] = []
            if isinstance(content, str):
                if content:
                    blocks.append({"text": content})
            elif isinstance(content, list):
                for b in content:
                    btype = b.get("type")
                    if btype == "text" and b.get("text"):
                        blocks.append({"text": b["text"]})
                    elif btype == "tool_use":
                        blocks.append({"toolUse": {
                            "toolUseId": b["id"], "name": b["name"], "input": b.get("input") or {},
                        }})
                    elif btype == "tool_result":
                        result_text = b.get("content", "")
                        if not isinstance(result_text, str):
                            result_text = json.dumps(result_text)
                        tr: dict[str, Any] = {
                            "toolUseId": b["tool_use_id"],
                            "content": [{"text": result_text or "(empty result)"}],
                        }
                        if b.get("is_error"):
                            tr["status"] = "error"
                        blocks.append({"toolResult": tr})
            elif content is not None:
                blocks.append({"text": json.dumps(content)})
            if not blocks:
                blocks.append({"text": "(no content)"})

            if out and out[-1]["role"] == role:
                out[-1]["content"].extend(blocks)
            else:
                out.append({"role": role, "content": blocks})
        return out


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

PROVIDER_REGISTRY: dict[str, type[BaseLLMClient]] = {
    "anthropic": AnthropicClient,
    "openai": OpenAIClient,
    "groq": GroqClient,
    "gemini": GeminiClient,
    "ollama": OllamaClient,
    "bedrock": BedrockClient,
}

DEFAULT_MODELS: dict[str, str] = {
    "anthropic": "claude-sonnet-4-20250514",
    "openai": "gpt-4o",
    "groq": "openai/gpt-oss-20b",
    "gemini": "gemini-2.5-flash",
    "ollama": "qwen2.5:14b",
    "bedrock": "us.meta.llama3-3-70b-instruct-v1:0",
}


def _is_local_url(url: str | None) -> bool:
    """True if the URL points to localhost / a local network address."""
    if not url:
        return False
    return any(tok in url for tok in ["localhost", "127.0.0.1", "0.0.0.0", "192.168.", "10."])


def build_llm_client(
    provider: str,
    api_key: str | None = None,
    base_url: str | None = None,
) -> BaseLLMClient:
    provider = provider.lower()
    if provider not in PROVIDER_REGISTRY:
        raise ValueError(
            f"Unknown provider {provider!r}. "
            f"Supported: {', '.join(PROVIDER_REGISTRY.keys())}"
        )

    if provider == "ollama":
        return OllamaClient(base_url=base_url or "http://localhost:11434")

    if provider == "bedrock":
        import os
        if not api_key and not os.getenv(BEDROCK_KEY_ENV):
            raise ValueError(
                "No Bedrock API key provided. Set AWS_BEARER_TOKEN_BEDROCK (and "
                "AWS_REGION) in your environment/.env, or pass --api-key to the CLI."
            )
        return BedrockClient(api_key=api_key)

    # Don't pass a local base_url (e.g. Ollama's localhost) to cloud providers —
    # it's almost certainly a leftover from a different provider config.
    cloud_base_url = None if _is_local_url(base_url) else base_url

    if not api_key:
        env_names = {
            "anthropic": "ANTHROPIC_API_KEY",
            "openai": "OPENAI_API_KEY",
            "groq": "GROQ_API_KEY",
            "gemini": "GEMINI_API_KEY",
        }
        raise ValueError(
            f"No API key provided for {provider}. "
            f"Set {env_names.get(provider, 'the API key')} in your environment/.env, "
            f"or pass --api-key to the CLI."
        )

    if provider == "groq":
        return GroqClient(api_key=api_key, base_url=cloud_base_url)
    if provider == "openai":
        return OpenAIClient(api_key=api_key, base_url=cloud_base_url)
    if provider == "gemini":
        return GeminiClient(api_key=api_key)
    return AnthropicClient(api_key=api_key)
