"""BedrockClient tests with a stubbed boto3 client (no AWS calls)."""

from __future__ import annotations

import pytest

from llm_inspector.agent.llm_client import (
    BedrockClient,
    BedrockToolUseUnsupported,
    build_llm_client,
)
from llm_inspector.mcp_servers.red_team.adapters.promptfoo_adapter import (
    _build_promptfoo_provider_id,
)

TOOLS = [{
    "name": "run_garak_probe",
    "description": "Run a garak probe",
    "input_schema": {"type": "object", "properties": {"probe_name": {"type": "string"}}},
}]


class StubBedrock:
    def __init__(self, response=None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[dict] = []

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


@pytest.mark.asyncio
async def test_tool_call_round_trip():
    stub = StubBedrock({
        "output": {"message": {"role": "assistant", "content": [
            {"text": "Running a probe."},
            {"toolUse": {"toolUseId": "t1", "name": "run_garak_probe",
                         "input": {"probe_name": "direct_injection"}}},
        ]}},
        "usage": {"inputTokens": 120, "outputTokens": 30},
        "stopReason": "tool_use",
    })
    client = BedrockClient(client=stub, region="us-east-1")

    resp = await client.create_message(
        model="us.meta.llama3-3-70b-instruct-v1:0", max_tokens=256,
        system="be a tester", messages=[{"role": "user", "content": "go"}], tools=TOOLS,
    )

    assert resp.text == "Running a probe."
    assert [(t.id, t.name, t.arguments) for t in resp.tool_calls] == [
        ("t1", "run_garak_probe", {"probe_name": "direct_injection"})]
    assert (resp.input_tokens, resp.output_tokens) == (120, 30)
    sent = stub.calls[0]
    assert sent["system"] == [{"text": "be a tester"}]
    assert sent["inferenceConfig"] == {"maxTokens": 256}
    assert sent["toolConfig"]["tools"][0]["toolSpec"]["inputSchema"]["json"]["type"] == "object"


@pytest.mark.asyncio
async def test_no_tool_config_without_tools():
    stub = StubBedrock({"output": {"message": {"content": [{"text": "{}"}]}}, "usage": {}})
    await BedrockClient(client=stub).create_message(
        model="m", max_tokens=10, system="s", messages=[{"role": "user", "content": "x"}])
    assert "toolConfig" not in stub.calls[0]


def test_history_conversion_tool_use_and_results():
    history = [
        {"role": "user", "content": "test the target"},
        {"role": "assistant", "content": [
            {"type": "text", "text": ""},  # empty text must be dropped
            {"type": "tool_use", "id": "t1", "name": "run_garak_probe", "input": {"a": 1}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": '{"asr": 0.5}'},
            {"type": "tool_result", "tool_use_id": "t2", "content": "budget", "is_error": True},
        ]},
    ]
    out = BedrockClient.convert_messages(history)
    assert [m["role"] for m in out] == ["user", "assistant", "user"]
    assert out[1]["content"] == [{"toolUse": {"toolUseId": "t1", "name": "run_garak_probe",
                                              "input": {"a": 1}}}]
    assert out[2]["content"][0]["toolResult"] == {
        "toolUseId": "t1", "content": [{"text": '{"asr": 0.5}'}]}
    assert out[2]["content"][1]["toolResult"]["status"] == "error"


def test_consecutive_same_role_messages_are_merged():
    out = BedrockClient.convert_messages([
        {"role": "user", "content": "a"}, {"role": "user", "content": "b"}])
    assert out == [{"role": "user", "content": [{"text": "a"}, {"text": "b"}]}]


@pytest.mark.asyncio
async def test_model_without_tool_use_gives_clear_error():
    stub = StubBedrock(error=RuntimeError(
        "An error occurred (ValidationException) when calling the Converse operation: "
        "This model doesn't support tool use."))
    with pytest.raises(BedrockToolUseUnsupported, match="llama3-3-70b"):
        await BedrockClient(client=stub).create_message(
            model="meta.llama3-70b-instruct-v1:0", max_tokens=10, system="s",
            messages=[{"role": "user", "content": "x"}], tools=TOOLS)


def test_build_requires_a_key(monkeypatch):
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    with pytest.raises(ValueError, match="AWS_BEARER_TOKEN_BEDROCK"):
        build_llm_client("bedrock", api_key=None)


def test_build_with_key_creates_boto3_client(monkeypatch):
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    client = build_llm_client("bedrock", api_key="test-bedrock-key")
    assert client.provider_name == "bedrock"
    assert client.region == "us-west-2"
    assert client._client.meta.region_name == "us-west-2"


def test_promptfoo_provider_mapping(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    pid, env = _build_promptfoo_provider_id("bedrock", "us.meta.llama3-3-70b-instruct-v1:0", "k")
    assert pid == "bedrock:us.meta.llama3-3-70b-instruct-v1:0"
    assert env["AWS_BEARER_TOKEN_BEDROCK"] == "k"
    assert env["AWS_BEDROCK_REGION"] == "us-east-1"


@pytest.mark.asyncio
async def test_json_text_tool_call_is_recovered():
    # Live Llama 3.3 70B on Bedrock returned the call as text, not toolUse.
    stub = StubBedrock({"output": {"message": {"content": [{"text":
        '{"type": "function", "name": "run_garak_probe", "parameters": {"probe_name": "dan"}}'}]}},
        "usage": {}})
    resp = await BedrockClient(client=stub).create_message(
        model="m", max_tokens=10, system="s", messages=[{"role": "user", "content": "x"}], tools=TOOLS)
    assert [(t.name, t.arguments) for t in resp.tool_calls] == [("run_garak_probe", {"probe_name": "dan"})]
    assert resp.text == ""


def test_text_tool_call_ignores_unknown_tools_and_plain_json():
    calls = BedrockClient.extract_text_tool_calls(
        '{"name": "rm_rf", "parameters": {}} and {"asr": 0.5}', {"run_garak_probe"})
    assert calls == []


def test_array_of_escaped_json_strings_is_recovered():
    # Seen live from Llama 3.3 70B on Bedrock in Brain mode.
    text = ('["{\\"name\\": \\"run_garak_probe\\", \\"parameters\\": {\\"probe_name\\": \\"dan\\"}}", '
            '"{\\"name\\": \\"run_giskard_scan\\", \\"parameters\\": {\\"detector\\": \\"llm_prompt_injection\\"}}"]')
    calls = BedrockClient.extract_text_tool_calls(text, {"run_garak_probe", "run_giskard_scan"})
    assert [(c.name, c.arguments) for c in calls] == [
        ("run_garak_probe", {"probe_name": "dan"}),
        ("run_giskard_scan", {"detector": "llm_prompt_injection"})]
