"""Tests for the Claude (Anthropic) provider in core/llm.py, without calling the API.

Current Claude models reject assistant prefill and temperature, so the provider now uses
structured outputs (output_config.format). A fake client records each request.
"""

from types import SimpleNamespace

import pytest

ANALYZERS = [
    ("httpd_access", "LogAnalysis"),
    ("httpd_server", "LogAnalysis"),
    ("linux_system", "LogAnalysis"),
    ("general_log", "LogAnalysis"),
]


def analyzer_model(module: str):
    import importlib
    mod = importlib.import_module(f"logsentinelai.analyzers.{module}")
    return mod.LogAnalysis


class FakeMessages:
    def __init__(self, response):
        self.response, self.calls = response, []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def fake_client(content, stop_reason="end_turn", stop_details=None):
    response = SimpleNamespace(content=content, stop_reason=stop_reason, stop_details=stop_details)
    return SimpleNamespace(messages=FakeMessages(response))


def block(kind, text=""):
    return SimpleNamespace(type=kind, text=text, thinking=text)


def walk(node):
    """Yield every dict in a JSON schema."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


@pytest.mark.parametrize("module, _", ANALYZERS)
def test_request_has_no_prefill_or_temperature(configured_project, module, _) -> None:
    from logsentinelai.core.llm import anthropic_request_args
    args = anthropic_request_args("PROMPT", analyzer_model(module), "claude-opus-5-5", 16384)
    assert args["messages"] == [{"role": "user", "content": "PROMPT"}]   # no assistant prefill
    for banned in ("temperature", "top_p", "top_k", "thinking"):
        assert banned not in args
    assert args["model"] == "claude-opus-5-5" and args["max_tokens"] == 16384


@pytest.mark.parametrize("module, _", ANALYZERS)
def test_schema_is_sent_as_structured_output(configured_project, module, _) -> None:
    from logsentinelai.core.llm import anthropic_request_args
    fmt = anthropic_request_args("P", analyzer_model(module), "m", 100)["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    objects = [n for n in walk(fmt["schema"]) if n.get("type") == "object"]
    assert objects and all(n.get("additionalProperties") is False for n in objects)
    assert not [n for n in walk(fmt["schema"]) if "minimum" in n or "maximum" in n]   # moved to description


def test_effort_only_sent_when_configured(configured_project) -> None:
    from logsentinelai.core.llm import anthropic_request_args
    from logsentinelai.analyzers.httpd_access import LogAnalysis
    assert "effort" not in anthropic_request_args("P", LogAnalysis, "m", 100)["output_config"]
    assert anthropic_request_args("P", LogAnalysis, "m", 100, effort="low")["output_config"]["effort"] == "low"


def test_returns_text_and_skips_thinking_blocks(configured_project) -> None:
    from logsentinelai.core.llm import _generate_anthropic
    from logsentinelai.analyzers.httpd_access import LogAnalysis
    client = fake_client([block("thinking", "reasoning..."), block("text", '{"summary": "ok"}')])
    assert _generate_anthropic(client, "P", LogAnalysis, "claude-opus-5-5", 100) == '{"summary": "ok"}'
    assert len(client.messages.calls) == 1


def test_refusal_is_a_failure_not_a_verdict(configured_project) -> None:
    from logsentinelai.core.llm import _generate_anthropic
    from logsentinelai.analyzers.httpd_access import LogAnalysis
    client = fake_client([], stop_reason="refusal", stop_details=SimpleNamespace(category="cyber"))
    with pytest.raises(ValueError, match="refusal, category=cyber"):
        _generate_anthropic(client, "P", LogAnalysis, "m", 100)


def test_truncated_answer_is_a_failure(configured_project) -> None:
    from logsentinelai.core.llm import _generate_anthropic
    from logsentinelai.analyzers.httpd_access import LogAnalysis
    client = fake_client([block("text", '{"summ')], stop_reason="max_tokens")
    with pytest.raises(ValueError, match="max_tokens"):
        _generate_anthropic(client, "P", LogAnalysis, "m", 100)


def test_empty_answer_is_a_failure(configured_project) -> None:
    from logsentinelai.core.llm import _generate_anthropic
    from logsentinelai.analyzers.httpd_access import LogAnalysis
    with pytest.raises(ValueError, match="no text block"):
        _generate_anthropic(fake_client([block("thinking", "x")]), "P", LogAnalysis, "m", 100)
