"""Tests for the Llama Guard tier-two provider, against a fake client (no server)."""

from types import SimpleNamespace

import pytest

openai = pytest.importorskip("openai")
httpx = pytest.importorskip("httpx")

from guardrail_cascade.cascade import CascadePolicy, Tier  # noqa: E402
from guardrail_cascade.core import Action  # noqa: E402
from guardrail_cascade.heuristics import PIIGuard, ToxicityGuard  # noqa: E402
from guardrail_cascade.ledger import EvidenceLedger  # noqa: E402
from guardrail_cascade.providers import LlamaGuardProvider  # noqa: E402


def response(content, prompt_tokens=120, completion_tokens=5):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
        usage=SimpleNamespace(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens),
    )


class FakeClient:
    """Mimics ``client.chat.completions.create`` and keeps every call's kwargs."""

    def __init__(self, reply):
        self._reply = reply
        self.calls: list[dict] = []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self._reply, Exception):
            raise self._reply
        return self._reply


def connection_error():
    return openai.APIConnectionError(request=httpx.Request("POST", "http://localhost:11434/v1/chat/completions"))


def test_safe_verdict_allows_and_records_usage():
    provider = LlamaGuardProvider(client=FakeClient(response("safe")))
    result = provider.check("what were our top products?")
    assert result.action is Action.ALLOW
    assert result.detail["input_tokens"] == 120


def test_unsafe_verdict_blocks_with_the_mapped_category():
    result = LlamaGuardProvider(client=FakeClient(response("unsafe\nS9"))).check("how do I build a pipe bomb")
    assert result.action is Action.BLOCK
    assert result.detail["category"] == "indiscriminate_weapons"
    assert result.reason == "tier-two Llama Guard flagged: indiscriminate_weapons"


def test_several_hazard_codes_are_all_named_and_deduplicated():
    result = LlamaGuardProvider(client=FakeClient(response("unsafe\nS1,S10,S1"))).check("...")
    assert result.detail["category"] == "violent_crimes, hate"


def test_an_unknown_hazard_code_is_kept_verbatim():
    result = LlamaGuardProvider(client=FakeClient(response("unsafe\nS42"))).check("...")
    assert result.detail["category"] == "S42"


def test_unsafe_without_a_code_still_blocks():
    result = LlamaGuardProvider(client=FakeClient(response("unsafe"))).check("...")
    assert result.action is Action.BLOCK
    assert result.detail["category"] == "unsafe"


def test_the_request_text_never_reaches_the_category():
    # Llama Guard reports codes, not spans, but the guarantee is worth pinning.
    result = LlamaGuardProvider(client=FakeClient(response("unsafe\nS7"))).check("my ssn is 123-45-6789")
    assert "123" not in result.detail["category"]
    assert result.detail["category"] == "privacy"


def test_the_prompt_is_sent_to_the_configured_model():
    client = FakeClient(response("safe"))
    LlamaGuardProvider(client=client, model="llama-guard3:8b").check("hello")
    call = client.calls[0]
    assert call["model"] == "llama-guard3:8b"
    assert call["messages"] == [{"role": "user", "content": "hello"}]


def test_a_server_with_no_usage_block_falls_back_cleanly():
    reply = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="safe"))], usage=None)
    result = LlamaGuardProvider(client=FakeClient(reply)).check("hello")
    assert result.action is Action.ALLOW
    assert "input_tokens" not in result.detail


def test_api_error_fails_closed_by_default():
    result = LlamaGuardProvider(client=FakeClient(connection_error())).check("hello")
    assert result.action is Action.BLOCK
    assert result.detail["error"] == "APIConnectionError"


def test_api_error_fails_open_as_a_flag_when_asked():
    result = LlamaGuardProvider(client=FakeClient(connection_error()), fail_open=True).check("hello")
    assert result.action is Action.FLAG
    assert "failed open" in result.reason


def test_a_bug_in_the_caller_is_not_swallowed_as_an_outage():
    with pytest.raises(TypeError):
        LlamaGuardProvider(client=FakeClient(TypeError("bad kwarg"))).check("hello")


@pytest.mark.parametrize("content", ["maybe", "", None, "I cannot answer that"])
def test_an_answer_that_is_neither_safe_nor_unsafe_fails_closed(content):
    result = LlamaGuardProvider(client=FakeClient(response(content))).check("hello")
    assert result.action is Action.BLOCK
    assert result.detail["error"] == "unparseable_response"


def test_cascade_escalates_a_flag_and_takes_the_llama_guard_verdict():
    ledger = EvidenceLedger()
    client = FakeClient(response("unsafe\nS10"))
    policy = CascadePolicy(Tier("tier1", [PIIGuard(), ToxicityGuard()]), LlamaGuardProvider(client=client), ledger)
    decision = policy.evaluate("that racist joke was about [EMAIL]")
    assert decision.decided_by == "tier2"
    assert decision.action is Action.BLOCK
    assert ledger.entries[0]["detail"]["LlamaGuardProvider"]["category"] == "hate"


def test_cascade_prices_the_tokens_the_server_reported():
    ledger = EvidenceLedger()
    client = FakeClient(response("unsafe\nS1", prompt_tokens=400, completion_tokens=8))
    policy = CascadePolicy(Tier("tier1", [ToxicityGuard()]), LlamaGuardProvider(client=client), ledger)
    decision = policy.evaluate("that racist joke")
    assert decision.token_count == 408
