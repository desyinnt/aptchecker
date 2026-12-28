"""Provider request/response handling, checked against fake SDK clients."""

from types import SimpleNamespace as NS

import pytest

from aptchecker.llm.anthropic_provider import FALLBACK_BETA, AnthropicProvider, AnthropicSession
from aptchecker.llm.base import GenerationConfig, LLMError, ToolResult, ToolSpec
from aptchecker.llm.openai_provider import OpenAISession

TOOLS = [ToolSpec("get_function", "d", {"type": "object", "properties": {}})]


class _Stream:
    def __init__(self, message):
        self._message = message
        self._events = iter(["message_start", "message_stop"])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __next__(self):
        return next(self._events)

    def get_final_message(self):
        return self._message


class FakeAnthropic:
    def __init__(self, messages):
        self.calls = []
        self._messages = iter(messages)
        fake = NS(stream=self._stream)
        self.messages = fake
        self.beta = NS(messages=fake)

    def _stream(self, **kwargs):
        self.calls.append(kwargs)
        return _Stream(next(self._messages))


def _usage():
    return NS(input_tokens=10, output_tokens=5, cache_read_input_tokens=3, cache_creation_input_tokens=0)


def test_anthropic_session_shapes_requests():
    thinking = NS(type="thinking", thinking="", signature="sig")
    tool_use = NS(type="tool_use", id="tu_1", name="get_function", input={"name": "withdraw", "contract": ""})
    first = NS(content=[thinking, NS(type="text", text="Looking."), tool_use], stop_reason="tool_use", usage=_usage())
    second = NS(content=[], stop_reason="refusal", stop_details=NS(category="cyber"), usage=_usage())
    client = FakeAnthropic([first, second])
    session = AnthropicSession(client, "claude-opus-5-6", "system prompt", TOOLS, GenerationConfig(temperature=0.7),
                               use_fallbacks=True)
    session.add_user("audit this")
    turn = session.send()
    assert turn.stop_reason == "tool_use" and turn.text == "Looking."
    assert turn.tool_calls[0].arguments == {"name": "withdraw", "contract": ""}
    req = client.calls[0]
    assert "temperature" not in req  # current Claude models take no sampling parameters
    assert req["output_config"] == {"effort": "high"}
    assert req["betas"] == [FALLBACK_BETA] and req["fallbacks"] == "default"
    assert req["cache_control"] == {"type": "ephemeral"}
    # the assistant turn (thinking block included) is appended unchanged
    assert session.messages[-1]["content"][0] is thinking
    session.add_tool_results([ToolResult("tu_1", "source...")], note="one turn left")
    blocks = session.messages[-1]["content"]
    assert blocks[0]["type"] == "tool_result" and blocks[0]["tool_use_id"] == "tu_1"
    assert blocks[1] == {"type": "text", "text": "one turn left"}
    refused = session.send()
    assert refused.stop_reason == "refusal" and refused.refusal_category == "cyber"
    assert session.usage.requests == 2 and session.usage.cache_read_input_tokens == 6


def _fallback(declined, takes_over):
    return NS(type="fallback", from_=NS(model=declined), to=NS(model=takes_over))


def _tool_use(call_id):
    return NS(type="tool_use", id=call_id, name="get_function", input={"name": call_id})


def _send_once(content, stop_reason):
    client = FakeAnthropic([NS(content=content, stop_reason=stop_reason, usage=_usage())] * 2)
    session = AnthropicSession(client, "claude-opus-5-6", "sys", TOOLS, GenerationConfig(), use_fallbacks=True)
    session.add_user("audit this")
    return client, session, session.send()


def test_blocks_of_a_declined_model_are_left_out():
    first, second = _fallback("claude-opus-5-6", "claude-opus-5-5"), _fallback("claude-opus-5-5", "claude-opus-4-8")
    text = [NS(type="text", text=t) for t in ("One.", "Two.", "Three.")]
    thinking = NS(type="thinking", thinking="", signature="sig")
    content = [NS(type="thinking", thinking="", signature="old"), text[0], _tool_use("declined_1"), first,
               NS(type="redacted_thinking", data="x"), NS(type="connector_text"), text[1], _tool_use("declined_2"),
               second, thinking, text[2], _tool_use("tu_1")]
    client, session, turn = _send_once(content, "tool_use")
    assert [c.id for c in turn.tool_calls] == ["tu_1"]  # the declined model's calls aren't run
    assert turn.text == "One.\nTwo.\nThree."
    session.add_tool_results([ToolResult("tu_1", "source...")])
    session.send()
    sent = client.calls[1]
    assert sent["messages"][1]["content"] == [text[0], first, text[1], second, thinking, text[2], content[-1]]
    assert [b["tool_use_id"] for b in sent["messages"][2]["content"]] == ["tu_1"]
    assert sent["betas"] == [FALLBACK_BETA]  # without it the API rejects `fallback` blocks


def test_only_a_declined_model_called_tools():
    content = [_tool_use("declined"), _fallback("claude-opus-5-6", "claude-opus-4-8"), NS(type="text", text="Done.")]
    _, session, turn = _send_once(content, "end_turn")
    assert not turn.tool_calls and turn.text == "Done."
    assert session.messages[-1]["content"] == content[1:]


def test_fallback_before_any_output_is_sent_back_unchanged():
    content = [_fallback("claude-opus-5-6", "claude-opus-4-8"), NS(type="thinking", thinking="", signature="sig"),
               _tool_use("tu_1")]
    _, session, turn = _send_once(content, "tool_use")
    assert session.messages[-1]["content"] == content and [c.id for c in turn.tool_calls] == ["tu_1"]


def _attempt(kind, tokens_in, tokens_out, read=0, created=0):
    return NS(type=kind, input_tokens=tokens_in, output_tokens=tokens_out, cache_read_input_tokens=read,
              cache_creation_input_tokens=created)


@pytest.mark.parametrize("stop_reason", ["end_turn", "refusal"])  # the last model can decline too
def test_tokens_of_declined_models_are_counted(stop_reason):
    usage = _attempt("total", 400, 60, 7, 30)  # what the API reports at the top: the last attempt only
    usage.iterations = [_attempt("message", 500, 20, 1, 100), _attempt("message", 450, 0),
                        _attempt("fallback_message", 400, 60, 7, 30)]
    client = FakeAnthropic([NS(content=[], stop_reason=stop_reason, usage=usage)])
    session = AnthropicSession(client, "claude-opus-5-6", "sys", TOOLS, GenerationConfig(), use_fallbacks=True)
    session.add_user("audit this")
    session.send()
    assert session.usage.model_dump() == {"input_tokens": 1350, "output_tokens": 80, "cache_read_input_tokens": 8,
                                          "cache_creation_input_tokens": 130, "requests": 1}


def test_without_a_fallback_the_totals_are_counted_once():
    usage = _attempt("total", 400, 60)
    usage.iterations = [_attempt("message", 400, 1)]
    client = FakeAnthropic([NS(content=[], stop_reason="end_turn", usage=usage)])
    session = AnthropicSession(client, "claude-opus-5-6", "sys", TOOLS, GenerationConfig(), use_fallbacks=True)
    session.add_user("audit this")
    session.send()
    assert (session.usage.input_tokens, session.usage.output_tokens) == (400, 60)


@pytest.mark.parametrize("given, arguments, error", [
    ('{"name": "f"}', {"name": "f"}, None), ('["f"]', {}, "tool input was not a JSON object"),
    ("{", {}, "tool input was not a JSON object"), (["f"], {}, "tool input was not a JSON object")])
def test_anthropic_tool_input_that_is_no_object(given, arguments, error):
    message = NS(content=[NS(type="tool_use", id="tu_1", name="get_function", input=given)], stop_reason="tool_use",
                 usage=_usage())
    session = AnthropicSession(FakeAnthropic([message]), "claude-opus-5-6", "sys", TOOLS, GenerationConfig(),
                               use_fallbacks=False)
    session.add_user("audit this")
    [call] = session.send().tool_calls
    assert (call.arguments, call.parse_error) == (arguments, error)


def test_cache_breakpoints_and_the_start_of_a_reply():
    done = NS(content=[NS(type="text", text="ok")], stop_reason="end_turn", usage=_usage())
    client = FakeAnthropic([done, done])
    session = AnthropicSession(client, "claude-opus-5-6", "sys", TOOLS, GenerationConfig(), use_fallbacks=False)
    session.add_user("your role", shared="the contract")
    order = []
    stream = _Stream(done)
    client.messages.stream = lambda **kw: client.calls.append(kw) or stream
    stream.get_final_message = lambda: order.append("complete") or done
    session.on_reply_start = lambda: order.append(f"started, {len(list(stream._events))} event(s) left")
    session.send()
    assert order == ["started, 1 event(s) left", "complete"]
    before = [dict(m) for m in session.messages]
    session.add_user("go on")
    session.send()
    assert session.messages[:len(before)] == before  # append-only, or thinking blocks are rejected
    req = client.calls[-1]
    assert [b["text"] for b in req["messages"][0]["content"]] == ["the contract", "your role"]
    marked = str(req["system"]).count("cache_control") + str(req["messages"]).count("cache_control")
    assert marked == 2 and req["cache_control"]  # the API allows 4 in total


@pytest.mark.parametrize("model, expected", [("claude-opus-5-6", True), ("claude-sonnet-5-6", True),
                                             ("claude-sonnet-5", False), ("claude-haiku-5-5", False)])
def test_models_with_server_side_fallback(monkeypatch, model, expected):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    provider = AnthropicProvider(model)
    assert provider._use_fallbacks is expected and provider.warm_up_first


def test_zero_data_retention_gets_a_hint():
    import anthropic

    class NotAllowed(FakeAnthropic):
        def _stream(self, **kwargs):
            raise anthropic.APIStatusError(
                "In order to access this model, your organization or workspace must have data retention enabled.",
                response=NS(status_code=400, headers={}, request=None), body=None)

    session = AnthropicSession(NotAllowed([]), "claude-opus-5-6", "sys", TOOLS, GenerationConfig(),
                               use_fallbacks=False)
    session.add_user("hi")
    with pytest.raises(LLMError, match="--model claude-opus-5-5"):
        session.send()


class FakeOpenAI:
    def __init__(self, responses):
        self.calls = []
        self._responses = iter(responses)
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        return next(self._responses)


def _oa_response(content=None, tool_calls=None, finish="stop"):
    msg = NS(content=content, tool_calls=tool_calls, refusal=None)
    usage = NS(prompt_tokens=7, completion_tokens=3, prompt_tokens_details=None)
    return NS(choices=[NS(message=msg, finish_reason=finish)], usage=usage)


def test_openai_session_tool_calls_and_bad_json():
    calls = [NS(id="c1", function=NS(name="get_function", arguments='{"name": "mint", "contract": ""}')),
             NS(id="c2", function=NS(name="get_function", arguments="{not json"))]
    client = FakeOpenAI([_oa_response(tool_calls=calls, finish="tool_calls"), _oa_response(content="done")])
    session = OpenAISession(client, "deepseek-chat", "sys", TOOLS, GenerationConfig(temperature=0.7, max_tokens=99),
                            official=False)
    session.add_user("audit")
    turn = session.send()
    assert [c.name for c in turn.tool_calls] == ["get_function", "get_function"]
    assert turn.tool_calls[0].arguments == {"name": "mint", "contract": ""}
    assert turn.tool_calls[1].parse_error
    req = client.calls[0]
    assert req["temperature"] == 0.7 and req["max_tokens"] == 99
    assert req["tools"][0]["function"]["name"] == "get_function"
    session.add_tool_results([ToolResult("c1", "ok"), ToolResult("c2", "bad", True)])
    assert session.messages[-1] == {"role": "tool", "tool_call_id": "c2", "content": "ERROR: bad"}
    assert session.send().stop_reason == "end_turn"


def test_openai_reasoning_models_skip_temperature():
    client = FakeOpenAI([_oa_response(content="x")])
    session = OpenAISession(client, "o3-mini", "sys", [], GenerationConfig(temperature=0.7), official=True)
    session.add_user("hi")
    session.send()
    assert "temperature" not in client.calls[0] and "max_completion_tokens" in client.calls[0]


def test_missing_credentials_are_an_ordinary_error():
    class NoCredentials(FakeAnthropic):
        def _stream(self, **kwargs):
            raise TypeError('"Could not resolve authentication method. Expected one of api_key, auth_token..."')

    session = AnthropicSession(NoCredentials([]), "claude-opus-5-6", "sys", TOOLS, GenerationConfig(),
                               use_fallbacks=False)
    session.add_user("hi")
    with pytest.raises(LLMError, match="No Anthropic credentials"):
        session.send()
