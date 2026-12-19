"""The tool loop shared by the auditor and the critic."""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Protocol

from ..llm.base import GenerationConfig, LLMError, LLMProvider, ToolResult, ToolSpec
from ..models import AgentTrace
from ..tools.workspace import Tool

log = logging.getLogger("aptchecker.agent")

MAX_TOOL_OUTPUT_CHARS = 20000


# The tool an agent calls to finish (submit_findings / submit_reviews).
class Submission(Protocol):
    spec: ToolSpec

    def accept(self, arguments: dict[str, Any]) -> tuple[bool, str]: ...  # (done?, reply to the model)

    def result(self) -> Any: ...

    def has_result(self) -> bool: ...


# Some models answer with JSON in plain text instead of calling the tool.
def extract_json_object(text: str) -> dict | None:
    if not text:
        return None
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        value = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def run_agent(provider: LLMProvider, *, name: str, system: str, task: str, tools: list[Tool],
              submission: Submission, gen: GenerationConfig, max_turns: int = 16) -> AgentTrace:
    """Run until the agent submits (or gives up). The result ends up in `submission`."""
    start = time.time()
    trace = AgentTrace(agent=name)
    by_name = {t.name: t for t in tools}
    specs = [ToolSpec(t.name, t.description, t.input_schema) for t in tools] + [submission.spec]
    terminal = submission.spec.name

    cache = getattr(provider, "cache", None)
    key = None
    if cache is not None:
        key = cache.key(provider=provider.describe(), system=system, task=task, max_turns=max_turns,
                        gen=[gen.max_tokens, gen.temperature, gen.effort],
                        tools=[[s.name, s.description, s.input_schema] for s in specs])
        hit = cache.get(key)
        if hit is not None:
            # replaying the submit calls rebuilds the submission exactly as the original run left it
            for arguments in hit["submit_calls"]:
                submission.accept(arguments)
            return AgentTrace(**{**hit["trace"], "cached": True})
    submit_calls: list[dict] = []

    try:
        session = provider.start(system, specs, gen)
    except LLMError as exc:
        trace.error = str(exc)
        return trace
    session.add_user(task)
    nudges = 0
    try:
        for turn_index in range(max_turns):
            turn = session.send()
            trace.turns += 1
            if turn.stop_reason == "refusal":
                trace.error = f"model refused (category: {turn.refusal_category or 'unknown'})"
                break
            results: list[ToolResult] = []
            complete = False
            for call in turn.tool_calls:
                trace.tool_calls.append(call.name)
                if call.parse_error:
                    results.append(ToolResult(call.id, f"Could not parse arguments: {call.parse_error}", True))
                elif call.name == terminal:
                    submit_calls.append(call.arguments)
                    ok, message = submission.accept(call.arguments)
                    complete = complete or ok
                    results.append(ToolResult(call.id, message, not ok))
                elif call.name in by_name:
                    try:
                        output = by_name[call.name](call.arguments)
                        if len(output) > MAX_TOOL_OUTPUT_CHARS:
                            output = output[:MAX_TOOL_OUTPUT_CHARS] + "\n... (truncated)"
                        results.append(ToolResult(call.id, output))
                    except Exception as exc:  # tool errors go back to the model, not up the stack
                        results.append(ToolResult(call.id, f"{type(exc).__name__}: {exc}", True))
                else:
                    results.append(ToolResult(call.id, f"Unknown tool {call.name!r}.", True))
            if complete:
                break
            if turn.tool_calls:
                note = None
                if turn.stop_reason == "max_tokens":
                    note = f"Your reply was cut off. Keep it shorter and call {terminal} again."
                elif turn_index == max_turns - 2:
                    note = f"You have one turn left. Call {terminal} now with your final answer."
                session.add_tool_results(results, note)
                continue
            # no tool call - maybe the answer is sitting in the text as JSON
            recovered = extract_json_object(turn.text)
            if recovered is not None:
                submit_calls.append(recovered)
                ok, _ = submission.accept(recovered)
                if ok:
                    break
            if nudges >= 2:
                trace.error = f"agent ended without calling {terminal}"
                break
            nudges += 1
            session.add_user(f"Please call the {terminal} tool now with your final answer.")
        else:
            if not submission.has_result():
                trace.error = f"no submission after {max_turns} turns"
    except LLMError as exc:
        trace.error = str(exc)
        log.warning("%s failed: %s", name, exc)
    trace.usage = session.usage
    trace.duration_s = round(time.time() - start, 2)
    if key is not None and trace.error is None and submission.has_result():
        # tokens and time aren't stored: a cache hit costs nothing, so it reports nothing
        stored = trace.model_dump(exclude={"usage", "duration_s", "cached"})
        cache.put(key, {"trace": stored, "submit_calls": submit_calls,
                        "original_usage": trace.usage.model_dump()})
    return trace
