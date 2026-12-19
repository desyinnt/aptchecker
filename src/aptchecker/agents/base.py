"""Provider-neutral agent loop: call tools until the agent submits its result."""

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


class Submission(Protocol):
    """The terminal tool of an agent (e.g. ``submit_findings``)."""

    spec: ToolSpec

    def accept(self, arguments: dict[str, Any]) -> tuple[bool, str]:
        """Record a submission. Returns (complete, message for the model)."""

    def result(self) -> Any:
        """Whatever has been accepted so far (may be partial)."""

    def has_result(self) -> bool: ...


def extract_json_object(text: str) -> dict | None:
    """Best-effort recovery of a JSON object from free text (for models that answer without calling the tool)."""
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
    """Run one agent to completion. The agent's output is left in ``submission``."""
    start = time.time()
    trace = AgentTrace(agent=name)
    by_name = {t.name: t for t in tools}
    specs = [ToolSpec(t.name, t.description, t.input_schema) for t in tools] + [submission.spec]
    terminal = submission.spec.name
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
            # The model stopped without calling a tool: try to salvage a JSON answer from its text.
            recovered = extract_json_object(turn.text)
            if recovered is not None:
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
    return trace
