"""Progress events, cancelling and the token budget."""

import pytest

from aptchecker.agents.auditor import FindingsSubmission
from aptchecker.agents.base import OUT_OF_BUDGET, run_agent
from aptchecker.control import RunControl
from aptchecker.llm import AssistantTurn, GenerationConfig, ScriptedProvider, ToolCall
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.tools.workspace import ContractWorkspace

FINDING = {"function_name": "migrateTo", "vulnerability": "Anyone can drain", "category": "access_control",
           "severity": "critical", "lines": [27], "code": "", "reason": "", "exploit_scenario": "",
           "recommendation": ""}
LOOK = ("get_function", {"name": "migrateTo", "contract": ""})
SUBMIT = ("submit_findings", {"findings": [FINDING]})


def call(name, arguments):
    return AssistantTurn(tool_calls=[ToolCall("", name, arguments)])


class Costly(ScriptedProvider):
    """Every reply costs 1000 tokens."""

    def start(self, system, tools, gen):
        session = super().start(system, tools, gen)
        send = session.send

        def charged():
            session.usage.input_tokens += 900
            session.usage.output_tokens += 100
            session.usage.cache_read_input_tokens += 50_000  # must not count
            return send()

        session.send = charged
        return session


def run(wallet_path, turns, control):
    script = iter(turns)
    submission = FindingsSubmission("auditor:test", top_k=5)
    trace = run_agent(Costly(lambda *_: next(script)), name="auditor:test", system="s", task="audit",
                      tools=ContractWorkspace.load(wallet_path).tools(), submission=submission,
                      gen=GenerationConfig(), max_turns=8, control=control)
    return submission, trace


def test_events_follow_the_agent(wallet_path):
    seen = []
    run(wallet_path, [call(*LOOK), call(*SUBMIT)], RunControl(lambda kind, data: seen.append((kind, data))))
    assert [kind for kind, _ in seen] == ["agent_start", "tool_call", "tool_call", "agent_done"]
    assert seen[1][1] == {"agent": "auditor:test", "tool": "get_function", "call": "get_function(migrateTo)",
                          "tokens": 1000}
    assert seen[3][1]["turns"] == 2 and seen[3][1]["tokens"] == 2000 and seen[3][1]["error"] is None


def test_a_broken_listener_does_not_stop_the_audit(wallet_path):
    def broken(kind, data):
        raise RuntimeError("display is gone")

    submission, trace = run(wallet_path, [call(*SUBMIT)], RunControl(broken))
    assert trace.error is None and len(submission.result()) == 1


def test_over_budget_gives_one_last_turn(wallet_path):
    control = RunControl(token_budget=1500)
    submission, trace = run(wallet_path, [call(*LOOK), call(*LOOK), call(*SUBMIT)], control)
    assert trace.error is None and trace.turns == 3
    assert len(submission.result()) == 1 and control.spent == 3000


@pytest.mark.parametrize("last", [call(*LOOK), AssistantTurn(text="let me think")])
def test_wasting_the_last_turn_ends_the_run(wallet_path, last):
    submission, trace = run(wallet_path, [call(*LOOK), last, call(*SUBMIT)], RunControl(token_budget=1000))
    assert trace.error == OUT_OF_BUDGET and trace.turns == 2 and not submission.has_result()


def test_an_answer_in_plain_text_still_counts_on_the_last_turn(wallet_path):
    answer = AssistantTurn(text='{"findings": []}')
    submission, trace = run(wallet_path, [call(*LOOK), answer], RunControl(token_budget=1000))
    assert trace.error is None and submission.has_result()


def test_cancel_stops_before_the_next_request(wallet_path):
    control = RunControl(lambda kind, data: kind == "tool_call" and control.cancel())
    _, trace = run(wallet_path, [call(*LOOK), call(*SUBMIT)], control)
    assert trace.error == "cancelled" and trace.turns == 1


def _cfg(tmp_path, **kw):
    return AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False, use_critic=False,
                       cache_dir=str(tmp_path / "cache"), **kw)


def test_runs_cut_short_by_the_budget_are_not_cached(tmp_path, wallet_path):
    def policy(role, system, transcript):
        return call(*(LOOK if len(transcript) == 1 else SUBMIT))

    short = audit_contract(wallet_path, _cfg(tmp_path, token_budget=500), Costly(policy))
    assert short.traces[0].error is None and len(short.ranked) == 1
    full = audit_contract(wallet_path, _cfg(tmp_path), Costly(policy))
    assert not full.traces[0].cached
    assert audit_contract(wallet_path, _cfg(tmp_path), Costly(policy)).traces[0].cached


def test_agents_do_not_start_once_the_budget_is_gone(wallet_path):
    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False, token_budget=500)
    seen = []
    report = audit_contract(wallet_path, cfg, Costly(lambda *_: call(*SUBMIT)),
                            control=RunControl(lambda kind, data: seen.append(kind)))
    assert [t.turns for t in report.traces] == [1, 0]
    assert any("critic: not started" in e for e in report.errors)
    assert len(report.ranked) == 1  # still reported, only unreviewed
    assert seen[0] == "start" and seen[-1] == "done"
