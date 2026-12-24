"""Findings get their code from the parsed source, and unknown names are questioned once."""

from pathlib import Path

import pytest

from aptchecker.agents.auditor import SUBMIT_FINDINGS_SCHEMA, FindingsSubmission
from aptchecker.agents.base import run_agent
from aptchecker.control import RunControl
from aptchecker.llm import AssistantTurn, GenerationConfig, ScriptedProvider, ToolCall
from aptchecker.models import Finding
from aptchecker.tools.locate import attach_source
from aptchecker.tools.workspace import ContractWorkspace

FIXTURES = Path(__file__).parent / "fixtures"


def item(name, file="", lines=(), title="t", **kw):
    return {"function_name": name, "file": file, "vulnerability": title, "category": "logic_error", "severity": "high",
            "lines": list(lines), "reason": "", "exploit_scenario": "", "recommendation": "", **kw}


def located(path, name, file="", lines=()):
    finding = Finding(**item(name, file, lines))
    return attach_source(finding, ContractWorkspace.load(path)), finding


def test_the_model_is_not_asked_for_code():
    fields = SUBMIT_FINDINGS_SCHEMA["properties"]["findings"]["items"]
    assert "code" not in fields["properties"] and set(fields["required"]) == set(fields["properties"])


@pytest.mark.parametrize("name", ["withdraw", "Wallet.withdraw(uint256)", "withdraw(uint256 amount)"])
def test_code_comes_from_the_source(wallet_path, name):
    problem, f = located(wallet_path, name, lines=[23])
    assert problem is None and f.lines == [23]
    assert f.code.strip().startswith("function withdraw(uint256 amount)") and f.code.endswith("}")


@pytest.mark.parametrize("lines", [[], [0, 999]])
def test_missing_or_impossible_lines_become_the_whole_function(wallet_path, lines):
    _, f = located(wallet_path, "withdraw", lines=lines)
    src = ContractWorkspace.load(wallet_path).source
    assert "function withdraw" in src.lines[f.lines[0] - 1] and f.lines == list(range(f.lines[0], f.lines[0] + 5))


def test_impossible_lines_are_dropped_from_a_good_list(wallet_path):
    assert located(wallet_path, "withdraw", lines=[23, 999])[1].lines == [23]


def test_same_name_in_several_contracts(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text("interface I { function f(uint a) external; }\ncontract A {\n"
                    "  function f(uint a) external { a; }\n  function f(uint a, uint b) external { b; }\n}\n")
    assert "{ a; }" in located(path, "f")[1].code  # not the interface
    assert "{ b; }" in located(path, "f", lines=[4])[1].code
    assert located(path, "I.f")[1].code.startswith("interface I")


def test_findings_that_are_not_about_a_function(token_path):
    problem, f = located(token_path, "(contract)")
    assert (problem, f.code, f.lines) == (None, "", [])
    problem, f = located(token_path, "(contract)", lines=[1])
    assert problem is None and f.code == "pragma solidity >=0.4.22 <0.6.0;"
    problem, f = located(token_path, "balanceOf")
    assert problem is None and f.code.strip() == "mapping(address => uint256) public balanceOf;"
    problem, f = located(token_path, "Token")
    assert problem is None and f.code == "contract Token is Owned {"
    problem, f = located(token_path, "onlyOwner")
    assert problem is None and f.code.strip().startswith("modifier onlyOwner")


@pytest.mark.parametrize("name", ["foo", "overflow", "mint2"])
def test_names_in_comments_or_nowhere_are_unknown(token_path, name):
    problem, f = located(token_path, name)
    assert name in problem and f.code == ""


def test_functions_of_imported_files():
    main = FIXTURES / "project/Main.sol"
    problem, f = located(main, "transferOwnership", "./lib/Ownable.sol", [17])
    assert problem is None and f.file == "lib/Ownable.sol" and "owner = newOwner;" in f.code and f.lines == [17]
    # an inherited function reported for the audited file: the lines there mean nothing in the other one
    problem, f = located(main, "transferOwnership", "", [1])
    assert problem is None and f.file == "lib/Ownable.sol" and "owner = newOwner;" in f.code and 17 in f.lines
    problem, f = located(main, "transferOwnership", "lib/Nope.sol")
    assert "lib/Nope.sol" in problem and f.code == ""


# --- sending a submission back


def submission(path=FIXTURES / "Wallet.sol", top_k=5):
    return FindingsSubmission("auditor:test", top_k=top_k, ws=ContractWorkspace.load(path))


def test_unknown_names_are_sent_back_once():
    sub = submission()
    ok, reply = sub.accept({"findings": [item("withdraw"), item("withdrawAll"), item("deposit", "Bank.sol")]})
    assert not ok and "finding 2: Wallet.sol has no 'withdrawAll'" in reply and "'Bank.sol'" in reply
    assert "initWallet, deposit, withdraw, migrateTo" in reply and "1 finding(s) recorded" in reply
    # only the two in question come back; one is right now, the other stays unknown
    ok, _ = sub.accept({"findings": [item("migrateTo"), item("deposit", "Bank.sol")]})
    assert ok
    found = [(f.function_name, bool(f.code)) for f in sub.result()]
    assert found == [("withdraw", True), ("migrateTo", True), ("deposit", False)]


def test_resending_everything_replaces_the_list():
    sub = submission()
    sub.accept({"findings": [item("withdraw"), item("withdrawAll"), item("deposit")]})
    ok, _ = sub.accept({"findings": [item("withdraw"), item("migrateTo"), item("deposit")]})
    assert ok and [f.function_name for f in sub.result()] == ["withdraw", "migrateTo", "deposit"]


def test_a_questioned_finding_can_be_dropped():
    sub = submission()
    sub.accept({"findings": [item("withdraw"), item("withdrawAll")]})
    assert sub.accept({"findings": []})[0] and [f.function_name for f in sub.result()] == ["withdraw"]


def test_code_from_the_model_is_ignored():
    sub = submission()
    assert sub.accept({"findings": [item("withdraw", code="function withdraw() { /* made up */ }")]})[0]
    assert "made up" not in sub.result()[0].code and "msg.sender.transfer" in sub.result()[0].code


def _run(turns, max_turns=6, control=None, charge=0):
    script = iter(turns)

    class Provider(ScriptedProvider):
        def start(self, system, tools, gen):
            session = super().start(system, tools, gen)
            send = session.send

            def charged():
                session.usage.input_tokens += charge
                return send()

            session.send = charged
            return session

    sub = submission()
    provider = Provider(lambda *_: next(script))
    trace = run_agent(provider, name="auditor:test", system="s", task="t", tools=[], submission=sub,
                      gen=GenerationConfig(), max_turns=max_turns, control=control)
    return sub, trace, provider


def submit(*names):
    return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [item(n) for n in names]})])


def test_the_agent_gets_the_question_and_answers_it():
    sub, trace, provider = _run([submit("withdraw", "nope"), submit("deposit")])
    assert trace.error is None and trace.turns == 2
    assert [f.function_name for f in sub.result()] == ["withdraw", "deposit"]
    [question] = [e for e in provider.sessions[0].transcript if e["type"] == "tool_result"]
    assert question["is_error"] and "'nope'" in question["content"]


@pytest.mark.parametrize("rest, options", [
    ([], dict(max_turns=1)),  # no turn left to answer
    ([AssistantTurn(text="I'm done.")] * 3, {}),  # the model doesn't react
    ([AssistantTurn(tool_calls=[ToolCall("", "read_lines", {})])],  # over budget, and the last turn is wasted
     dict(control=RunControl(token_budget=10), charge=10)),
])
def test_findings_survive_an_unanswered_question(rest, options):
    sub, trace, _ = _run([submit("withdraw", "nope"), *rest], **options)
    assert trace.error is None
    assert [(f.function_name, bool(f.code)) for f in sub.result()] == [("withdraw", True), ("nope", False)]


def test_a_text_answer_is_told_what_was_wrong():
    text = AssistantTurn(text='{"findings": [{"function_name": "nope", "vulnerability": "x"}]}')
    sub, trace, provider = _run([text, submit("withdraw")])
    assert trace.error is None and [f.function_name for f in sub.result()] == ["withdraw"]
    assert "'nope'" in provider.sessions[0].transcript[2]["text"]
