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


TWO_BANKS = """contract Safe {
  mapping(address => uint) bal;
  function withdraw(uint a) external { bal[msg.sender] -= a; msg.sender.transfer(a); }
}
contract Bank {
  mapping(address => uint) bal;
  function withdraw(uint a) external { msg.sender.call.value(a)(""); bal[msg.sender] -= a; }
}
"""


def test_same_name_in_several_contracts(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text(TWO_BANKS)
    for name, lines in (("withdraw", [7]), ("withdraw", [6]), ("withdraw", [3, 6, 7]), ("Bank.withdraw", []),
                        ("Bank.withdraw(uint256)", [])):
        problem, f = located(path, name, lines=lines)
        assert problem is None and ".call.value" in f.code and f.lines == (lines or [7]), (name, lines)
    # nothing tells them apart, or the contract has no such function: ask instead of taking the first
    for name, lines in (("withdraw", []), ("withdraw", [99]), ("withdraw", [3, 7])):
        problem, f = located(path, name, lines=lines)
        assert problem == "'withdraw' could be Safe.withdraw (line 3) or Bank.withdraw (line 7)", lines
        assert f.code == "" and f.lines == lines
    assert "only Safe.withdraw (line 3) or Bank.withdraw" in located(path, "Vault.withdraw")[0]
    # the same for state variables
    assert "Safe.bal (line 2) or Bank.bal (line 6)" in located(path, "bal")[0]
    assert located(path, "Bank.bal")[1].lines == [6]


def test_overloads_and_interfaces(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text("interface I { function f(uint a) external; function g() external; }\ncontract A {\n"
                    "  function f(uint a) external { a; }\n  function f(uint a, uint b) external { b; }\n"
                    "  function g() external { }\n}\n")
    assert "{ b; }" in located(path, "f", lines=[4])[1].code
    assert located(path, "f")[0] == "'f' could be A.f (line 3) or A.f (line 4)"
    assert located(path, "g")[1].lines == [5]  # not the interface
    assert located(path, "I.f")[1].code.startswith("interface I")


@pytest.fixture
def vault_project(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/Ownable.sol").write_text(
        "contract Ownable {\n  address owner;\n"
        "  function transferOwnership(address n) public virtual { owner = n; }\n}\n")
    (tmp_path / "lib/Vault.sol").write_text("contract Vault {" + "\n" * 10 + "  function withdraw(uint a) external "
                                            "{ payable(msg.sender).transfer(a); }\n}\n")
    main = tmp_path / "Main.sol"
    main.write_text('import "./lib/Ownable.sol";\nimport "./lib/Vault.sol";\n'
                    "interface IVault {\n  function withdraw(uint a) external;\n" + "\n" * 10 + "}\n"
                    "contract Main is Ownable, Vault {\n"
                    "  function transferOwnership(address n) public override { require(n != address(0)); }\n}\n")
    return main


@pytest.mark.parametrize("name", ["withdraw", "Vault.withdraw", "Main.withdraw"])
@pytest.mark.parametrize("lines", [[], [11], [16]])  # 11 is right in Vault.sol, and inside of IVault in Main.sol
def test_the_function_wins_over_an_interface_in_another_file(vault_project, name, lines):
    problem, f = located(vault_project, name, lines=lines)
    assert (problem, f.file, f.lines) == (None, "lib/Vault.sol", [11]) and "transfer(a)" in f.code
    # unless the finding is about the interface
    for name, lines in (("IVault.withdraw", []), ("withdraw", [4])):
        problem, f = located(vault_project, name, lines=lines)
        assert (problem, f.file, f.lines) == (None, "", [4])


def test_overridden_functions(vault_project):
    problem, f = located(vault_project, "Ownable.transferOwnership")
    assert (problem, f.file, f.lines) == (None, "lib/Ownable.sol", [3]) and "owner = n" in f.code
    for name, file, lines in (("Main.transferOwnership", "", []), ("transferOwnership", "", [17])):
        problem, f = located(vault_project, name, file, lines)
        assert (problem, f.file, f.lines) == (None, "", [17]) and "require" in f.code
    assert located(vault_project, "transferOwnership", "lib/Ownable.sol")[1].lines == [3]
    assert located(vault_project, "transferOwnership")[0] == (
        "'transferOwnership' could be Main.transferOwnership (Main.sol, line 17) or "
        "Ownable.transferOwnership (lib/Ownable.sol, line 3)")
    # a variable here and a function of the same name elsewhere
    vault_project.write_text(vault_project.read_text() + "contract Other {\n  uint withdraw;\n}\n")
    problem, f = located(vault_project, "withdraw", lines=[20])
    assert (problem, f.file, f.code) == (None, "", "  uint withdraw;")
    # contracts and inherited state variables are found in the other file too
    assert located(vault_project, "Ownable")[1].code == "contract Ownable {"
    assert located(vault_project, "owner")[1].code.strip() == "address owner;"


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


def test_an_ambiguous_name_is_asked_about_once(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text(TWO_BANKS)
    for answer, code in (("Bank.withdraw", True), ("withdraw", False)):  # better without code than with a guess
        sub = submission(path)
        ok, reply = sub.accept({"findings": [item("withdraw")]})
        assert not ok and "Safe.withdraw" in reply and "Bank.withdraw" in reply and "Contract.function" in reply
        assert sub.accept({"findings": [item(answer)]})[0]
        [f] = sub.result()
        assert f.function_name == answer and (".call.value" in f.code) is code and bool(f.lines) is code
    assert "Contract.function" in str(SUBMIT_FINDINGS_SCHEMA)


def asked_about(*questioned, recorded=("A",)):
    """Findings called A, B...; the recorded ones are fine, the others have names the contract doesn't."""
    sub = submission()
    findings = [item("withdraw", title=t) for t in recorded] + [item(f"bad{t}", title=t) for t in questioned]
    assert not sub.accept({"findings": findings})[0]
    return sub


@pytest.mark.parametrize("answers, expected", [
    ([("deposit", "B")], "withdraw:A deposit:B badC:C"),
    ([("deposit", "C")], "withdraw:A badB:B deposit:C"),
    ([("withdraw", "A"), ("deposit", "B")], "withdraw:A deposit:B badC:C"),
    ([("migrateTo", "C"), ("deposit", "b ")], "withdraw:A deposit:b  migrateTo:C"),
    ([("deposit", "Another title")], "withdraw:A deposit:Another title badC:C"),  # same category
    ([("deposit", "X"), ("migrateTo", "C")], "withdraw:A deposit:X migrateTo:C"),
    ([("badB", "B"), ("badC", "C")], "withdraw:A badB:B badC:C"),
    ([], "withdraw:A"),
    # more than we asked for: everything again, or the answers and something new
    ([("withdraw", "A"), ("deposit", "B"), ("migrateTo", "D")], "withdraw:A deposit:B migrateTo:D"),
    ([("deposit", "B"), ("migrateTo", "C"), ("initWallet", "D")],
     "withdraw:A deposit:B migrateTo:C initWallet:D"),
])
def test_answers_replace_the_findings_they_belong_to(answers, expected):
    sub = asked_about("B", "C")
    ok, reply = sub.accept({"findings": [item(name, title=title) for name, title in answers]})
    found = [f"{f.function_name}:{f.vulnerability}" for f in sub.result()]
    assert ok and " ".join(found) == expected and f"Accepted {len(found)}" in reply


def test_answers_are_matched_by_category_and_lines_too():
    sub = submission()
    sub.accept({"findings": [item("bad1", title="B", category="access_control"), item("bad2", title="C", lines=[5]),
                             item("bad3", title="D", lines=[23])]})
    sub.accept({"findings": [item("withdraw", title="new title", lines=[23])]})
    assert [f.function_name for f in sub.result()] == ["bad1", "bad2", "withdraw"]
    sub.accept({"findings": [item("deposit", title="new title", category="access_control")]})  # in a second call
    assert [f.function_name for f in sub.result()] == ["deposit", "bad2", "withdraw"]


def test_an_unrelated_finding_does_not_replace_a_question():
    sub = asked_about("B", "C")
    sub.accept({"findings": [item("deposit", title="D", category="reentrancy")]})
    assert [f.vulnerability for f in sub.result()] == ["A", "B", "C", "D"]


def test_recorded_findings_with_the_same_title_are_kept_apart():
    sub = submission()
    sub.accept({"findings": [item("withdraw"), item("bad1"), item("bad2")]})
    sub.accept({"findings": [item("Wallet.withdraw"), item("deposit")]})
    assert [f.function_name for f in sub.result()] == ["Wallet.withdraw", "deposit", "bad2"]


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
