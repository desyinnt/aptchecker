"""The extra auditor for functions nobody discussed (agents/second_look.py)."""

import re

import pytest

from aptchecker.agents.second_look import overlooked
from aptchecker.cli import _config_from_args, build_parser
from aptchecker.control import RunControl
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.models import AgentTrace, Finding
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.tools.facts import facts_for
from aptchecker.tools.workspace import ContractWorkspace
from aptchecker.web.jobs import config_from_options

SOURCE = """pragma solidity ^0.4.24;
contract Shop {
    address owner; uint price; uint visits; mapping(address => uint) balances;
    constructor() public { owner = msg.sender; }
    function visit() public { visits++; }
    function take(address who) public { owner = who; }
    function setPrice(uint p) public { if (msg.sender != 0x1111111111111111111111111111111111111111) throw; price = p; }
    function refund() public {
        msg.sender.transfer(balances[msg.sender]);
        balances[msg.sender] = 0;
    }
    function show() public view returns (uint) { return price; }
    function helper() internal { visits = 0; }
}
"""
FINDING = {"function_name": "refund", "file": "", "vulnerability": "State update after transfer",
           "category": "reentrancy", "severity": "low", "lines": [8], "code": "", "reason": "order",
           "exploit_scenario": "", "recommendation": ""}
FOUND = {**FINDING, "function_name": "take", "vulnerability": "Missing access control", "category": "access_control",
         "severity": "critical", "lines": [6], "reason": "Anyone can call take and become the owner."}


@pytest.fixture
def shop(tmp_path):
    path = tmp_path / "Shop.sol"
    path.write_text(SOURCE)
    return path


class Model:
    """The first auditors report refund(), the second look reports take()."""

    def __init__(self, fail_first=False, reads=()):
        self.first_messages, self.others = [], []  # of the second look and of the other auditors
        self.fail_first, self.reads = fail_first, reads

    def __call__(self, role, system, transcript):
        text = transcript[0]["text"]
        if role == "critic":
            ids = re.findall(r"\[(F\d+)\]", text)
            return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": [
                {"finding_id": i, "correctness": 8, "severity": 8, "profitability": 8, "verdict": "confirmed",
                 "criticism": "right"} for i in ids]})])
        if "what the others left out" in text:
            self.first_messages.append(text)
            return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [FOUND]})])
        self.others.append(text)
        if self.fail_first:
            return AssistantTurn(stop_reason="refusal", refusal_category="cyber")
        calls = [ToolCall("", name, arguments) for name, arguments in self.reads]
        return AssistantTurn(tool_calls=[*calls, ToolCall("", "submit_findings", {"findings": [FINDING]})])


def audit(path, model, control=None, **settings):
    cfg = AuditConfig(**{**dict(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False,
                                second_look=True), **settings})
    return audit_contract(path, cfg, ScriptedProvider(model), control=control)


def names(path, findings=(), traces=()):
    return [f.name for f in overlooked(facts_for(ContractWorkspace.load(path)), list(findings), list(traces))]


def test_the_riskiest_come_first(shop):
    # no view or internal function, and what only a fixed address can call goes last
    assert names(shop) == ["refund", "take", "visit", "setPrice"]


def test_mentioned_and_opened_functions_are_left_out(shop):
    about = Finding(function_name="Shop.refund()", vulnerability="v", reason="then call `visit` again")
    assert names(shop, [about]) == ["take", "setPrice"]
    opened = AgentTrace(agent="a", code_read=[{"name": "take", "contract": ""}, {"start": 8, "end": 11, "file": ""},
                                              {"start": 5}, {"start": "x", "end": 2}])
    assert names(shop, traces=[opened]) == ["visit", "setPrice"]
    part = AgentTrace(agent="a", code_read=[{"start": 8, "end": 9, "file": ""}])
    assert "refund" in names(shop, traces=[part])


def test_one_more_auditor_gets_the_leftovers(shop):
    model, seen = Model(reads=[("get_function", {"name": "visit", "contract": ""})]), []
    report = audit(shop, model, RunControl(lambda kind, data: seen.append((kind, data.get("agent")))))
    assert report.errors == [] and len(model.first_messages) == 1
    task = model.first_messages[0].rsplit("```", 1)[1]
    assert "- Shop.take (lines 6-6): no condition on msg.sender found; writes `owner`" in task
    assert "refund" not in task and "visit" not in task
    # everything up to the role is the same as for the first auditor, so the provider can read it from its cache
    first, again = (text[:text.index("the auditor who checks" if i else "the lead auditor")]
                    for i, text in enumerate((model.others[0], model.first_messages[0])))
    assert first == again and first.count("function take") == 1
    assert [t.agent for t in report.traces] == ["auditor:generalist", "auditor:second_look", "critic"]
    assert report.traces[0].code_read == [{"name": "visit", "contract": ""}]
    assert [(f.id, f.function_name, f.source) for f in report.candidates] == [
        ("F1", "refund", "auditor:generalist"), ("F2", "take", "auditor:second_look")]
    assert ("agent_start", "auditor:second_look") in seen and ("agent_done", "auditor:second_look") in seen
    assert report.candidates[1].claim.result == "supported"


def test_it_is_off_by_default(shop):
    model = Model()
    report = audit(shop, model, second_look=False)
    assert model.first_messages == [] and len(report.traces) == 2
    assert AuditConfig().second_look is False


def test_not_worth_a_run_if_nobody_looked_or_nothing_is_left(shop, tmp_path):
    model = Model(fail_first=True)
    assert len(audit(shop, model).traces) == 1 and model.first_messages == []
    small = tmp_path / "Small.sol"
    small.write_text("pragma solidity ^0.4.24;\ncontract S { uint n; function refund() public { n = 1; } }")
    model = Model()
    assert len(audit(small, model).traces) == 2 and model.first_messages == []


@pytest.mark.parametrize("stop, why", [(lambda control: control.cancel(), "cancelled"),
                                       (lambda control: control.charge(10), "the token budget was already used up")])
def test_budget_and_cancel_stop_it(shop, stop, why):
    control = RunControl(lambda kind, data: stop(control) if kind == "agent_done" else None, token_budget=5)
    model = Model()
    report = audit(shop, model, control)
    assert model.first_messages == []
    assert any(e.startswith(("code facts: ", "auditor:second_look: ")) and why in e for e in report.errors)
    assert [f.function_name for f in report.candidates] == ["refund"]


def test_it_is_cached_like_the_others(shop, tmp_path):
    first, second = Model(), Model()
    settings = {"cache_dir": str(tmp_path / "cache")}
    before = audit(shop, first, **settings)
    after = audit(shop, second, **settings)
    assert len(first.first_messages) == 1 and second.first_messages == []
    assert [t.cached for t in after.traces] == [True] * 3
    assert [r.finding.function_name for r in after.ranked] == [r.finding.function_name for r in before.ranked]


def test_a_source_the_facts_cannot_read_does_not_cost_the_audit(shop, monkeypatch):
    def broken(ws):
        raise RecursionError("too deep")

    monkeypatch.setattr("aptchecker.pipeline.facts_for", broken)
    report = audit(shop, Model())
    assert [f.function_name for f in report.candidates] == ["refund"]
    assert report.errors == ["code facts: RecursionError: too deep"]


@pytest.mark.parametrize("limit", ["TIME_LIMIT", "QUESTION_LIMIT"])
def test_the_audit_goes_on_when_the_facts_take_too_long(shop, monkeypatch, limit):
    calls = " ".join(f"f{i}();" for i in range(30))  # enough of them to get to a look at the clock
    shop.write_text(SOURCE + "contract Big { uint n; " + " ".join(
        f"function f{i}() public {{ n = {i}; {calls} }}" for i in range(30)) + "}")
    for module in ("tools.facts", "agents.second_look", "agents.claims"):
        monkeypatch.setattr(f"aptchecker.{module}.{limit}", 0, raising=False)
    model = Model()
    report = audit(shop, model)
    assert [f.function_name for f in report.candidates][:1] == ["refund"] and report.ranked[0].review
    assert any("gave up after 0 s, the code is too large" in e for e in report.errors), report.errors
    assert not any("Error" in e for e in report.errors)


def test_a_file_that_was_opened_by_its_short_name(tmp_path):
    path = "lib/" + "x" * 80 + "/Lib.sol"
    (tmp_path / path).parent.mkdir(parents=True)
    (tmp_path / path).write_text("pragma solidity ^0.4.24;\ncontract Lib { uint n; function run() public { n = 1; } }")
    (tmp_path / "Main.sol").write_text(f'import "./{path}";\ncontract Main {{ }}')
    shown = ContractWorkspace.load(tmp_path / "Main.sol").shown_names[path]
    assert shown != path and names(tmp_path / "Main.sol") == ["run"]
    for file in (shown, f"`{shown}`", path):
        opened = AgentTrace(agent="a", code_read=[{"start": 1, "end": 2, "file": file}])
        assert names(tmp_path / "Main.sol", traces=[opened]) == []


def test_old_traces_still_load():
    assert AgentTrace(**{"agent": "auditor:generalist", "tool_calls": ["get_function"]}).code_read == []


def test_options():
    args = build_parser().parse_args(["audit", "a.sol", "--second-look"])
    assert _config_from_args(args).second_look
    assert not _config_from_args(build_parser().parse_args(["audit", "a.sol"])).second_look
    assert config_from_options({"mode": "agents", "second_look": True}).second_look
    assert not config_from_options({"mode": "agents"}).second_look
