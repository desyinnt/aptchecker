import json
import re

from aptchecker.cache import AgentCache
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.report import to_markdown

FINDING = {
    "function_name": "migrateTo", "vulnerability": "Anyone can become creator", "category": "access_control",
    "severity": "critical", "lines": [27, 28, 29], "code": "function migrateTo(address to) public {...}",
    "reason": "initWallet is public", "exploit_scenario": "call initWallet then migrateTo",
    "recommendation": "use a constructor",
}


class Policy:
    """Scripted model that counts how often it gets asked."""

    def __init__(self, refuse_auditor: bool = False):
        self.calls = 0
        self.refuse_auditor = refuse_auditor

    def __call__(self, role, system, transcript):
        self.calls += 1
        if role == "auditor":
            if self.refuse_auditor:
                return AssistantTurn(stop_reason="refusal", refusal_category="cyber")
            return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [FINDING]})])
        ids = re.findall(r"\[(F\d+)\]", transcript[0]["text"])
        # first call reviews one id, second call the rest: the replay has to rebuild both
        batch = ids[:1] if sum(e["type"] == "assistant" for e in transcript) == 0 else ids[1:]
        reviews = [{"finding_id": i, "correctness": 8, "severity": 9, "profitability": 7, "verdict": "confirmed",
                    "criticism": "right"} for i in batch]
        return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": reviews})])


def _cfg(tmp_path, **kw):
    settings = dict(num_auditors=2, static_tools=(), static_mode="off", static_candidates=False,
                    cache_dir=str(tmp_path / "cache"))
    return AuditConfig(**{**settings, **kw})


def _summary(report):
    return [(r.rank, r.score, r.finding.function_name, r.supporting_sources) for r in report.ranked]


def test_second_run_is_served_from_the_cache(tmp_path, wallet_path):
    first_policy, second_policy = Policy(), Policy()
    first = audit_contract(wallet_path, _cfg(tmp_path), ScriptedProvider(first_policy))
    assert first_policy.calls == 4  # two auditors, critic answering in two parts
    assert not any(t.cached for t in first.traces)

    second = audit_contract(wallet_path, _cfg(tmp_path), ScriptedProvider(second_policy))
    assert second_policy.calls == 0
    assert all(t.cached for t in second.traces)
    assert _summary(second) == _summary(first)
    assert len(second.reviews) == len(first.reviews) == 2
    assert second.usage.requests == 0
    assert "Reused from cache: 3 of 3 agent runs" in to_markdown(second)


def test_ablation_reuses_the_same_auditor_output(tmp_path, wallet_path):
    audit_contract(wallet_path, _cfg(tmp_path), ScriptedProvider(Policy()))
    policy = Policy()
    no_critic = audit_contract(wallet_path, _cfg(tmp_path, use_critic=False), ScriptedProvider(policy))
    assert policy.calls == 0  # auditors come straight from the full run
    assert [f.function_name for f in no_critic.candidates] == ["migrateTo", "migrateTo"]


def test_a_changed_prompt_is_a_miss(tmp_path, wallet_path):
    audit_contract(wallet_path, _cfg(tmp_path), ScriptedProvider(Policy()))
    policy = Policy()
    audit_contract(wallet_path, _cfg(tmp_path, top_k=3), ScriptedProvider(policy))  # top_k is in the prompt
    # both auditors run again; the critic gets the same candidates as before, so it's still a hit
    assert policy.calls == 2


def test_failed_runs_are_not_cached(tmp_path, wallet_path):
    cfg = _cfg(tmp_path, num_auditors=1, use_critic=False)
    first = audit_contract(wallet_path, cfg, ScriptedProvider(Policy(refuse_auditor=True)))
    assert any("refused" in e for e in first.errors)
    policy = Policy()
    second = audit_contract(wallet_path, cfg, ScriptedProvider(policy))
    assert policy.calls == 1 and second.errors == []


def test_corrupt_entries_count_as_misses(tmp_path):
    cache = AgentCache(tmp_path)
    key = cache.key(a=1)
    cache.put(key, {"x": 1})
    assert cache.get(key) == {"x": 1}
    path = tmp_path / key[:2] / f"{key}.json"
    path.write_text("{not json")
    assert cache.get(key) is None
    assert cache.key(a=1) == key and cache.key(a=2) != key
    assert json.loads(json.dumps(cache.key(b=[1, "x"]))) == cache.key(b=[1, "x"])
