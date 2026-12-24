"""The web UI's server, talked to over real HTTP. The model is scripted and Slither is faked."""

import http.client
import json
import re
import threading
import time
from importlib import resources

import pytest

from aptchecker.llm import AssistantTurn, LLMError, ScriptedProvider, ToolCall
from aptchecker.models import Finding, StaticRun
from aptchecker.tools import workspace
from aptchecker.web import create_server
from aptchecker.web.jobs import JobStore, check_files, config_from_options

BANK = """pragma solidity ^0.8.0;
import "./lib/Owned.sol";
contract Bank is Owned {
    function withdraw() public {}
}
"""
OWNED = "pragma solidity ^0.8.0;\ncontract Owned {\n    function setOwner(address a) public {}\n}\n"
FILES = [{"name": "src/Bank.sol", "content": BANK}, {"name": "src/lib/Owned.sol", "content": OWNED}]


def policy(role, system, transcript):
    if role == "auditor":
        if len(transcript) == 1:
            return AssistantTurn(tool_calls=[ToolCall("", "get_function", {"name": "withdraw", "contract": ""})])
        return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [{
            "function_name": "setOwner", "file": "lib/Owned.sol", "vulnerability": "<b>Anyone</b> can take over",
            "category": "access_control", "severity": "critical", "lines": [3], "code": "", "reason": "",
            "exploit_scenario": "", "recommendation": ""}]})])
    ids = re.findall(r"\[(F\d+)\]", transcript[0]["text"])
    return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": [
        {"finding_id": i, "correctness": 9, "severity": 9, "profitability": 8, "verdict": "confirmed",
         "criticism": "right"} for i in ids]})])


class Client:
    def __init__(self, server):
        self.port, self.token = server.server_port, server.token

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            return response, response.read().decode("utf-8")
        finally:
            connection.close()

    def get(self, path):
        response, text = self.request("GET", path)
        return response.status, json.loads(text)

    def post(self, path, body=None):
        response, text = self.request("POST", path, json.dumps(body or {}), {"X-Aptchecker-Token": self.token})
        return response.status, json.loads(text)

    def start(self, **options):
        status, job = self.post("/api/audits", {"files": FILES, "main": "src/Bank.sol", "options": options})
        assert status == 201, job
        return job["id"]

    def finish(self, job_id):
        for _ in range(500):
            job = self.get(f"/api/audits/{job_id}")[1]
            if job["status"] not in ("queued", "running"):
                return job
            time.sleep(0.01)
        raise AssertionError(f"still {job['status']}")


@pytest.fixture
def make_server(tmp_path, monkeypatch):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: name == "slither")
    monkeypatch.setitem(workspace.STATIC_TOOLS, "slither", lambda path, source, **_: StaticRun(
        tool="slither", ok=True, findings=[Finding(function_name="withdraw", vulnerability="reentrancy-eth",
                                                   severity="high", category="reentrancy", source="slither")]))
    servers = []

    def make(model=policy):
        server = create_server(0, root=str(tmp_path / "web"), provider_factory=lambda *_: ScriptedProvider(model))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        servers.append(server)
        return Client(server)

    yield make
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def web(make_server):
    return make_server()


# ---- a whole audit

def test_agent_audit_from_upload_to_download(web, tmp_path):
    job_id = web.start(mode="agents", auditors=1, static_tools=["slither"])
    job = web.finish(job_id)
    assert job["status"] == "done" and job["error"] is None
    assert job["counts"] == {"critical": 1, "high": 1}
    kinds = [e["kind"] for e in job["events"]]
    assert kinds[0] == "start" and kinds[-1] == "done"
    assert {"static_done", "agent_start", "tool_call", "agent_done"} <= set(kinds)
    assert job["events"][0]["files"] == ["Bank.sol", "lib/Owned.sol"]
    assert web.get(f"/api/audits/{job_id}?after={job['next']}")[1]["events"] == []

    report = job["report"]
    assert report["contract"] == "src/Bank.sol"
    assert {r["finding"]["file"] for r in report["ranked"]} == {"", "lib/Owned.sol"}
    assert web.get(f"/api/audits/{job_id}/source")[1] == {f["name"]: f["content"] for f in FILES}
    assert str(tmp_path) not in json.dumps(job)

    for kind, marker in [("json", '"ranked"'), ("md", "# "), ("html", "&lt;b&gt;Anyone"), ("sarif", '"runs"')]:
        response, text = web.request("GET", f"/api/audits/{job_id}/report.{kind}")
        assert response.status == 200 and marker in text
        assert response.headers["Content-Disposition"] == f"attachment; filename*=UTF-8''Bank.{kind}"
    assert web.get(f"/api/audits/{job_id}/report.exe")[0] == 404


def test_static_audit_never_builds_a_provider(make_server):
    def no_model(*_):
        raise AssertionError("asked for a model")

    web = make_server(no_model)
    job = web.finish(web.start(mode="static"))
    assert job["status"] == "done" and job["counts"] == {"high": 1} and job["report"]["model"] == "static-only"


def test_failures_are_shown_as_failures(make_server):
    def no_key(*_):
        raise LLMError("No Anthropic credentials found")

    job = (web := make_server(no_key)).finish(web.start(mode="agents", static_tools=[]))
    assert job["status"] == "failed" and "No Anthropic credentials" in job["error"]
    assert job["report"]["ranked"] == []


def test_cancel_then_delete(make_server, tmp_path):
    asked, go_on = threading.Event(), threading.Event()

    def slow(role, system, transcript):
        asked.set()
        go_on.wait(10)
        return policy(role, system, transcript)

    web = make_server(slow)
    job_id = web.start(mode="agents", auditors=1, static_tools=[])
    assert asked.wait(10)
    status, answer = web.post(f"/api/audits/{job_id}/delete")
    assert status == 400 and "Stop the audit first" in answer["error"]
    assert web.post(f"/api/audits/{job_id}/cancel")[0] == 200
    go_on.set()
    assert web.finish(job_id)["status"] == "cancelled"

    assert (tmp_path / "web" / job_id).is_dir()
    assert web.post(f"/api/audits/{job_id}/delete")[0] == 200
    assert not (tmp_path / "web" / job_id).exists()
    assert web.get(f"/api/audits/{job_id}")[0] == 404 and web.get("/api/audits")[1] == []


def test_history_survives_a_restart(make_server, tmp_path):
    first = make_server()
    job_id = first.start(mode="static")
    first.finish(job_id)
    unfinished = tmp_path / "web" / "20260101-000000-abcdef"
    unfinished.mkdir()
    meta = {"name": "A.sol", "created": 0, "status": "running", "options": {}}
    (unfinished / "meta.json").write_text(json.dumps(meta))
    (tmp_path / "web" / "notes").mkdir()
    (tmp_path / "web" / "notes" / "meta.json").write_text("not ours")

    second = make_server()
    assert [(j["id"], j["status"]) for j in second.get("/api/audits")[1]] == [
        (job_id, "done"), (unfinished.name, "interrupted")]
    assert len(second.get(f"/api/audits/{job_id}")[1]["report"]["ranked"]) == 1


def test_a_job_is_saved_before_it_shows_as_finished(make_server, tmp_path, monkeypatch):
    save, seen = JobStore._save, []

    def spy(store, job, **changes):
        save(store, job, **changes)
        on_disk = json.loads((tmp_path / "web" / job.id / "meta.json").read_text())
        seen.append((job.status, on_disk["status"]))

    monkeypatch.setattr(JobStore, "_save", spy)
    web = make_server()
    assert web.finish(web.start(mode="static"))["status"] == "done"
    assert seen == [("queued", "queued"), ("running", "running"), ("running", "done")]


def test_uploads_cannot_import_files_of_the_server(web, tmp_path):
    (tmp_path / "Secret.sol").write_text("contract Secret {}")
    source = 'import "../../../../Secret.sol";\ncontract A {}\n'
    _, job = web.post("/api/audits", {"files": [{"name": "src/A.sol", "content": source}], "main": "src/A.sol",
                                      "options": {"mode": "static"}})
    start = web.finish(job["id"])["events"][0]
    assert start["files"] == ["A.sol"] and start["unresolved"] == ["../../../../Secret.sol"]


# ---- who may talk to it

def test_changes_need_the_token(web):
    body = json.dumps({"files": FILES, "main": "src/Bank.sol", "options": {"mode": "static"}})
    for headers in ({}, {"X-Aptchecker-Token": "guess"}, {"X-Aptchecker-Token": "gu\u00e9ss"}):
        assert web.request("POST", "/api/audits", body, headers)[0].status == 403
    assert web.get("/api/audits")[1] == []


def test_foreign_host_names_are_refused(web):
    for host in ("evil.example", f"evil.example:{web.port}", "127.0.0.1"):
        response, text = web.request("GET", "/", headers={"Host": host})
        assert response.status == 403 and web.token not in text
    assert web.request("GET", "/", headers={"Host": f"localhost:{web.port}"})[0].status == 200


def test_page_and_assets(web):
    response, page = web.request("GET", "/")
    assert response.status == 200 and web.token in page and "{{" not in page
    policy_header = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy_header and "unsafe" not in policy_header
    assets = re.findall(r'(?:src|href)="(static/[^"]+)"', page)
    assert len(assets) == 4
    for asset in assets:
        response, text = web.request("GET", "/" + asset)
        assert response.status == 200 and text
        assert web.token not in text
    for path in ("/static/../server.py", "/static/index.html", "/nope", "/api/audits/../../x", "/api/audits/x"):
        assert web.request("GET", path)[0].status == 404, path


def test_environment_never_contains_a_key(web, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "very-secret-value")
    response, text = web.request("GET", "/api/environment")
    assert response.status == 200 and "very-secret-value" not in text
    assert next(p for p in json.loads(text)["providers"] if p["name"] == "anthropic")["key_set"] is True


def test_bad_requests(web):
    token = {"X-Aptchecker-Token": web.token}
    assert web.request("POST", "/api/audits", "[1]", token)[0].status == 400
    assert web.request("POST", "/api/audits", "{nope", token)[0].status == 400
    assert web.request("POST", "/api/audits", None, {**token, "Content-Length": "99999999"})[0].status == 413
    assert web.post("/api/audits/20260101-000000-abcdef/cancel")[0] == 404
    status, answer = web.post("/api/audits", {"files": FILES, "main": "Other.sol"})
    assert status == 400 and "Pick the .sol file" in answer["error"]


# ---- checking what comes in

@pytest.mark.parametrize("name", ["../A.sol", "/etc/A.sol", "a/../../A.sol", "a//A.sol", ".hidden/A.sol", "C:\\A.sol",
                                  "A.sol\x00", "A.txt", "", "a\nb.sol", "x" * 300 + ".sol"])
def test_bad_file_names(name):
    with pytest.raises(ValueError):
        check_files([{"name": name, "content": ""}])


def test_other_unusable_uploads():
    def files(*names):
        return [{"name": name, "content": ""} for name in names]

    for bad in (None, [], ["A.sol"], [{"name": "A.sol"}], files("A.sol", "a.sol"), files("A.sol", "A.sol/B.sol"),
                files(*(f"{i}.sol" for i in range(500))), [{"name": "A.sol", "content": "x" * 3_000_000}]):
        with pytest.raises(ValueError):
            check_files(bad)
    good = ["@oz/token/ERC20.sol", "remappings.txt", "src\\B.sol", "caf\u00e9.sol"]
    assert list(check_files(files(*good))) == ["@oz/token/ERC20.sol", "remappings.txt", "src/B.sol", "caf\u00e9.sol"]


def test_options_are_limited_to_known_settings():
    cfg = config_from_options({"mode": "agents", "auditors": 3, "critic": False, "token_budget": 5000,
                               "base_url": "http://evil.example", "cache_dir": "/tmp/x"})
    assert (cfg.num_auditors, cfg.use_critic, cfg.token_budget, cfg.static_only) == (3, False, 5000, False)
    assert cfg.base_url is None and cfg.cache_dir is None
    for bad in ([], {"mode": "x"}, {"static_tools": ["rm"]}, {"static_tools": []}, {"auditors": 9}, {"auditors": True},
                {"token_budget": "1"}, {"provider": "x"}, {"provider": []}, {"effort": "x"}, {"model": "a b"}):
        with pytest.raises(ValueError):
            config_from_options(bad)


# ---- the page's texts

def test_every_text_the_page_uses_exists():
    static = resources.files("aptchecker.web").joinpath("static")
    texts, app = (static.joinpath(name).read_text(encoding="utf-8") for name in ("texts.js", "app.js"))
    keys = set(re.findall(r'(?:^|,)\s*(\w+): "', texts, re.M))
    used = set(re.findall(r'\bt\("(\w+)"', app))
    assert len(used) > 50 and used <= keys, used - keys
