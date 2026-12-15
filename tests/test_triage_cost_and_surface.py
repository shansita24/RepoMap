"""Cost controls (cache, tiers, budgets, compact hand-offs) and attack-surface-originated hypotheses.

Scripted models and a canned scan: these tests pin the rules (what is cached, when a budget stops work, how an origin is recorded), not
model quality. Existing scanner-driven behaviour is covered by test_triage_pipeline / scenarios / hypothesis / verifier and must keep passing.
"""
import json

import pytest
from test_triage_pipeline import (FILES, PLAN, SEARCH, SUMMARY, ClefStub, Crash, Model, canned, cfg, clients, hyp, only_sql, stage_client, state_of,
                                  tool, verdict)

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.sast.providers import Reply, Usage
from repomap.sast.tools import ToolBox
from repomap.triage import pipeline as PL
from repomap.triage import surface as SF
from repomap.triage import tiers as TI
from repomap.triage.config import SurfaceConfig, Thresholds, TriageConfig
from repomap.triage.hypothesis import HypothesisAgent, HypothesisStage
from repomap.triage.dedupe import absorb, cluster_duplicates, primary_of
from repomap.triage.prefilter import run_prefilter
from repomap.triage.schema import ORIGIN_SCANNER, ORIGIN_SURFACE, Finding, FindingAnalysis, State
from repomap.triage.scanners import ScanReport
from repomap.triage.store import RunStore
from repomap.triage.tools import ToolCache, TriageTools
from repomap.triage.usage import FindingBudget, RunBudget, add_cost, finding_tokens

APP = {
    "app/main.py": ("from flask import Flask, request\nimport requests\n\napp = Flask(__name__)\n\n\n@app.route('/fetch', methods=['POST'])\n"
                    "def fetch():\n    url = request.form['url']\n    return requests.get(url).text\n\n\n"
                    "@app.route('/health')\ndef health():\n    return 'ok'\n"),
    "app/util.py": "def helper(x):\n    return x\n",
    "tests/test_main.py": "import requests\n\n\ndef test_x():\n    requests.get('http://example.test')\n",
}


def write(root, files):
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def app_repo(tmp_path_factory):
    return write(tmp_path_factory.mktemp("surf") / "proj", APP)


@pytest.fixture(scope="module")
def app_ctx(app_repo):
    return SecurityContext(app_repo, analyze_repo(app_repo, app_repo.parent / "cache", security=True))


@pytest.fixture()
def repo(tmp_path):
    return write(tmp_path / "proj", FILES)


class Spend(Model):
    """A model that reports a fixed token usage per call."""
    def __init__(self, replies=(), tokens=(10, 5), **kw):
        super().__init__(replies, **kw)
        self.tokens = tokens

    def chat(self, messages, **kw):
        r = super().chat(messages, **kw)
        return Reply(r.text, Usage(self.tokens[0], self.tokens[1], 1), r.provider, r.model)


# ---------------------------------------------------------------------------
# tool-result caching, context windows
# ---------------------------------------------------------------------------

def test_a_repeated_call_in_one_investigation_is_answered_with_a_note_not_the_result_again(app_ctx):
    t = TriageTools(app_ctx, ToolBox(app_ctx))
    first = t.call("read_file", {"path": "app/main.py", "start_line": 7, "end_line": 12})
    again = t.call("read_file", {"path": "app/main.py", "start_line": 7, "end_line": 12})
    assert first.evidence and "source" in first.text
    assert "identical to your earlier read_file call" in again.text and "source" not in again.text and not again.evidence
    assert t.stats.calls == 2 and t.stats.duplicates == 1                      # it still counts against the agent's budget


def test_the_run_cache_serves_the_same_read_to_another_investigation_without_asking_the_analyzer_again(app_ctx, monkeypatch):
    asked = []
    real = app_ctx.source_block
    monkeypatch.setattr(app_ctx, "source_block", lambda *a, **k: asked.append(a) or real(*a, **k))
    cache = ToolCache()
    a, b = TriageTools(app_ctx, None, shared=cache), TriageTools(app_ctx, None, shared=cache)
    r1 = a.call("read_file", {"path": "app/main.py", "start_line": 7, "end_line": 12})
    r2 = b.call("read_file", {"path": "app/main.py", "start_line": 7, "end_line": 12})
    assert r1.text == r2.text and len(asked) == 1 and b.stats.cache_hits == 1 and a.stats.cache_hits == 0
    assert b.stats.evidence_calls == 1                                         # a cached answer is still evidence for the asker
    assert cache.as_dict()["hits"] == 1


def test_two_spellings_of_the_same_window_are_one_cache_entry(app_ctx):
    cache = ToolCache()
    a, b = TriageTools(app_ctx, None, shared=cache, max_read_lines=100), TriageTools(app_ctx, None, shared=cache, max_read_lines=100)
    a.call("read_file", {"path": "app/main.py", "start_line": 3})
    b.call("read_file", {"path": "app/main.py", "start_line": "3", "end_line": 53})            # the default window, spelled out
    assert b.stats.cache_hits == 1


def test_find_definition_and_find_callers_are_cached_across_investigations(app_ctx, monkeypatch):
    looked = []
    real = TriageTools._symbols_named
    monkeypatch.setattr(TriageTools, "_symbols_named", lambda self, name: looked.append(name) or real(self, name))
    cache = ToolCache()
    a, b = TriageTools(app_ctx, None, shared=cache), TriageTools(app_ctx, None, shared=cache)
    for t in (a, b):
        t.call("find_definition", {"name": "fetch"})
        t.call("find_callers", {"symbol": "helper"})
    assert looked == ["fetch", "helper"] and b.stats.cache_hits == 2


def test_a_malformed_call_is_never_cached_and_still_counts_as_invalid(app_ctx):
    cache = ToolCache()
    a, b = TriageTools(app_ctx, None, shared=cache), TriageTools(app_ctx, None, shared=cache)
    for t in (a, b):
        r = t.call("read_file", {"path": "../../etc/passwd"})
        assert r.invalid
    assert a.stats.invalid == 1 and b.stats.invalid == 1 and b.stats.cache_hits == 0


def test_a_file_is_never_returned_whole_and_results_are_size_bounded(app_ctx, tmp_path):
    big = write(tmp_path / "big", {"m.py": "\n".join(f"x{i} = {i}" for i in range(2000)) + "\n"})
    ctx = SecurityContext(big, analyze_repo(big, tmp_path / "bc", security=True))
    t = TriageTools(ctx, None, max_read_lines=40, max_result_chars=1500)
    r = t.call("read_file", {"path": "m.py", "start_line": 1, "end_line": 1999})
    assert len(r.text) <= 1500 + 60 and '"end_line":40' in r.text                   # the window was cut to 40 lines, the text to 1500 characters
    t2 = TriageTools(ctx, None, max_read_lines=40)
    assert json.loads(t2.call("read_file", {"path": "m.py"}).text)["end_line"] <= 40


# ---------------------------------------------------------------------------
# complexity tiers
# ---------------------------------------------------------------------------

def test_tiers_follow_what_the_investigation_has_to_establish(app_ctx):
    F = lambda **k: Finding(**{"scanner": "semgrep", "rule_id": "r", "title": "t", "category": "other", "severity": "medium", "confidence": "high",
                               "file": "app/main.py", "line_start": 9, "line_end": 9, "message": "m", **k})
    assert TI.classify(F(scanner="gitleaks", category="secret"), app_ctx)[0] == 0
    assert TI.classify(F(scanner="repomap", rule_id="database-file-committed", category="repository-hygiene"), app_ctx)[0] == 0
    assert TI.classify(F(scanner="repomap", rule_id="flask-debug-enabled", category="configuration"), app_ctx)[0] == 0
    assert TI.classify(F(rule_id="ssrf", category="ssrf"), app_ctx)[0] == 1                      # the flagged function is itself a handler
    assert TI.classify(F(rule_id="missing-authorization", category="authorization"), app_ctx)[0] == 3
    assert TI.classify(F(category="sql-injection", file="app/util.py", line_start=2, line_end=2), app_ctx)[0] in (1, 2)


def test_a_cross_file_flow_is_tier_two(tmp_path):
    root = write(tmp_path / "x", {"app/routes.py": "from app import repo\n\n\ndef search(request):\n    return repo.query(request.args['q'])\n",
                                   "app/repo.py": "import sqlite3\n\n\ndef query(term):\n    return sqlite3.connect('x').execute(term)\n"})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "xc", security=True))
    f = Finding("semgrep", "sqli", "t", "sql-injection", "high", "high", "app/repo.py", 5, 5, "m")
    assert TI.classify(f, ctx)[0] == 2


def test_the_tier_sets_the_tool_budgets_within_the_global_ceilings():
    th = Thresholds()
    assert TI.tier_budget(0, th) == (2, 2) and TI.tier_budget(1, th)[0] == 5 and TI.tier_budget(3, th) == (8, 6)       # tier 3 hypothesis capped at 8
    assert TI.tier_budget(2, Thresholds(max_hypothesis_tool_calls=3, max_verifier_tool_calls=1)) == (3, 1)


# ---------------------------------------------------------------------------
# early stopping, plan, escalation
# ---------------------------------------------------------------------------

def _agent(model, th=None, local=False):
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import StageClient
    return HypothesisAgent(StageClient(ModelSpec("ollama" if local else "openai", model.model), model), th or Thresholds())


def _inputs(ctx):
    f = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app/main.py", 9, 9, "possible SQL injection",
                function_name="app.main.fetch", metadata={"function_span": [8, 10]})
    a = FindingAnalysis(f.id)
    a.tier = 1
    return f, a, TriageTools(ctx, ToolBox(ctx))


def test_the_first_tool_reply_must_carry_a_plan(app_ctx):
    f, a, tl = _inputs(app_ctx)
    no_plan = {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app/main.py"}}]}
    m = Model([no_plan, no_plan], local=False)
    r = _agent(m).investigate(f, a, app_ctx, tl)
    assert not r.ok and "plan" in r.error
    m2 = Model([tool(("read_file", {"path": "app/main.py"})), {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "SSRF", "root_cause": "url from the form reaches requests.get",
        "attack_path": ["fetch", "requests.get"], "evidence": [{"file": "app/main.py", "start_line": 10, "end_line": 10, "quote": "requests.get(url)", "reason": "x"}],
        "counter_evidence": [], "confidence": 0.8}}])
    r2 = _agent(m2).investigate(f, a, app_ctx, _inputs(app_ctx)[2])
    assert r2.ok and r2.plan["objective"] and r2.hypothesis["plan"] == r2.plan


def test_the_agent_is_told_when_to_stop_and_what_its_budget_is(app_ctx):
    f, a, tl = _inputs(app_ctx)
    m = Model([tool(("read_file", {"path": "app/main.py", "start_line": n})) for n in range(1, 9)])
    _agent(m).investigate(f, a, app_ctx, tl, tool_budget=5)
    system, first = m.calls[0][0]["content"], m.calls[0][1]["content"]
    for needle in ("plan", "STOP and answer", "Level 1", "Never read a whole file", "Never repeat a call"):
        assert needle in system, needle
    assert "Tool-call budget for this investigation: 5" in first
    assert "simple finding" in json.dumps(m.calls[1][-1])                      # a tier-0/1 finding is nudged to answer once it holds evidence


def test_a_spent_tool_budget_ends_the_investigation_instead_of_burning_turns(app_ctx):
    f, a, tl = _inputs(app_ctx)
    m = Model([tool(("read_file", {"path": "app/main.py", "start_line": n}), ("grep_repo", {"pattern": f"p{n}"})) for n in (1, 2, 3, 4, 5, 6)])
    r = _agent(m, Thresholds(max_hypothesis_turns=8)).investigate(f, a, app_ctx, tl, tool_budget=2)
    assert not r.ok and r.stopped == "budget_tools" and r.tool_calls == 2 and r.turns < 8


def test_a_followup_investigation_does_not_resend_the_function_or_the_structure(app_ctx):
    f, a, tl = _inputs(app_ctx)
    m = Model([tool(("grep_repo", {"pattern": "request.form"})), {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "SSRF", "root_cause": "x", "attack_path": ["a"],
        "evidence": [{"file": "app/main.py", "start_line": 9, "end_line": 9, "quote": "request.form", "reason": "x"}], "counter_evidence": [], "confidence": 0.7}}])
    _agent(m).investigate(f, a, app_ctx, tl, request="is url attacker-controlled?", prior={"root_cause": "old", "evidence": [{"file": "x", "quote": "y" * 900}]})
    first = m.calls[0][1]["content"]
    assert "SURROUNDING CODE" not in first and "repomap_structure" not in first and "THE VERIFIER NEEDS THIS" in first and "y" * 900 not in first


def test_tier_zero_is_tried_on_the_local_model_first_and_a_weak_answer_escalates_to_the_hosted_one(app_ctx):
    th = Thresholds(local_first_tiers=(0,))                                   # opt-in: a local tool loop saves tokens but costs wall-clock time
    f, a, _ = _inputs(app_ctx)
    a.tier = 0
    good = [tool(("read_file", {"path": "app/main.py"})), {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "x", "root_cause": "r", "attack_path": ["a"], "confidence": 0.9,
        "evidence": [{"file": "app/main.py", "start_line": 9, "end_line": 9, "quote": "request.form", "reason": "x"}], "counter_evidence": []}}]
    local, luna = Model(good, local=True, name="qwen"), Model([], name="luna")
    stage = HypothesisStage(stage_client(luna), stage_client(local, "ollama"), th)
    out = stage.run(f, a, app_ctx, lambda: TriageTools(app_ctx, ToolBox(app_ctx)))
    assert out.route == "qwen-simple" and not luna.calls and a.cost["hypothesis_local"]["model_calls"] == 2 and "hypothesis" not in a.cost
    # a weak local answer (low confidence) is redone by the hosted model, and the record says so
    weak = [tool(("read_file", {"path": "app/main.py"})), {**good[1], "hypothesis": {**good[1]["hypothesis"], "confidence": 0.2}}]
    f2, a2, _ = _inputs(app_ctx)
    a2.tier = 0
    local2, luna2 = Model(weak, local=True, name="qwen"), Model(good, name="luna")
    out2 = HypothesisStage(stage_client(luna2), stage_client(local2, "ollama"), th).run(f2, a2, app_ctx, lambda: TriageTools(app_ctx, ToolBox(app_ctx)))
    assert out2.route == "luna-after-qwen" and out2.escalated and luna2.calls and a2.routing.escalated


@pytest.mark.parametrize("tier,sev", [(2, "medium"), (3, "medium"), (0, "critical"), (1, "critical")])
def test_cross_file_access_control_and_critical_findings_go_straight_to_the_hosted_model(app_ctx, tier, sev):
    f, a, _ = _inputs(app_ctx)
    a.tier, f.severity = tier, sev
    good = [tool(("read_file", {"path": "app/main.py"})), {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "x", "root_cause": "r", "attack_path": ["a"], "confidence": 0.9,
        "evidence": [{"file": "app/main.py", "start_line": 9, "end_line": 9, "quote": "request.form", "reason": "x"}], "counter_evidence": []}}]
    local, luna = Model([], local=True, name="qwen"), Model(good, name="luna")
    out = HypothesisStage(stage_client(luna), stage_client(local, "ollama"), Thresholds()).run(f, a, app_ctx, lambda: TriageTools(app_ctx, ToolBox(app_ctx)))
    assert out.route == "luna" and not local.calls


def test_a_cheaper_hosted_model_serves_tier_one_when_configured_and_escalates_when_weak(app_ctx):
    f, a, _ = _inputs(app_ctx)
    good = [tool(("read_file", {"path": "app/main.py"})), {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "x", "root_cause": "r", "attack_path": ["a"], "confidence": 0.9,
        "evidence": [{"file": "app/main.py", "start_line": 9, "end_line": 9, "quote": "request.form", "reason": "x"}], "counter_evidence": []}}]
    terra, luna = Model(good, name="terra"), Model([], name="luna")
    out = HypothesisStage(stage_client(luna), None, Thresholds(), simple=stage_client(terra)).run(f, a, app_ctx, lambda: TriageTools(app_ctx, ToolBox(app_ctx)))
    assert out.route == "simple" and not luna.calls and a.cost["hypothesis"]["model_calls"] == 2


# ---------------------------------------------------------------------------
# deduplication and provenance
# ---------------------------------------------------------------------------

def F(scanner, rule, file="app/main.py", line=10, cat="ssrf", sev="medium", **kw):
    return Finding(scanner, rule, rule, cat, sev, "medium", file, line, line, "m", **kw)


def test_the_same_issue_from_two_scanners_becomes_one_candidate_with_both_origins_in_provenance(tmp_path):
    root = write(tmp_path / "d", APP)
    sem, nat = F("semgrep", "python.flask.security.injection.ssrf-requests"), F("repomap", "ssrf", line=11)
    out = run_prefilter([sem, nat], root, None)
    assert len(out.kept) == 1 and out.metrics["deterministic_duplicates"] == 1
    kept = out.kept[0]
    assert set(kept.engines) == {"semgrep", "repomap"} and kept.provenance[0]["scanner"] in ("semgrep", "repomap") and kept.origins == [ORIGIN_SCANNER]


def test_a_scanner_finding_and_an_attack_surface_nomination_of_the_same_sink_are_one_finding_with_both_origins(tmp_path):
    root = write(tmp_path / "d", APP)
    scan, nom = F("semgrep", "ssrf-requests"), F("attack_surface", "surface-sink-network-request")
    assert nom.origins == [ORIGIN_SURFACE] and scan.origins == [ORIGIN_SCANNER]
    out = run_prefilter([nom, scan], root, None)
    assert [f.scanner for f in out.kept] == ["semgrep"]                              # the scanner's evidence is the primary
    k = out.kept[0]
    assert k.origins == [ORIGIN_SCANNER, ORIGIN_SURFACE] and k.provenance[0]["origins"] == [ORIGIN_SURFACE]
    d = out.dropped[0]
    assert d.code == "DUPLICATE" and d.finding.scanner == "attack_surface" and d.duplicate_of == k.id


def test_a_nomination_is_not_merged_with_a_different_defect_in_the_same_file(tmp_path):
    root = write(tmp_path / "d", APP)
    out = run_prefilter([F("semgrep", "sqli", cat="sql-injection"), F("attack_surface", "surface-sink-network-request")], root, None)
    assert len(out.kept) == 2 and {tuple(f.origins) for f in out.kept} == {(ORIGIN_SCANNER,), (ORIGIN_SURFACE,)}


def test_a_scanner_only_group_keeps_its_existing_primary_choice():
    a, b = F("bandit", "B608", cat="sql-injection", sev="high"), F("semgrep", "sqli", cat="sql-injection", sev="medium")
    assert primary_of([a, b]) is a and a.origins == [ORIGIN_SCANNER]


# ---------------------------------------------------------------------------
# attack-surface candidates: structured, bounded, deterministic
# ---------------------------------------------------------------------------

def test_the_surface_map_nominates_the_reachable_sink_with_its_source_and_entrypoint(app_ctx):
    fs, met = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True))
    ssrf = [f for f in fs if f.category == "ssrf"]
    assert len(ssrf) == 1 and ssrf[0].file == "app/main.py" and ssrf[0].scanner == "attack_surface" and ssrf[0].origins == [ORIGIN_SURFACE]
    s = ssrf[0].metadata["surface"]
    assert s["entrypoint"].endswith("/fetch") and s["tainted_flow"] and "request.form" in (s.get("source") or "") and s["guarded"] is False
    assert not any(f.file.startswith("tests/") for f in fs)                         # test code is never a surface
    assert met["surfaces_total"] > met["selected"] >= 1


def test_selection_is_deterministic(app_ctx):
    a, _ = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True))
    b, _ = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True))
    assert [(f.id, f.metadata["surface_score"]) for f in a] == [(f.id, f.metadata["surface_score"]) for f in b]


def test_the_candidate_limits_are_enforced_and_every_drop_is_counted(app_ctx):
    none, met = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True, max_attack_surfaces=0))
    assert none == [] and met["dropped"]["beyond max_attack_surfaces"] >= 1
    only_sql, met2 = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True, categories=("sql",)))
    assert only_sql == [] and met2["dropped"]["category not configured"] >= 1
    high, met3 = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True, min_risk=5))
    assert met3["dropped"].get("below the risk threshold", 0) >= 1


def test_a_sink_nothing_external_reaches_is_not_a_surface(tmp_path):
    root = write(tmp_path / "u", {"lib/job.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n"})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "uc", security=True))
    fs, met = SF.surface_findings(ctx, SurfaceConfig(enabled=True))
    assert fs == [] and met["dropped"].get("no external entry reaches the sink", 0) >= 1


def test_the_surface_candidate_is_an_ordinary_finding_the_whole_pipeline_understands(app_ctx):
    f = SF.surface_findings(app_ctx, SurfaceConfig(enabled=True))[0][0]
    g = Finding.from_dict(f.as_dict())
    assert g.origins == [ORIGIN_SURFACE] and g.metadata["surface"] == f.metadata["surface"] and g.category == f.category
    from repomap.triage.families import rule_family
    assert rule_family(f.scanner, f.rule_id, f.category) in ("ssrf", "missing-authorization", "sqli", "path-traversal", "xss", "command-injection")


# ---------------------------------------------------------------------------
# the pipeline: scanner path unchanged, attack-surface path joins it
# ---------------------------------------------------------------------------

SSRF_HYP = {"action": "final", "hypothesis": {
    "verdict": "hypothesis", "vulnerability_type": "Server-side request forgery", "title": "SSRF through POST /fetch",
    "root_cause": "the url form field is passed to requests.get with no validation", "attack_path": ["POST /fetch", "request.form['url']", "requests.get"],
    "remediation": "allow-list the destination", "confidence": 0.8,
    "evidence": [{"file": "app/main.py", "start_line": 10, "end_line": 10, "quote": "requests.get(url)", "reason": "outbound request to the user value"}],
    "counter_evidence": []}}
SSRF_NONE = {"action": "final", "hypothesis": {
    "verdict": "refuted_by_agent", "vulnerability_type": "none", "root_cause": "the target is fixed in configuration, not taken from the request",
    "attack_path": [], "confidence": 0.8, "evidence": [],
    "counter_evidence": [{"file": "app/main.py", "start_line": 10, "end_line": 10, "quote": "requests.get(url)", "reason": "x"}]}}
READ_MAIN = lambda: tool(("read_file", {"path": "app/main.py"}))


def surface_cfg(**kw):
    c = cfg(**kw.pop("th", {}))
    kw.setdefault("categories", ("ssrf",))                  # isolate the class under test; the other categories have their own tests
    c.attack_surface = SurfaceConfig(enabled=True, **kw)
    return c


def run_app(app_repo, tmp_path, cl, config, run_id="s1", scan=None):
    p = PL.Pipeline(config, cl, tmp_path / "runs")
    return p.run(app_repo, run_id=run_id, scan_report=scan or ScanReport(), runner=None)


def test_with_attack_surface_off_nothing_is_nominated_and_the_stage_does_not_run(app_repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model([], name="luna"), sol=Model([], name="sol"))
    res = run_app(app_repo, tmp_path, cl, cfg())
    assert res.findings == [] and "surface" not in json.loads((res.run_dir / "run.json").read_text("utf-8"))["stages_done"]


def test_an_attack_surface_nomination_becomes_a_hypothesis_is_verified_and_confirmed(app_repo, tmp_path):
    luna = Model([READ_MAIN(), SSRF_HYP], name="luna")
    sol = Model([READ_MAIN(), verdict("confirmed", evidence=[{"file": "app/main.py", "start_line": 10, "end_line": 10, "quote": "requests.get(url)", "reason": "x"}])], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"ssrf": (0.7, 0.3)}))
    res = run_app(app_repo, tmp_path, cl, surface_cfg())
    f = next(f for f in res.findings if f.category == "ssrf")
    assert f.state == State.CONFIRMED.value and f.origins == [ORIGIN_SURFACE]
    assert len(sol.calls) == 2                                                    # it went through the SAME verifier
    row = next(r for r in res.verified if r["id"] == f.id)
    assert row["origin"] == "attack_surface" and row["entrypoint"].endswith("/fetch") and row["hypothesis_title"] == "SSRF through POST /fetch"
    assert "NO SCANNER REPORTED IT" in luna.calls[0][0]["content"] and "ATTACK SURFACE NOMINATED" in luna.calls[0][1]["content"]
    assert res.metrics["origins"]["attack_surface_only"]["confirmed"] == 1 and res.metrics["origins"]["scanner_only"]["candidates"] == 0


def test_the_verifier_can_still_refute_an_agent_originated_hypothesis(app_repo, tmp_path):
    luna = Model([READ_MAIN(), SSRF_HYP], name="luna")
    guard = [{"file": "app/main.py", "start_line": 9, "end_line": 9, "quote": "request.form", "reason": "a guard the investigator missed"}]
    sol = Model([READ_MAIN(), verdict("refuted", counter_evidence=guard)], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"ssrf": (0.7, 0.3)}))
    res = run_app(app_repo, tmp_path, cl, surface_cfg())
    f = next(f for f in res.findings if f.category == "ssrf")
    assert f.state == State.REFUTED.value and res.metrics["origins"]["attack_surface_only"]["refuted"] == 1


def test_when_the_evidence_is_insufficient_the_agent_does_not_invent_a_finding_and_no_verifier_call_is_spent(app_repo, tmp_path):
    luna, sol = Model([READ_MAIN(), SSRF_NONE], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"ssrf": (0.7, 0.3)}))
    res = run_app(app_repo, tmp_path, cl, surface_cfg())
    f = next(f for f in res.findings if f.category == "ssrf")
    a = res.analyses[f.id]
    assert f.state == State.REFUTED.value and a.verification_status == "no_hypothesis" and "found no vulnerability" in a.verifier_reasoning
    assert not sol.calls and not res.verified and res.metrics["origins"]["attack_surface_only"]["no_hypothesis"] == 1


def test_a_scanner_finding_that_the_surface_map_also_nominates_is_investigated_once_with_both_origins(app_repo, tmp_path):
    scan = ScanReport(findings=[Finding("semgrep", "ssrf-requests", "ssrf", "ssrf", "high", "high", "app/main.py", 10, 10, "ssrf", repository="proj")],
                      raw_counts={"semgrep": 1}, unique={"semgrep": 1})
    luna = Model([READ_MAIN(), SSRF_HYP], name="luna")
    sol = Model([READ_MAIN(), verdict("confirmed", evidence=[{"file": "app/main.py", "start_line": 10, "end_line": 10, "quote": "requests.get(url)", "reason": "x"}])], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"ssrf": (0.7, 0.3)}))
    res = run_app(app_repo, tmp_path, cl, surface_cfg(), scan=scan)
    ssrf = [r for r in res.verified if r["category"] == "ssrf"]
    assert len(ssrf) == 1 and ssrf[0]["origin"] == "scanner+attack_surface" and ssrf[0]["scanner"] == "semgrep"
    assert len(luna.calls) == 2 and len(sol.calls) == 2                             # ONE investigation, not two
    o = res.metrics["origins"]
    assert o["both"]["confirmed"] == 1 and o["duplicates_removed"]["attack_surface_nominations"] == 1 and o["attack_surface_only"]["candidates"] == 0


def test_attack_surface_hypotheses_respect_their_total_and_per_category_caps(app_repo, tmp_path):
    root = write(tmp_path / "many", {"app/a.py": "from flask import Flask, request\nimport requests, subprocess\napp = Flask(__name__)\n\n\n"
                                      "@app.route('/a')\ndef a():\n    return requests.get(request.args['u']).text\n\n\n"
                                      "@app.route('/b')\ndef b():\n    subprocess.run(request.args['c'], shell=True)\n    return 'x'\n"})
    luna = Model([READ_MAIN(), SSRF_NONE] * 4, name="luna")
    cl, *_ = clients(luna=luna, sol=Model([], name="sol"), clef=ClefStub())
    res = run_app(root, tmp_path, cl, surface_cfg(max_hypotheses=1, max_per_category=1, categories=("ssrf", "command_injection")))
    skipped = [a for a in res.analyses.values() if a.failure.startswith("not investigated: attack-surface cap")]
    surf = [f for f in res.findings if f.scanner == "attack_surface" and f.state != State.DROPPED.value]
    assert len(surf) >= 2 and len(skipped) == len(surf) - 1                       # one investigated, the rest reported with the reason, none lost
    assert all(f.state == State.UNVERIFIED.value for f in surf if res.analyses[f.id].failure)


def test_the_attack_surface_token_budget_stops_further_nominations_and_records_why(app_repo, tmp_path):
    root = write(tmp_path / "many2", {"app/a.py": "from flask import Flask, request\nimport requests, subprocess\napp = Flask(__name__)\n\n\n"
                                       "@app.route('/a')\ndef a():\n    return requests.get(request.args['u']).text\n\n\n"
                                       "@app.route('/b')\ndef b():\n    subprocess.run(request.args['c'], shell=True)\n    return 'x'\n"})
    luna = Spend([READ_MAIN(), SSRF_NONE] * 4, tokens=(5000, 500), name="luna")
    cl, *_ = clients(luna=luna, sol=Model([], name="sol"), clef=ClefStub())
    c = surface_cfg(token_budget=6000, max_hypotheses=10, max_per_category=10, categories=("ssrf", "command_injection"))
    res = run_app(root, tmp_path, cl, c)
    stopped = [a for a in res.analyses.values() if "attack-surface run token budget" in a.failure]
    assert stopped and all(a.failure.startswith("budget_exhausted") for a in stopped)


# ---------------------------------------------------------------------------
# budgets: per finding, per run, persistence, resume
# ---------------------------------------------------------------------------

def test_a_finding_that_exceeds_its_own_budget_ends_inconclusive_and_the_run_moves_on(repo, tmp_path):
    luna = Spend([SEARCH(), hyp()] * 2, tokens=(40000, 1000), name="luna")                  # 82k tokens per hypothesis call pair
    sol = Spend([SEARCH(), verdict()] * 2, tokens=(40000, 1000), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_tokens_per_finding=50000, max_run_tokens=None), cl, tmp_path / "runs").run(repo, run_id="b1", scan_report=canned(repo))
    over = [a for a in res.analyses.values() if a.failure.startswith("budget_exhausted")]
    assert len(over) == 2                                                                    # each hit ITS budget; neither consumed the other's
    assert all(f.state == State.UNVERIFIED.value for f in res.findings if f.state != State.DIRECT_REPORT.value)
    assert res.metrics["usage"]["budget_exhausted_findings"] == 2


def test_the_run_budget_stops_new_investigations_persists_state_and_names_the_reason(repo, tmp_path):
    luna = Spend(HYPO + HYPO, tokens=(8000, 500), name="luna")
    sol = Spend(VER + VER, tokens=(8000, 500), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    c = cfg(max_run_tokens=40000, run_token_reserve=20000)
    res = PL.Pipeline(c, cl, tmp_path / "runs").run(repo, run_id="b2", scan_report=canned(repo))
    done = [f for f in res.findings if f.state == State.CONFIRMED.value]
    stopped = [(f, res.analyses[f.id]) for f in res.findings if res.analyses[f.id].failure.startswith("budget_exhausted")]
    assert len(done) == 1 and len(stopped) == 1 and "run token budget" in stopped[0][1].failure
    assert any(n.startswith("BUDGET EXHAUSTED") for n in res.notes)
    meta = json.loads((res.run_dir / "run.json").read_text("utf-8"))
    assert meta["run_budget"]["exhausted"] and meta["run_budget"]["used"] == res.metrics["usage"]["total"]["hosted_tokens"]
    assert luna.calls and len(luna.calls) == 2                                              # the second finding cost no hosted call at all


def test_raising_the_budget_and_retrying_continues_without_repeating_finished_work(repo, tmp_path):
    luna = Spend(HYPO + HYPO, tokens=(8000, 500), name="luna")
    sol = Spend(VER + VER, tokens=(8000, 500), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    PL.Pipeline(cfg(max_run_tokens=40000, run_token_reserve=20000), cl, tmp_path / "runs").run(repo, run_id="b3", scan_report=canned(repo))
    first_luna, first_sol = len(luna.calls), len(sol.calls)
    cl2, luna2, sol2, pre2 = clients(luna=Spend(HYPO, tokens=(8000, 500), name="luna"), sol=Spend(VER, tokens=(8000, 500), name="sol"),
                                     clef=ClefStub(err=AssertionError("Clef must not run again")))
    res = PL.Pipeline(cfg(max_run_tokens=500000), cl2, tmp_path / "runs").run(repo, run_id="b3", retry_failed=True)
    assert res.resumed and {f.state for f in res.findings} == {State.CONFIRMED.value, State.DIRECT_REPORT.value} or all(
        f.state == State.CONFIRMED.value for f in res.findings)
    assert len(luna2.calls) == 2 and len(sol2.calls) == 2                                   # only the unfinished finding was investigated
    assert first_luna == 2 and first_sol == 2


def test_a_verifier_budget_stop_is_not_retried(repo, tmp_path):
    luna = Spend([SEARCH(), hyp()], tokens=(1000, 100), name="luna")
    sol = Spend([SEARCH(), verdict()] * 3, tokens=(60000, 1000), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_tokens_per_finding=50000, max_verifier_attempts=3), cl, tmp_path / "runs").run(repo, run_id="b4", scan_report=only_sql(repo))
    a = res.analyses[res.findings[0].id]
    assert a.failure.startswith("budget_exhausted") and res.metrics["verification"]["attempt_retries"] == 0 and len(sol.calls) == 1


def test_findings_are_investigated_best_first_so_a_limited_budget_buys_the_most(repo, tmp_path):
    luna = Spend(HYPO, tokens=(8000, 500), name="luna")
    sol = Spend(VER, tokens=(8000, 500), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_run_tokens=30000, run_token_reserve=20000), cl, tmp_path / "runs").run(repo, run_id="b5", scan_report=canned(repo))
    first = next(f for f in res.findings if f.state == State.CONFIRMED.value)
    assert first.severity == "high"                                                         # the secret (high) before the SQL finding (medium)


def test_cost_is_recorded_per_finding_and_summarised_exactly(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Spend(HYPO, tokens=(100, 10), name="luna"), sol=Spend(VER, tokens=(200, 20), name="sol"))
    res = PL.Pipeline(cfg(max_run_tokens=None), cl, tmp_path / "runs").run(repo, run_id="c1", scan_report=canned(repo))
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert a.cost["hypothesis"]["model_calls"] == 2 and a.cost["hypothesis"]["tokens_in"] == 200 and a.cost["verifier"]["tokens_out"] == 40
    u = res.metrics["usage"]
    assert u["stages"]["hypothesis"]["tokens"] == 220 and u["stages"]["verifier"]["tokens"] == 440 and u["total"]["hosted_tokens"] == 660
    assert u["ai_candidates"] == 1 and u["ratios"]["tokens_per_ai_candidate"] == 660 and u["ratios"]["model_calls_per_confirmed"] == 4.0
    text = PL.format_usage(res.metrics)
    for needle in ("Qwen (local)", "Clef", "Hypothesis", "Verifier", "Retries", "Total", "tokens/AI candidate", "budget:", "origin:"):
        assert needle in text, needle


def test_the_fingerprint_ignores_budgets_so_a_raised_budget_can_resume_the_run():
    from repomap.triage.store import config_fingerprint
    assert config_fingerprint(cfg()) == config_fingerprint(cfg(max_run_tokens=5, max_tokens_per_finding=9, max_verifier_tool_calls=1))
    assert config_fingerprint(cfg()) != config_fingerprint(cfg(qwen_min_confidence=0.9))


def test_budget_primitives():
    b = RunBudget(1000, reserve=300)
    assert b.can_start() == (True, "")
    b.add(750)
    ok, why = b.can_start()
    assert not ok and "cannot cover another investigation" in why and b.exhausted and b.remaining() == 250
    assert RunBudget(None).can_start(10 ** 9)[0] and RunBudget(None).remaining() is None
    a = FindingAnalysis("x")
    add_cost(a, "hypothesis", model_calls=3, tokens_in=900, tokens_out=100)
    assert finding_tokens(a) == 1000 and "token budget" in FindingBudget(1000, 99).exceeded(a) and "model-call" in FindingBudget(10 ** 6, 3).exceeded(a)
    assert FindingBudget(10 ** 6, 99).exceeded(a) == ""


HYPO = [SEARCH(), hyp()]
VER = [SEARCH(), verdict()]


# ---------------------------------------------------------------------------
# no-consequence notices, summaries only where they help, defaults that favour wall-clock time
# ---------------------------------------------------------------------------

def _low(rule, sev="low", scanner="bandit", cat="other", **kw):
    return Finding(scanner, rule, rule, cat, sev, "high", "app/repo.py", 2, 2, "m", **kw)


def test_notices_with_no_consequence_are_logged_not_investigated():
    fs = [_low("B101"), _low("B404"), _low("B110"), _low("B112"), _low("B608", cat="sql-injection"), _low("B101", sev="medium")]
    for f in fs:
        f.state = State.PREFILTERED.value
    an = {}
    n = PL.apply_low_value_policy(fs, an, Thresholds())
    assert n == 4 and [f.state for f in fs] == ["LOW_PRIORITY"] * 4 + ["PREFILTERED"] * 2
    assert "no security consequence" in an[fs[0].id].reasoning and State(fs[0].state) not in PL.REPORTABLE


def test_the_low_value_policy_is_configurable_and_never_touches_history_or_nominations():
    f = _low("B101")
    f.state = State.PREFILTERED.value
    assert PL.apply_low_value_policy([f], {}, Thresholds(low_value_families=())) == 0 and f.state == "PREFILTERED"
    h = _low("B101", metadata={"history": True})
    s = _low("surface-sink-x", scanner="attack_surface")
    for x in (h, s):
        x.state = State.PREFILTERED.value
    assert PL.apply_low_value_policy([h, s], {}, Thresholds()) == 0


def test_a_low_value_notice_costs_no_model_call_in_a_run(repo, tmp_path):
    scan = canned(repo)
    scan.findings.append(Finding("bandit", "B101", "assert", "other", "low", "high", "app/repo.py", 2, 2, "assert used", repository="proj"))
    cl, luna, sol, _ = clients(luna=Model(HYPO, name="luna"), sol=Model(VER, name="sol"), clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(repo, run_id="lv", scan_report=scan)
    assert state_of(res, "B101") == State.LOW_PRIORITY.value and res.metrics["final"]["low_priority_logged"] == 1
    assert cl.clef.calls == 2                                                    # not even a Clef call


def test_function_summaries_are_requested_only_for_findings_that_need_context(tmp_path):
    root = write(tmp_path / "s", APP)
    asked = []
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import StageClient
    m = Model(fn=lambda msgs: asked.append(1) or SUMMARY, local=True, name="qwen")
    cl = StageClient(ModelSpec("ollama", "qwen"), m)
    a = F("semgrep", "ssrf-requests", line=10)
    b = F("semgrep", "other-rule", line=14, cat="other")
    out = run_prefilter([a, b], root, cl, summary_filter=lambda f: f.line_start == 10)
    summarised = [fid for fid, an in out.analyses.items() if an.prefilter.get("function_summary")]
    assert summarised == [a.id]


def test_defaults_favour_wall_clock_time_without_adding_tokens():
    from repomap.triage.config import TriageConfig, load_config
    th = TriageConfig().thresholds
    assert TriageConfig().parallel == 4 and th.local_first_tiers == () and th.summary_min_tier == 2
    assert load_config(env={}).parallel == 4


def test_preflight_catches_a_rejected_key_before_any_investigation_is_paid_for():
    from repomap.sast.providers import ProviderError
    bad = Model([], name="luna", fail=ProviderError("HTTP 401: Invalid API Key", retryable=False))
    ok = Model([{"ok": True}], name="sol")
    cl, *_ = clients(luna=bad, sol=ok)
    problems = PL.preflight(cl)
    assert len(problems) == 1 and "hypothesis" in problems[0] and "401" in problems[0] and len(ok.calls) == 1
    healthy, *_ = clients(luna=Model([{"ok": True}], name="luna"), sol=Model([{"ok": True}], name="sol"))
    assert PL.preflight(healthy) == []


def test_gemini_is_a_provider_built_only_from_its_own_credentials(monkeypatch):
    from repomap.sast import providers as PV
    from repomap.triage.config import ModelSpec, load_config
    from repomap.triage.llm import build_provider, ProviderUnavailable
    with pytest.raises(ProviderUnavailable):
        build_provider(ModelSpec("gemini", "gemini-2.5-pro"), env={})                       # no key: unavailable, never a silent substitute
    p = build_provider(ModelSpec("gemini", "gemini-2.5-pro"), env={"GEMINI_API_KEY": "k-test"})
    assert p.name == "gemini:gemini-2.5-pro" and p.base_url.endswith("/v1beta/openai") and p._headers() == {"Authorization": "Bearer k-test"}
    seen = {}
    monkeypatch.setattr(PV, "_post", lambda url, body, headers, timeout, secrets: seen.update(url=url, body=body) or
                        {"choices": [{"message": {"content": "{}"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 1}})
    r = p.chat([{"role": "user", "content": "hi"}], max_tokens=50)
    assert seen["url"].endswith("/v1beta/openai/chat/completions") and seen["body"]["model"] == "gemini-2.5-pro" and r.usage.tokens_in == 3
    other = build_provider(ModelSpec("gemini", "m"), env={"GOOGLE_API_KEY": "g", "GEMINI_BASE_URL": "https://example.test/v1"})
    assert other.base_url == "https://example.test/v1"
    assert load_config(env={"REPOMAP_HYPOTHESIS_PROVIDER": "gemini", "REPOMAP_HYPOTHESIS_MODEL": "gemini-2.5-flash"}).hypothesis.label == "gemini:gemini-2.5-flash"
