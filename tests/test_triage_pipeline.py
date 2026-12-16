"""Phases F, G, I: the inconclusive loop, persistence/resume, and the pipeline end to end (scripted models, canned scan)."""
import json
from pathlib import Path

import pytest

from repomap.core import analyze_repo
from repomap.sast.providers import ProviderError, Reply, Usage
from repomap.triage import clef as K
from repomap.triage import pipeline as PL
from repomap.triage.config import ModelSpec, Thresholds, TriageConfig
from repomap.triage.llm import StageClient
from repomap.triage.redact import secret_shape
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import Finding, State
from repomap.triage.store import RunStore, config_fingerprint

FILES = {
    "app/routes.py": "from app import repo\n\n\ndef search(request):\n    term = request.args['q']\n    return repo.query(term)\n",
    "app/repo.py": ("import sqlite3\n\n\ndef query(term):\n    conn = sqlite3.connect('x.db')\n"
                    "    return conn.execute(\"SELECT * FROM t WHERE n = '%s'\" % term).fetchall()\n"),
    "app/config.py": "API_KEY = 'sk-live-9fA2kQ7zLm4Xv8Rt1Bc6'\n",
    "tests/test_repo.py": "def test_q():\n    assert query('x')\n",
}
SECRET = "sk-live-9fA2kQ7zLm4Xv8Rt1Bc6"


class Crash(BaseException):
    """Simulates the process dying (not an Exception: the orchestrator must not swallow it)."""


class Model:
    def __init__(self, replies=(), local=False, name="m", fail=None, crash_on=None, fn=None):
        self.replies, self.local, self.name, self.model, self.fail, self.crash_on, self.fn = list(replies), local, f"p:{name}", name, fail, crash_on, fn
        self.calls = []

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        self.calls.append(messages)
        if self.crash_on and len(self.calls) == self.crash_on:
            raise Crash()
        if self.fail:
            raise self.fail
        out = self.fn(messages) if self.fn else self.replies.pop(0)
        return Reply(out if isinstance(out, str) else json.dumps(out), Usage(10, 5, 1), self.name, self.model)


def stage_client(m, provider="openai"):
    return StageClient(ModelSpec(provider, m.model), m)


SUMMARY = {"function_summary": "runs a query", "inputs": ["term"], "outputs": ["rows"], "security_relevant_behavior": "builds SQL"}


PLAN = {"objective": "decide whether the flagged value is attacker-controlled", "steps": ["read the sink"]}


def tool(*calls):
    return {"action": "tool", "plan": PLAN, "calls": [{"tool": t, "args": a} for t, a in calls]}


def hyp(conf=0.9):
    return {"action": "final", "hypothesis": {
        "verdict": "hypothesis", "vulnerability_type": "SQL injection", "root_cause": "string formatting into a query",
        "attack_path": ["search", "query", "execute"], "remediation": "use a parameterised query",
        "evidence": [{"file": "app/repo.py", "start_line": 6, "end_line": 6, "quote": "conn.execute", "reason": "formats input"}],
        "counter_evidence": [], "confidence": conf}}


def verdict(status="confirmed", **kw):
    d = {"action": "verdict", "status": status, "confidence": 0.9, "reasoning": "traced the flow", "missing_information": [],
         "evidence": [{"file": "app/repo.py", "start_line": 6, "end_line": 6, "quote": "conn.execute", "reason": "x"}],
         "counter_evidence": []}
    if status == "refuted":
        d["contradicts"] = "the cited definition guards the call, so the reported flow does not reach the sink"
        d["why_safe"] = "the guard runs before the sink on every path, so the reported impact does not apply"
        d["evidence"] = []
        d["counter_evidence"] = [{"file": "app/repo.py", "start_line": 4, "end_line": 4, "quote": "def query", "reason": "a guard"}]
    if status == "inconclusive":
        d["evidence"] = []
        d["missing_information"] = ["is term attacker-controlled? find where request.args feeds it"]
    d.update(kw)
    return d


SEARCH = lambda: tool(("read_file", {"path": "app/repo.py"}))
HYPO_ROUND = lambda: [SEARCH(), hyp()]
VERIFY_ROUND = lambda status="confirmed", **kw: [SEARCH(), verdict(status, **kw)]


class ClefStub:
    name, model = "scripted:clef", "clef-test"

    def __init__(self, table=None, err=None):
        self.table, self.err, self.calls = table or {}, err, 0

    def score(self, record):
        self.calls += 1
        if self.err:
            raise self.err
        p, c = self.table.get(record["state"]["category"], (0.6, 0.3))
        return {"answers": {"exploitable": p, "needs_context": c}}


def cfg(**th):
    c = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, **th))
    return c


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "proj"
    for rel, body in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return root


def canned(repo, with_test_finding=False) -> ScanReport:
    sql = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app/repo.py", 6, 6, "possible SQL injection",
                  snippet="conn.execute(...)", repository="proj")
    sec = Finding("gitleaks", "generic-api-key", "key", "secret", "high", "high", "app/config.py", 1, 1, "Possible secret",
                  snippet="API_KEY = [REDACTED_SECRET]", repository="proj",
                  metadata={"secret_shape": secret_shape(SECRET), "secret_type": "generic-api-key"})
    fs = [sql, sec]
    if with_test_finding:
        fs.append(Finding("bandit", "B101", "assert", "other", "low", "high", "tests/test_repo.py", 2, 2, "assert used", repository="proj"))
    rep = ScanReport(findings=fs, raw_counts={"bandit": len(fs) - 1, "gitleaks": 1}, unique={"bandit": len(fs) - 1, "gitleaks": 1})
    return rep


def clients(luna=None, sol=None, qwen=None, clef=None, prefilter=None):
    luna = luna or Model([], name="luna")
    sol = sol or Model([], name="sol")
    pre = prefilter or Model(fn=lambda m: SUMMARY, local=True, name="qwen")
    return PL.Clients(prefilter=StageClient(ModelSpec("ollama", "qwen"), pre), clef=clef if clef is not None else ClefStub({"secret": (0.95, 0.1)}),
                      hypothesis=stage_client(luna), hypothesis_fallback=stage_client(qwen, "ollama") if qwen else None,
                      verifier=stage_client(sol)), luna, sol, pre


def run(repo, tmp_path, cl, config=None, run_id="r1", **kw):
    p = PL.Pipeline(config or cfg(), cl, tmp_path / "runs", parallel=kw.pop("parallel", 1))
    return p.run(repo, run_id=run_id, scan_report=kw.pop("scan", None) or canned(repo), **kw)


def state_of(res, rule):
    f = next(f for f in res.findings if f.rule_id == rule)
    return f.state


# ---------------------------------------------------------------------------
# end to end
# ---------------------------------------------------------------------------

def test_a_secret_is_reported_directly_and_an_injection_is_investigated_and_confirmed(repo, tmp_path):
    cl, luna, sol, pre = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    res = run(repo, tmp_path, cl)
    assert state_of(res, "generic-api-key") == State.DIRECT_REPORT.value and state_of(res, "B608") == State.CONFIRMED.value
    assert len(luna.calls) == 2 and len(sol.calls) == 2                         # the secret cost no hosted-model call at all
    by = {r["rule_id"]: r for r in res.verified}
    sqli, key = by["B608"], by["generic-api-key"]
    assert sqli["verification_status"] == "confirmed" and sqli["vulnerability_type"] == "SQL injection" and sqli["remediation"]
    assert sqli["routing"]["hypothesis_model"] == "luna" and sqli["routing"]["verification_model"] == "sol"
    assert sqli["routing"]["confidence_model"] == "clef-test" and sqli["routing"]["prefilter_model"] == "qwen"
    assert key["status"] == "DIRECT_REPORT" and key["verification_status"] == "direct_report" and "rotate" in key["remediation"]
    assert SECRET not in json.dumps(res.verified) and SECRET not in json.dumps([c for m in (luna, sol, pre) for c in m.calls])


def test_metrics_cover_every_stage(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    m = run(repo, tmp_path, cl).metrics
    assert m["scanner"]["raw"] == 2 and m["qwen_prefilter"]["kept"] == 2 and m["qwen_prefilter"]["function_summaries"] >= 1
    assert m["clef"]["scored"] == 2 and m["clef"]["direct"] == 1 and m["clef"]["calibrated"] is True
    assert m["hypothesis"]["created"] == 1 and m["hypothesis"]["tool_calls"] == 1 and m["hypothesis"]["luna_escalations"] == 0
    assert m["verification"]["confirmed"] == 1 and m["verification"]["rounds"] == {1: 1} or m["verification"]["rounds"] == {"1": 1}
    assert m["final"]["confirmed_vulnerabilities"] == 1 and m["final"]["direct_reports"] == 1
    assert m["cost"]["tokens"]["verifier"]["models"] == {"sol": 2} and "scan" in m["cost"]["stage_seconds"]


def test_a_refuted_finding_is_not_reported_but_is_counted(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND("refuted"), name="sol"))
    res = run(repo, tmp_path, cl)
    assert state_of(res, "B608") == State.REFUTED.value and [r["rule_id"] for r in res.verified] == ["generic-api-key"]
    assert res.metrics["final"]["false_positives_refuted"] == 1


def test_findings_in_test_files_are_dropped_before_any_model_is_asked_to_investigate(repo, tmp_path):
    keep_no = Model(fn=lambda m: {"keep": False, "classification": "test", "reason": "unit test"} if "You triage" in m[0]["content"] else SUMMARY,
                    local=True, name="qwen")
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"), prefilter=keep_no)
    res = run(repo, tmp_path, cl, scan=canned(repo, with_test_finding=True))
    assert state_of(res, "B101") == State.DROPPED.value and len(luna.calls) == 2
    assert res.metrics["final"]["dropped_by_prefilter"] == 1


def test_a_low_clef_score_is_logged_and_never_investigated(repo, tmp_path):
    cl, luna, sol, _ = clients(clef=ClefStub({"sql-injection": (0.05, 0.1), "secret": (0.95, 0.1)}))
    res = run(repo, tmp_path, cl)
    assert state_of(res, "B608") == State.LOW_PRIORITY.value and not luna.calls and not sol.calls
    rows = [json.loads(l) for l in (res.run_dir / "clef_decisions.jsonl").read_text("utf-8").splitlines()]
    assert {r["route"] for r in rows} == {"low_priority", "direct"}


def test_uncalibrated_thresholds_investigate_everything_including_the_secret(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND() * 2, name="luna"), sol=Model(VERIFY_ROUND() * 2, name="sol"))
    res = run(repo, tmp_path, cl, config=TriageConfig())
    assert state_of(res, "generic-api-key") != State.DIRECT_REPORT.value and len(luna.calls) == 4


# ---------------------------------------------------------------------------
# the inconclusive loop (Phase F)
# ---------------------------------------------------------------------------

def test_an_inconclusive_verdict_sends_its_question_back_and_the_second_round_decides(repo, tmp_path):
    luna = Model(HYPO_ROUND() + HYPO_ROUND(), name="luna")
    sol = Model(VERIFY_ROUND("inconclusive") + VERIFY_ROUND("confirmed"), name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = run(repo, tmp_path, cl)
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert a.rounds == 2 and [h["status"] for h in a.history] == ["inconclusive", "confirmed"] and state_of(res, "B608") == "CONFIRMED"
    second_hyp = luna.calls[2][1]["content"]                                   # the second hypothesis call
    assert "THE VERIFIER NEEDS THIS" in second_hyp and "attacker-controlled" in second_hyp and "EARLIER HYPOTHESIS" in second_hyp
    assert "verification round 2" in sol.calls[2][1]["content"] and "earlier_rounds" in sol.calls[2][1]["content"]


def test_the_loop_stops_at_the_maximum_and_inconclusive_is_reportable(repo, tmp_path):
    luna = Model(HYPO_ROUND() * 3, name="luna")
    sol = Model(VERIFY_ROUND("inconclusive") * 3, name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = run(repo, tmp_path, cl)                                               # the default is TWO rounds: verdict, one targeted re-look, verdict
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert a.rounds == 2 and state_of(res, "B608") == State.INCONCLUSIVE.value and len(sol.calls) == 4 and len(luna.calls) == 4
    row = next(r for r in res.verified if r["rule_id"] == "B608")
    assert row["status"] == "INCONCLUSIVE" and row["verification_status"] == "inconclusive" and row["missing_information"]
    assert res.metrics["verification"]["inconclusive"] == 1


def test_a_third_round_is_available_when_configured(repo, tmp_path):
    luna = Model(HYPO_ROUND() * 3, name="luna")
    sol = Model(VERIFY_ROUND("inconclusive") * 3, name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = run(repo, tmp_path, cl, config=cfg(max_verification_rounds=3))
    assert res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")].rounds == 3 and len(sol.calls) == 6


def test_the_round_limit_is_configurable(repo, tmp_path):
    luna, sol = Model(HYPO_ROUND(), name="luna"), Model(VERIFY_ROUND("inconclusive"), name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = run(repo, tmp_path, cl, config=cfg(max_verification_rounds=1))
    assert res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")].rounds == 1 and len(luna.calls) == 2


# ---------------------------------------------------------------------------
# failures never silently confirm or lose a finding
# ---------------------------------------------------------------------------

def test_an_unavailable_verifier_leaves_the_finding_inconclusive_not_confirmed(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model([], name="sol", fail=ProviderError("HTTP 503", retryable=False)))
    res = run(repo, tmp_path, cl)
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert state_of(res, "B608") == State.UNVERIFIED.value and "503" in (a.failure + a.verifier_reasoning)
    assert next(r for r in res.verified if r["rule_id"] == "B608")["verification_status"] != "confirmed"


def test_a_verifier_that_was_never_configured_is_reported_as_such(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"))
    cl.verifier = StageClient(ModelSpec("openai", "gpt-5.6-sol"), None)           # no credentials
    res = run(repo, tmp_path, cl)
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert state_of(res, "B608") == State.UNVERIFIED.value and "verifier unavailable" in a.failure


def test_a_failed_hypothesis_ends_inconclusive_with_the_reason(repo, tmp_path):
    cl, *_ = clients(luna=Model([hyp(), hyp()], name="luna"))                     # answers without ever using a tool
    res = run(repo, tmp_path, cl)
    a = res.analyses[next(f.id for f in res.findings if f.rule_id == "B608")]
    assert state_of(res, "B608") == State.UNVERIFIED.value and "hypothesis stage failed" in a.failure


def test_a_clef_outage_means_everything_is_investigated(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND() * 2, name="luna"), sol=Model(VERIFY_ROUND() * 2, name="sol"),
                               clef=ClefStub(err=K.ClefUnavailable("503")))
    res = run(repo, tmp_path, cl)
    assert state_of(res, "generic-api-key") != State.DIRECT_REPORT.value and res.metrics["clef"]["errors"] == 2


def test_an_unexpected_error_in_one_finding_does_not_lose_the_others(repo, tmp_path, monkeypatch):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"),
                               clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    boom = {"n": 0}
    orig = PL.HypothesisStage.run

    def flaky(self, f, *a, **k):
        boom["n"] += 1
        if f.rule_id == "generic-api-key":
            raise ValueError("kaboom")
        return orig(self, f, *a, **k)
    monkeypatch.setattr(PL.HypothesisStage, "run", flaky)
    res = run(repo, tmp_path, cl)
    assert state_of(res, "generic-api-key") == State.UNVERIFIED.value and "kaboom" in res.analyses[
        next(f.id for f in res.findings if f.rule_id == "generic-api-key")].failure
    assert state_of(res, "B608") == State.CONFIRMED.value


# ---------------------------------------------------------------------------
# persistence and resume (Phase G)
# ---------------------------------------------------------------------------

def test_every_stage_is_persisted(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    res = run(repo, tmp_path, cl)
    d = res.run_dir
    meta = json.loads((d / "run.json").read_text("utf-8"))
    assert meta["stages_done"] == ["scan", "prefilter", "confidence", "investigation", "report"] and meta["models"]["verification"]
    findings, analyses = RunStore(tmp_path / "runs", "r1").load()
    assert {f.state for f in findings} == {"CONFIRMED", "DIRECT_REPORT"} and len(analyses) == 2
    assert not list(d.rglob("*.tmp"))                                           # atomic writes leave no temp files


def test_a_crash_during_investigation_resumes_without_redoing_finished_work(repo, tmp_path):
    cl, luna, sol, pre = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol", crash_on=2))
    cl.clef = ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)})
    with pytest.raises(Crash):
        run(repo, tmp_path, cl)                          # findings are investigated in rank order (severity): the secret first; it dies in the verifier
    store = RunStore(tmp_path / "runs", "r1")
    store.load_meta()
    assert store.meta["stages_done"] == ["scan", "prefilter", "confidence"]
    findings, analyses = store.load()
    key = next(f for f in findings if f.rule_id == "generic-api-key")
    sql = next(f for f in findings if f.rule_id == "B608")
    assert key.state in (State.VERIFICATION_PENDING.value, State.HYPOTHESIS_PENDING.value, State.HYPOTHESIS_CREATED.value)
    assert analyses[key.id].hypothesis and analyses[key.id].cost["hypothesis"]["model_calls"] >= 1      # what was spent is on the record
    # resume with fresh healthy models: scan, prefilter, Clef and the saved hypothesis must NOT be recomputed
    cl2, luna2, sol2, pre2 = clients(luna=Model(HYPO_ROUND() * 2, name="luna"), sol=Model(VERIFY_ROUND() * 3, name="sol"),
                                     clef=ClefStub(err=AssertionError("Clef must not run again")))

    def no_scanner(*a, **k):
        raise AssertionError("the scanners must not run again")
    p = PL.Pipeline(cfg(), cl2, tmp_path / "runs")
    res = p.run(repo, run_id="r1", runner=no_scanner)
    assert res.resumed and not pre2.calls and cl2.clef.calls == 0
    assert state_of(res, "B608") == State.CONFIRMED.value and state_of(res, "generic-api-key") == State.CONFIRMED.value
    assert key.state == State.VERIFICATION_PENDING.value                        # the hypothesis was saved before the crash
    # luna ran only for the finding the crash never reached (the SQL one); the saved secret hypothesis was reused
    assert len(luna2.calls) == 2 and all("B608" in c[1]["content"] for c in luna2.calls[:1])
    assert not any("generic-api-key" in c[1]["content"] for c in luna2.calls)
    assert any("generic-api-key" in c[1]["content"] for c in sol2.calls)        # but it was verified on resume


def test_a_completed_run_resumes_to_the_same_result_with_no_model_calls(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    first = run(repo, tmp_path, cl)
    idle, luna2, sol2, pre2 = clients()
    again = PL.Pipeline(cfg(), idle, tmp_path / "runs").run(repo, run_id="r1")
    assert again.resumed and not luna2.calls and not sol2.calls and not pre2.calls
    assert [r["id"] for r in again.verified] == [r["id"] for r in first.verified]


def test_resuming_with_a_changed_model_layout_is_refused_not_mixed(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    run(repo, tmp_path, cl)
    other = cfg()
    other.verification = ModelSpec("openai", "gpt-6-sol")
    with pytest.raises(RuntimeError, match="configuration changed"):
        PL.Pipeline(other, cl, tmp_path / "runs").run(repo, run_id="r1")
    assert config_fingerprint(cfg()) != config_fingerprint(other)


def test_a_corrupt_analysis_file_is_ignored_not_trusted(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    res = run(repo, tmp_path, cl)
    (res.run_dir / "analyses" / "fnd_broken.json").write_text("{not json", encoding="utf-8")
    _, analyses = RunStore(tmp_path / "runs", "r1").load()
    assert len(analyses) == 2


def test_parallel_investigation_gives_the_same_outcome(repo, tmp_path):
    def mk():
        l = Model(fn=lambda m: hyp() if any("repo_data" in x["content"] and "app/repo.py" in x["content"] and x["role"] == "user" for x in m[2:]) else SEARCH(), name="luna")
        s = Model(fn=lambda m: verdict() if any(x["role"] == "user" and "repo_data" in x["content"] and "tool=" in x["content"] for x in m[2:]) else SEARCH(), name="sol")
        return l, s
    l, s = mk()
    cl, *_ = clients(luna=l, sol=s, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = run(repo, tmp_path, cl, parallel=2)
    assert state_of(res, "B608") == State.CONFIRMED.value and state_of(res, "generic-api-key") == State.CONFIRMED.value


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------

def test_cli_agentic_runs_the_pipeline_and_writes_every_report(repo, tmp_path, monkeypatch, capsys):
    import repomap.cli as cli
    cl, luna, sol, pre = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    monkeypatch.setattr(PL, "build_clients", lambda cfg, env=None: (cl, ["note: test clients"]))
    monkeypatch.setattr(PL, "run_scanners", lambda *a, **k: canned(repo))
    monkeypatch.setattr(PL, "preflight", lambda c: [])            # scripted models: the live one-line check would consume a scripted reply
    monkeypatch.setattr(cli, "_build_router", lambda a: pytest.fail("the research engine must not be used"), raising=False)
    monkeypatch.setattr("repomap.triage.config.load_config", lambda path=None, env=None: cfg())
    rc = cli.main(["security", str(repo), "--agentic", "--run-id", "cli1", "-o", str(tmp_path / "out"), "--quiet"])
    out = capsys.readouterr().out
    assert rc == 0 and "1 confirmed, 1 direct" in out and "models actually used" in out
    d = tmp_path / "out" / "triage" / "cli1"
    for name in ("triage-report.html", "triage-report.md", "triage-report.sarif", "triage-report.json", "triage-metrics.json", "run.json"):
        assert (d / name).is_file(), name
    assert SECRET not in (d / "triage-report.md").read_text("utf-8")


def test_cli_degrades_to_the_deterministic_scan_when_a_model_is_unavailable(repo, tmp_path, monkeypatch, capsys):
    # AI is the default now, so a missing/unusable model must NOT fail the build:
    # the run warns that AI was enabled but no model answered and falls back to the
    # deterministic scan (exit 0) instead of refusing.
    import repomap.cli as cli
    cl, *_ = clients()
    cl.verifier = StageClient(ModelSpec("openai", "gpt-5.6-sol"), None)
    cl.verifier._error = "openai: no credentials in the environment for 'gpt-5.6-sol'"
    monkeypatch.setattr(PL, "build_clients", lambda cfg, env=None: (cl, ["verifier model openai:gpt-5.6-sol unavailable: no credentials"]))
    assert cli.main(["security", str(repo), "-o", str(tmp_path / "o"), "--no-external"]) == 0
    err = capsys.readouterr().err
    assert "AI enabled" in err and "deterministic scan" in err and "verifier" in err


def test_cli_blind_and_multirepo_belong_to_the_research_engine(repo, tmp_path, capsys):
    import repomap.cli as cli
    assert cli.main(["security", str(repo), "--agentic", "--blind"]) == 2
    assert "--research" in capsys.readouterr().err


def test_the_investigation_cap_reports_the_overflow_instead_of_dropping_it(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"),
                               clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_investigations=1), cl, tmp_path / "runs").run(repo, run_id="cap", scan_report=canned(repo))
    states = {f.rule_id: f.state for f in res.findings}
    assert sorted(states.values()) == ["CONFIRMED", "UNVERIFIED"] and len(luna.calls) == 2
    over = next(f for f in res.findings if f.state == "UNVERIFIED")
    assert "investigation cap (1)" in res.analyses[over.id].failure and any(r["id"] == over.id for r in res.verified)


def test_both_agents_are_told_the_redaction_marker_is_not_part_of_the_repository():
    """A live run refuted a real Gitleaks hit because the agent saw our own [REDACTED_SECRET] marker and called it a placeholder."""
    from repomap.triage.hypothesis import SYSTEM as H_SYSTEM
    from repomap.triage.verifier import SYSTEM as V_SYSTEM
    for system in (H_SYSTEM, V_SYSTEM):
        assert "[REDACTED_SECRET]" in system and "NOT part of the repository" in system and "secret_shape" in system
        assert 'Never conclude' in system and "placeholder" in system


def test_the_investigation_cap_spends_the_budget_across_different_rules_before_repeating_one():
    def mk(rule, line, sev="high"):
        return Finding("semgrep", rule, rule, "dependency", sev, "high", "ci.yml", line, line, "m")
    same = [mk("mutable-tag", n) for n in range(1, 6)]
    other = [mk("wildcard-cors", 40, "high"), mk("missing-user", 18, "medium")]
    ranked = PL.rank_for_cap(same + other, {f.id: __import__("repomap.triage.schema", fromlist=["FindingAnalysis"]).FindingAnalysis(f.id) for f in same + other})
    assert [f.rule_id for f in ranked[:3]] == ["mutable-tag", "wildcard-cors", "missing-user"]       # one of each kind first
    assert [f.rule_id for f in ranked[3:]] == ["mutable-tag"] * 4 and len(ranked) == 7


def test_findings_skipped_by_the_cap_are_counted_separately_from_genuinely_inconclusive_ones(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"),
                     clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_investigations=1), cl, tmp_path / "runs").run(repo, run_id="cap2", scan_report=canned(repo))
    f = res.metrics["final"]
    assert f["not_investigated_cap"] == 1 and f["inconclusive"] == 1 and f["inconclusive_after_investigation"] == 0


# ---------------------------------------------------------------------------
# verifier failures are infrastructure failures, not verdicts (found in the first live run)
# ---------------------------------------------------------------------------

class FlakyVerifier(Model):
    """A verifier whose first `bad_attempts` verification attempts die with a provider error, then answers normally."""
    def __init__(self, good_replies, bad_attempts, name="sol"):
        super().__init__(list(good_replies), name=name)
        self.bad_attempts, self.attempt_calls = bad_attempts, 0

    def chat(self, messages, **kw):
        first_turn = len([m for m in messages if m["role"] == "assistant"]) == 0 and "THE CLAIM TO ATTACK" in messages[1]["content"]
        if first_turn:
            self.attempt_calls += 1
        if self.attempt_calls <= self.bad_attempts:
            raise ProviderError("HTTP 500: Internal Server Error", retryable=False)
        return super().chat(messages, **kw)


def only_sql(repo):
    sc = canned(repo)
    sc.findings = [f for f in sc.findings if f.rule_id == "B608"]
    return sc


def test_a_verifier_that_fails_to_answer_is_retried_and_the_finding_is_decided(repo, tmp_path):
    luna, sol = Model(HYPO_ROUND(), name="luna"), FlakyVerifier(VERIFY_ROUND(), bad_attempts=2)
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_verifier_attempts=3), cl, tmp_path / "runs").run(repo, run_id="v1", scan_report=only_sql(repo))
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "CONFIRMED" and a.rounds == 1 and a.verifier_failures == 2
    assert [h["status"] for h in a.history] == ["verifier_error", "verifier_error", "confirmed"]
    assert res.metrics["verification"]["attempt_retries"] == 2 and res.metrics["verification"]["findings_with_verifier_failures"] == 1
    assert len(luna.calls) == 2                                                  # the hypothesis was not regenerated for a verifier failure


def test_a_verifier_that_never_answers_ends_inconclusive_for_infrastructure_not_as_a_verdict(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=FlakyVerifier([], bad_attempts=99), clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(repo, run_id="v2", scan_report=only_sql(repo))
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "UNVERIFIED" and a.verifier_failures == 2 and a.rounds == 0
    assert "failed 2 time(s) to produce a verdict" in a.failure and "500" in a.failure
    f = res.metrics["final"]
    assert f["inconclusive_for_infrastructure"] == 1 and f["inconclusive_genuine"] == 0


def test_the_number_of_attempts_is_configurable(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=FlakyVerifier([], bad_attempts=99), clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(max_verifier_attempts=1), cl, tmp_path / "runs").run(repo, run_id="v3", scan_report=only_sql(repo))
    assert res.analyses[res.findings[0].id].verifier_failures == 1


def test_a_genuine_inconclusive_verdict_is_not_confused_with_a_failure(repo, tmp_path):
    cl, *_ = clients(luna=Model(HYPO_ROUND() * 3, name="luna"), sol=Model(VERIFY_ROUND("inconclusive") * 3, name="sol"),
                     clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(repo, run_id="v4", scan_report=only_sql(repo))
    f = res.metrics["final"]
    assert f["inconclusive_genuine"] == 1 and f["inconclusive_for_infrastructure"] == 0 and res.analyses[res.findings[0].id].verifier_failures == 0


def test_retry_failed_requeues_only_infrastructure_failures_and_reuses_the_saved_hypothesis(repo, tmp_path):
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND() * 2, name="luna"), sol=FlakyVerifier([], bad_attempts=99),
                               clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    first = PL.Pipeline(cfg(max_investigations=1), cl, tmp_path / "runs").run(repo, run_id="rf", scan_report=canned(repo))
    states = sorted(f.state for f in first.findings)
    assert states == ["UNVERIFIED", "UNVERIFIED"]                           # one failed to verify, one was skipped by the cap
    kinds = {("cap" if first.analyses[f.id].failure.startswith("not investigated") else "infra") for f in first.findings}
    assert kinds == {"cap", "infra"}
    # resume with a healthy verifier and --retry-failed: only the infrastructure failure is redone, and its hypothesis is kept
    healthy_luna, healthy_sol = Model([], name="luna"), Model(VERIFY_ROUND(), name="sol")
    cl2, *_ = clients(luna=healthy_luna, sol=healthy_sol, clef=ClefStub(err=AssertionError("Clef must not run again")))
    again = PL.Pipeline(cfg(max_investigations=1), cl2, tmp_path / "runs").run(repo, run_id="rf", retry_failed=True)
    by_kind = {("cap" if again.analyses[f.id].failure.startswith("not investigated") else "other"): f.state for f in again.findings
               if again.analyses[f.id].failure.startswith("not investigated")}
    assert sorted(f.state for f in again.findings) == ["CONFIRMED", "UNVERIFIED"] and not healthy_luna.calls
    assert by_kind == {"cap": "UNVERIFIED"}                                    # the cost-capped finding was left alone


def test_requeue_failed_leaves_decided_and_capped_findings_alone(repo, tmp_path):
    from repomap.triage.store import RunStore
    store = RunStore(tmp_path / "runs", "q")
    store.init(repo, cfg())
    a, b, c, d = canned(repo).findings[0], canned(repo).findings[1], canned(repo, True).findings[2], canned(repo).findings[0]
    b.rule_id, c.rule_id = "other1", "other2"
    from repomap.triage.schema import FindingAnalysis
    fa = FindingAnalysis(a.id, failure="the verifier failed 3 time(s) to produce a verdict: boom", hypothesis={"x": 1})
    fb = FindingAnalysis(b.id, failure="not investigated: the investigation cap (1) was reached")
    fc = FindingAnalysis(c.id, failure="", verification_status="inconclusive")
    for f in (a, b, c):
        f.state = "INCONCLUSIVE"
    n = PL.requeue_failed([a, b, c], {a.id: fa, b.id: fb, c.id: fc}, store)
    assert n == 1 and a.state == "VERIFICATION_PENDING" and b.state == "INCONCLUSIVE" and c.state == "INCONCLUSIVE" and fa.failure == ""


def test_the_cli_exposes_retry_failed(capsys):
    import repomap.cli as cli
    with pytest.raises(SystemExit):
        cli.main(["security", "--help"])
    out = capsys.readouterr().out
    assert "--retry-failed" in out and "infrastructure failure" in out
