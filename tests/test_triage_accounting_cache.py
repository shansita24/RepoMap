"""Per-call accounting, the verdict cache, and the extra budgets. Scripted models, temporary repositories, no network."""
import json
import re

from test_triage_lean import CONF_CURL, CONF_DEBUG, answering, by_rule, lab, lean_cfg, run_lean  # noqa: F401  (lab is a fixture)
from test_triage_pipeline import ClefStub, Model, Reply, Usage, clients
from test_triage_verification_v2 import f_curl, f_debug, scan_of

from repomap.triage import cache as C
from repomap.triage import pipeline as PL
from repomap.triage import usage as U
from repomap.triage.config import CacheConfig, Thresholds, TriageConfig, load_config

ANSWERS = {"B201": CONF_DEBUG, "curl-pipe-shell": CONF_CURL}


class CachingModel(Model):
    """A provider that reports prompt-cache use, as OpenAI-style providers do."""

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        r = super().chat(messages, max_tokens=max_tokens, temperature=temperature, timeout=timeout)
        return Reply(r.text, Usage(120, 30, 1, 80), r.provider, r.model)


def run_cached(tmp_path, root, findings, sol, config, run_id, **kw):
    cl, luna, sol_m, _ = clients(sol=sol, clef=ClefStub({"configuration": (0.6, 0.3)}))
    res = PL.Pipeline(config, cl, tmp_path / "runs").run(root, run_id=run_id, scan_report=scan_of(*findings), **kw)
    return res, luna, sol_m


# ---------------------------------------------------------------------------
# accounting
# ---------------------------------------------------------------------------

def test_every_provider_call_is_logged_with_its_stage_model_tokens_and_time(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering(ANSWERS))
    events = U.CallLog.read(res_dir(res) / "usage_calls.jsonl")
    assessor = [e for e in events if e["stage"] == "assessor"]
    assert len(assessor) == 1 and assessor[0]["outcome"] == "ok" and assessor[0]["tokens_in"] == 10 and assessor[0]["tokens_out"] == 5
    assert assessor[0]["cached_in"] is None and assessor[0]["seconds"] >= 0 and len(assessor[0]["batch"]) == 2 and assessor[0]["configured"].startswith("openai:")
    assert all(e["local"] is False for e in assessor) and all(isinstance(e["ts"], float) for e in events)


def res_dir(res):
    return res.run_dir


def test_the_accounting_summary_matches_the_ledger_exactly_and_never_counts_local_tokens_as_hosted(tmp_path, lab):
    res, _, _ = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering(ANSWERS))
    acc = res.metrics["accounting"]
    assert acc["hosted"]["tokens_in"] + acc["hosted"]["tokens_out"] == res.metrics["usage"]["total"]["hosted_tokens"] == 15
    assert all(v["local"] is False for v in acc["stages"].values())                    # nothing local ran here; a local stage would be listed apart, never summed into `hosted`
    assert acc["stages"]["assessor"]["cached_in"] is None and acc["stages"]["assessor"]["uncached_in"] is None       # unreported is None, not 0
    assert acc["final_report_tokens"] == 0 and sum(c["tokens"] for c in acc["candidates"]) == 15
    assert {c["status"] for c in acc["candidates"]} == {"CONFIRMED"} and acc["candidate_seconds_p95"] is not None


def test_a_provider_that_reports_cached_input_tokens_is_reported_exactly(tmp_path, lab):
    res, _, _ = run_lean(tmp_path, lab, [f_debug()], CachingModel(fn=answering({"B201": CONF_DEBUG}), name="sol"))
    st = res.metrics["accounting"]["stages"]["assessor"]
    assert st["tokens_in"] == 120 and st["cached_in"] == 80 and st["uncached_in"] == 40
    assert res.metrics["accounting"]["hosted"]["cached_in"] == 80


def test_failed_and_retried_calls_are_counted_not_hidden(tmp_path, lab):
    state = {"n": 0}

    def sol_fn(messages):
        state["n"] += 1
        ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[1]["content"])
        return {"nonsense": True} if state["n"] == 1 else {"results": [{"id": ids[0], **CONF_DEBUG}]}

    res, _, _ = run_lean(tmp_path, lab, [f_debug()], sol_fn)
    st = res.metrics["accounting"]["stages"]["assessor"]
    assert st["calls"] == 2 and st["ok_calls"] == 1 and st["failed_or_retried_calls"] == 1 and st["tokens_in"] == 20     # the bad reply cost tokens too


def test_the_candidate_funnel_names_what_each_stage_removed(tmp_path, lab):
    res, _, _ = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering(ANSWERS))
    stages = {x["stage"]: x for x in res.metrics["funnel"]}
    assert stages["scanner output (raw)"]["remaining"] == 2 and stages["settled by the batched single pass (lean profile)"]["removed"] == 2


# ---------------------------------------------------------------------------
# the verdict cache
# ---------------------------------------------------------------------------

def cfg_cached(**kw):
    return lean_cfg(cache=True, **kw)


def test_an_unchanged_finding_takes_its_verdict_from_the_cache_and_spends_nothing(tmp_path, lab):
    run_cached(tmp_path, lab, [f_debug(), f_curl()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c1")
    res, luna, sol = run_cached(tmp_path, lab, [f_debug(), f_curl()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c2")
    assert not sol.calls and not luna.calls
    assert {f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")} == {"CONFIRMED"}
    d, a = by_rule(res, "B201")
    assert a.cache_hit and a.cache_saved_tokens > 0 and not a.cost and res.verified[0]["cache_hit"] is True
    vc = res.metrics["verdict_cache"]
    assert vc["hits"] == 2 and vc["tokens_not_re_spent"] == 15 and vc["reused_in_this_report"] == 2 and res.metrics["usage"]["total"]["hosted_tokens"] == 0
    assert any(n.startswith("VERDICT CACHE: 2") for n in res.notes)
    from repomap.triage.report import render
    assert "reused from an earlier run" in render("md", res.verified, res.metrics, {"run_id": "c2"}, res.notes)


def test_changing_the_flagged_file_or_a_file_the_verdict_cites_makes_it_a_miss(tmp_path, lab):
    run_cached(tmp_path, lab, [f_debug(), f_curl()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c1")
    (lab / "Dockerfile").write_text((lab / "Dockerfile").read_text() + "\n# a comment\n", encoding="utf-8")        # the Dockerfile finding's file changed
    res, luna, sol = run_cached(tmp_path, lab, [f_debug(), f_curl()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c2")
    c, ac = by_rule(res, "curl-pipe-shell")
    d, ad = by_rule(res, "B201")
    assert not ac.cache_hit and ad.cache_hit and len(sol.calls) == 1                     # only the changed one is asked again
    assert res.metrics["verdict_cache"]["hits"] == 1 and res.metrics["verdict_cache"]["misses"] >= 1
    # a file the verdict cites but the finding is not in: editing it invalidates the verdict
    deps = [json.loads(p.read_text())["depends"] for p in (tmp_path / "runs" / "_cache").rglob("*.json")]
    assert any("app.py" in d for d in deps) and all(len(v) == 64 for d in deps for v in d.values())
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n", encoding="utf-8")
    res3, _, sol3 = run_cached(tmp_path, lab, [f_debug(), f_curl()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c3")
    assert not by_rule(res3, "B201")[1].cache_hit and sol3.calls


def test_a_different_model_prompt_or_verification_rule_never_reuses_a_verdict(tmp_path, lab, monkeypatch):
    run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c1")
    other = cfg_cached()
    other.verification = type(other.verification)("openai", "a-different-verifier")
    res, _, sol = run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), other, "c2")
    assert sol.calls and not by_rule(res, "B201")[1].cache_hit                           # a new verification model is a new basis
    v0 = C.prompt_version()
    from repomap.triage import lean
    monkeypatch.setattr(lean, "SYSTEM", lean.SYSTEM + " (revised)")
    assert C.prompt_version() != v0
    res2, _, sol2 = run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c3")
    assert sol2.calls and not by_rule(res2, "B201")[1].cache_hit                         # a revised prompt invalidates what it produced
    monkeypatch.setattr("repomap.triage.verifier.VERIFICATION_LOGIC_VERSION", "99")
    res3, _, sol3 = run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c4")
    assert sol3.calls and not by_rule(res3, "B201")[1].cache_hit


def test_nothing_that_is_not_a_model_verdict_is_ever_cached(tmp_path, lab):
    from repomap.sast.providers import ProviderError
    run_cached(tmp_path, lab, [f_debug()], Model([], name="sol", fail=ProviderError("daily quota", retryable=False)), cfg_cached(), "c1")
    assert not list((tmp_path / "runs" / "_cache").rglob("*.json")) if (tmp_path / "runs" / "_cache").exists() else True        # an outage is not an answer
    res, _, sol = run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c2")
    assert sol.calls and by_rule(res, "B201")[0].state == "CONFIRMED"


def test_an_explicit_rerun_never_takes_its_answer_from_the_cache(tmp_path, lab):
    run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c1")
    res, _, sol = run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), cfg_cached(), "c1", rerun=["family:flask-debug-enabled"])
    assert sol.calls and not by_rule(res, "B201")[1].cache_hit


def test_the_cache_is_off_unless_the_profile_or_the_configuration_turns_it_on(tmp_path, lab):
    assert not TriageConfig().verdict_cache_enabled and TriageConfig(lean=lean_cfg().lean).verdict_cache_enabled
    assert TriageConfig(cache=CacheConfig(enabled=True)).verdict_cache_enabled and not TriageConfig(cache=CacheConfig(enabled=False), lean=lean_cfg().lean).verdict_cache_enabled
    assert load_config(None, env={"REPOMAP_VERDICT_CACHE": "1"}).verdict_cache_enabled and not load_config(None, env={}).verdict_cache_enabled
    run_cached(tmp_path, lab, [f_debug()], Model(fn=answering(ANSWERS), name="sol"), lean_cfg(cache=False), "c1")
    assert not (tmp_path / "runs" / "_cache").exists()


# ---------------------------------------------------------------------------
# the extra budgets
# ---------------------------------------------------------------------------

def test_a_wall_clock_budget_stops_new_work_and_reports_the_rest_unverified(tmp_path, lab, monkeypatch):
    clock = {"t": 1000.0}
    monkeypatch.setattr(PL.time, "time", lambda: clock.__setitem__("t", clock["t"] + 50) or clock["t"])         # 50 seconds pass at every look at the clock
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering(ANSWERS), config=lean_cfg(max_run_seconds=10))
    states = {f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")}
    assert states == {"UNVERIFIED"} and not sol.calls
    assert all("wall-clock budget" in res.analyses[f.id].failure for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell"))


def test_a_pull_request_token_budget_tightens_a_scoped_run_only(tmp_path, lab):
    cfgx = lean_cfg(max_pr_tokens=5000)
    res, _, _ = run_lean(tmp_path, lab, [f_debug()], answering(ANSWERS), config=cfgx, scope_files={"app.py"})
    assert res.metrics["usage"]["budget"]["limit"] == 5000
    res2, _, _ = run_lean(tmp_path, lab, [f_debug()], answering(ANSWERS), config=lean_cfg(max_pr_tokens=5000), run_id="full")
    assert res2.metrics["usage"]["budget"]["limit"] == 2000000                                           # a whole-repository run is not a pull request


def test_a_per_finding_tool_call_budget_ends_it_with_its_evidence_kept(tmp_path, lab):
    th = Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=(), max_tool_calls_per_finding=1)
    sql = __import__("repomap.triage.schema", fromlist=["Finding"]).Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app.py", 7, 7, "possible SQL injection", repository="p")
    rd = {"action": "tool", "plan": {"objective": "x", "steps": ["x"]}, "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    hyp = {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "sql", "root_cause": "x", "attack_path": ["a"], "confidence": 0.8,
                                             "evidence": [{"file": "app.py", "start_line": 7, "end_line": 7, "quote": "return 'hi'", "reason": "r"}], "counter_evidence": []}}
    verdict = {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    cl, luna, sol, _ = clients(luna=Model([rd, hyp], name="luna"), sol=Model([verdict, verdict], name="sol"), clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(TriageConfig(thresholds=th, history=False), cl, tmp_path / "runs").run(lab, run_id="tb", scan_report=scan_of(sql))
    f, a = by_rule(res, "B608")
    assert f.state == "UNVERIFIED" and "tool-call budget" in a.failure and a.hypothesis and a.evidence             # stopped, and what was found is kept


# ---------------------------------------------------------------------------
# pull requests: diff first, but follow the flow
# ---------------------------------------------------------------------------

def test_a_finding_in_unchanged_code_is_kept_when_a_changed_file_feeds_it_and_left_out_otherwise(tmp_path, lab):
    from repomap.triage.schema import Finding
    sink = Finding("repomap", "command-injection", "cmd", "command-injection", "high", "high", "Dockerfile", 3, 3, "tainted value reaches a command", repository="p",
                   evidence=["app.py:11 - source: request value", "Dockerfile:3 - sink: shell"])
    unrelated = Finding("bandit", "B999", "x", "configuration", "medium", "high", "Dockerfile", 1, 1, "unrelated", repository="p")
    res, _, _ = run_lean(tmp_path, lab, [sink, unrelated], answering({}), config=lean_cfg(tiers=()), scope_files={"app.py"})
    kept = by_rule(res, "command-injection")[0]
    gone = by_rule(res, "B999")[0]
    assert kept.state != "DROPPED" and "runs through changed file(s): app.py" in kept.metadata["scope_reason"]
    assert gone.state == "DROPPED" and gone.drop_reason == "OUT_OF_SCOPE"
    assert res.run_dir.joinpath("run.json").exists() and json.loads(res.run_dir.joinpath("run.json").read_text())["scope"]["kept_because_their_flow_crosses_a_changed_file"] == 1
