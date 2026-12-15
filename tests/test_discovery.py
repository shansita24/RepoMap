"""AI discovery (repomap/triage/discovery.py): units from the index, cited proposals, merge with scanner findings, cache, resume, PR scope,
and the CONFIRMED_NO_ACTION verdict. Scripted models: these pin the rules, not model quality."""
import shutil
from pathlib import Path

import pytest
from test_triage_pipeline import ClefStub, Model, cfg, stage_client

from repomap.core import analyze_repo
from repomap.triage import discovery as D
from repomap.triage import pipeline as PL
from repomap.triage.config import ModelSpec, load_config
from repomap.triage.llm import StageClient
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import ORIGIN_DISCOVERY, Finding, State
from repomap.triage.verifier import validate_verdict

BENCH = Path(__file__).parent / "fixtures" / "benchmark_repo"
PLANTED = {"run_report_query", "check_tables", "can_view_document", "list_invoices", "count_stale_reports"}


@pytest.fixture()
def bench(tmp_path):
    dst = tmp_path / "bench"
    shutil.copytree(BENCH, dst)
    return dst


@pytest.fixture()
def model(bench, tmp_path):
    return analyze_repo(bench, tmp_path / "cache", security=True, use_cache=False)


def fail_open_reply(messages):
    user = messages[-1]["content"]
    if "Function: can_view_document " in user:
        return {"findings": [{"title": "authorization fails open", "checklist": "A01:2021", "cwe": "CWE-636", "category": "authorization",
                              "severity": "high", "file": "app/auth/permissions.py", "line": 22, "quote": "        return True",
                              "explanation": "a failed policy lookup grants access", "attack_path": ["make the lookup fail"]},
                             {"title": "made up", "checklist": "CWE-89", "cwe": "CWE-89", "severity": "high", "file": "app/auth/permissions.py",
                              "line": 18, "quote": "cursor.execute(user_input)", "explanation": "not in the file"}],
                "checked": ["A01:2021"]}
    return {"findings": [], "checked": [], "no_findings_reason": "nothing found"}


def client(fn=fail_open_reply, name="sonnet"):
    m = Model(fn=fn, name=name)
    return stage_client(m, "anthropic"), m


# -- units ---------------------------------------------------------------------------------------------------------------------
def test_every_planted_flaw_is_an_audit_unit_and_entry_points_rank_first(bench, model):
    units = D.build_units(bench, model)
    names = {u.name for u in units}
    assert PLANTED <= names
    assert any(s.startswith("entry:agent-tool") for s in units[0].signals)
    assert all(units[i].risk >= units[i + 1].risk for i in range(len(units) - 1))
    tool = next(u for u in units if u.name == "run_report_query")
    assert "run_query" in {c["name"] for c in tool.callees} and "declared-read-only" in tool.signals


def test_the_checklist_follows_what_the_unit_does():
    ids = [k for k, _ in D.checklist_for(["entry:agent-tool", "agent-tool", "reaches-sink:sql-execution", "declared-read-only"])]
    assert "LLM06:2025" in ids and "CWE-89" in ids and "LLM01:2025" in ids
    assert [k for k, _ in D.checklist_for([])] == ["A01:2021", "A03:2021", "A04:2021"]


def test_a_pull_request_audits_the_changed_functions_and_their_callers(bench, model):
    units = D.build_units(bench, model)
    inv = next(u for u in units if u.name == "list_invoices")
    scoped = D.scope_units(units, {"app/repositories/invoices.py"}, {"app/repositories/invoices.py": {inv.line + 3}})
    names = {u.name for u in scoped}
    assert "list_invoices" in names and "invoices" in names          # the endpoint that calls it
    assert "list_invoices_for_tenant" not in names                   # unchanged function in the same file
    assert {u.name for u in D.scope_units(units, {"app/repositories/invoices.py"})} >= {"list_invoices", "list_invoices_for_tenant"}


# -- citations -----------------------------------------------------------------------------------------------------------------
def test_a_citation_must_quote_the_file_near_the_cited_line(bench):
    assert D.check_citation(bench, "app/auth/permissions.py", 22, "return True") == 22
    assert D.check_citation(bench, "app/auth/permissions.py", 20, "return True") == 22      # within three lines: corrected
    assert D.check_citation(bench, "app/auth/permissions.py", 5, "return True") is None    # too far away
    assert D.check_citation(bench, "app/auth/permissions.py", 22, "cursor.execute(x)") is None
    assert D.check_citation(bench, "../etc/passwd", 1, "root:x:0:0") is None
    assert D.check_citation(bench, "app/auth/permissions.py", 22, "   22  return True") == 22   # copied with its line number


def test_a_reply_without_a_quote_or_a_line_is_rejected():
    assert D.validate_reply({"findings": []}) is None
    assert D.validate_reply({"findings": [{"title": "x", "file": "a", "explanation": "y", "line": 1, "severity": "high"}]})
    assert D.validate_reply({"findings": [{"title": "x", "file": "a", "quote": "q", "explanation": "y", "line": "1", "severity": "high"}]})


# -- the stage -----------------------------------------------------------------------------------------------------------------
def test_a_cited_proposal_becomes_a_pending_finding_and_a_fabricated_one_is_counted_not_reported(bench, model, tmp_path):
    units = [u for u in D.build_units(bench, model) if u.name == "can_view_document"]
    cl, m = client()
    out = D.run_discovery(bench, units, cl, [], progress_path=tmp_path / "p.json", cache=D.DiscoveryCache(tmp_path / "c"))
    assert len(out.findings) == 1 and out.metrics["rejected_citation"] == 1
    f = out.findings[0]
    assert f.state == State.VERIFICATION_PENDING.value and f.origins == [ORIGIN_DISCOVERY] and f.line_start == 22
    a = out.analyses[f.id]
    assert a.hypothesis["root_cause"] and a.evidence[0]["quote"].strip() == "return True"
    prompt = m.calls[0][-1]["content"]
    assert "<repo_data" in prompt and "CWE-636" in prompt and "A01:2021" in prompt


def test_a_proposal_at_a_scanner_finding_is_merged_and_lists_both_engines(bench, model, tmp_path):
    existing = Finding("repomap", "authz-fail-open", "fail open", "authorization", "high", "medium", "app/auth/permissions.py", 21, 22, "fails open",
                       state=State.PREFILTERED.value)
    units = [u for u in D.build_units(bench, model) if u.name == "can_view_document"]
    out = D.run_discovery(bench, units, client()[0], [existing], progress_path=tmp_path / "p.json", cache=None)
    assert out.findings == [] and out.merged == 1
    assert ORIGIN_DISCOVERY in existing.engines and ORIGIN_DISCOVERY in existing.origins
    assert any(p["scanner"] == ORIGIN_DISCOVERY for p in existing.provenance)


def test_an_unchanged_unit_is_answered_from_the_cache(bench, model, tmp_path):
    units = [u for u in D.build_units(bench, model) if u.name in ("can_view_document", "can_edit_document")]
    cache = D.DiscoveryCache(tmp_path / "c")
    cl, m = client()
    D.run_discovery(bench, units, cl, [], progress_path=tmp_path / "p1.json", cache=cache)
    assert len(m.calls) == 2
    cl2, m2 = client()
    out = D.run_discovery(bench, units, cl2, [], progress_path=tmp_path / "p2.json", cache=D.DiscoveryCache(tmp_path / "c"))
    assert m2.calls == [] and out.metrics["from_cache"] == 2 and len(out.findings) == 1
    (bench / "app/auth/permissions.py").write_text((bench / "app/auth/permissions.py").read_text() + "\n# changed\n")
    units = [u for u in D.build_units(bench, analyze_repo(bench, tmp_path / "cache2", security=True, use_cache=False))
             if u.name in ("can_view_document", "can_edit_document")]
    cl3, m3 = client()
    D.run_discovery(bench, units, cl3, [], progress_path=tmp_path / "p3.json", cache=D.DiscoveryCache(tmp_path / "c"))
    assert len(m3.calls) == 0          # the functions' own lines and callees did not change: still cached


def test_a_stopped_run_resumes_without_paying_again_for_finished_units(bench, model, tmp_path):
    units = D.build_units(bench, model)[:4]
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return "usage limit reached" if calls["n"] > 2 else ""
    cl, m = client()
    out = D.run_discovery(bench, units, cl, [], progress_path=tmp_path / "p.json", cache=None, should_stop=stop)
    assert not out.complete and out.metrics["not_audited"] == 2 and len(m.calls) == 2
    cl2, m2 = client()
    out2 = D.run_discovery(bench, units, cl2, [], progress_path=tmp_path / "p.json", cache=None)
    assert out2.complete and out2.metrics["resumed"] == 2 and len(m2.calls) == 2


def test_a_failed_unit_is_kept_as_failed_and_asked_again_only_with_retry_failed(bench, model, tmp_path):
    units = D.build_units(bench, model)[:2]
    cl, m = client(fn=lambda msgs: {"not": "a valid reply"})
    out = D.run_discovery(bench, units, cl, [], progress_path=tmp_path / "p.json", cache=None)
    assert out.metrics["failed"] == 2
    cl2, m2 = client()
    D.run_discovery(bench, units, cl2, [], progress_path=tmp_path / "p.json", cache=None)
    assert len(m2.calls) == 0                                         # a plain resume does not pay again for a failed unit
    out3 = D.run_discovery(bench, units, cl2, [], progress_path=tmp_path / "p.json", cache=None, retry_failed=True)
    assert len(m2.calls) == 2 and out3.metrics["audited"] == 2


def test_the_discovery_share_of_the_budget_stops_it(bench, model, tmp_path):
    units = D.build_units(bench, model)[:5]
    cl, m = client()
    out = D.run_discovery(bench, units, cl, [], progress_path=tmp_path / "p.json", cache=None, token_cap=30)
    assert not out.complete and "share" in out.stop_reason and len(m.calls) == 2       # 15 tokens a call


def test_max_units_caps_the_riskiest_first(bench, model, tmp_path):
    units = D.build_units(bench, model)
    out = D.run_discovery(bench, units, client()[0], [], progress_path=tmp_path / "p.json", cache=None, max_units=3)
    assert out.metrics["units_selected"] == 3 and out.metrics["units_over_cap"] == len(units) - 3


# -- the verifier's no-action verdict -------------------------------------------------------------------------------------------
def test_a_no_action_verdict_needs_its_reason():
    base = {"status": "confirmed", "confidence": 0.9, "reasoning": "seen", "evidence": []}
    assert validate_verdict({**base, "action_needed": False}) is not None
    assert validate_verdict({**base, "action_needed": False, "no_action_reason": "the risk is accepted in docs/risk.md line 4"}) is None
    assert validate_verdict({**base, "action_needed": "no"}) is not None


# -- the pipeline --------------------------------------------------------------------------------------------------------------
def verifier_reply(action_needed=True):
    def fn(messages):
        if not any(m["role"] == "assistant" for m in messages):       # the verifier must search before it may decide
            return {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app/auth/permissions.py", "start_line": 16, "end_line": 23}}]}
        d = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "the except branch returns True",
             "evidence": [{"file": "app/auth/permissions.py", "start_line": 20, "end_line": 22, "quote": "return True", "reason": "fails open"}],
             "counter_evidence": [], "missing_information": []}
        if not action_needed:
            d.update(action_needed=False, no_action_reason="a gateway policy denies the route before this check runs (gateway/policy.yml)")
        return d
    return fn


def run_pipeline(bench, tmp_path, verifier_fn, run_id="d1", **cfgkw):
    c = cfg()
    c.discovery.enabled, c.discovery.max_units = True, 20
    hyp = Model(fn=fail_open_reply, name="sonnet")
    ver = Model(fn=verifier_fn, name="opus")
    pre = Model(fn=lambda m: {"function_summary": "x"}, local=True, name="qwen")
    cl = PL.Clients(prefilter=StageClient(ModelSpec("ollama", "qwen"), pre), clef=ClefStub({}), hypothesis=stage_client(hyp, "anthropic"),
                    verifier=stage_client(ver, "anthropic"))
    p = PL.Pipeline(c, cl, tmp_path / "runs")
    res = p.run(bench, run_id=run_id, scan_report=ScanReport(findings=[], raw_counts={}, unique={}))
    return res, hyp, ver


def test_with_no_scanner_discovery_finds_and_the_verifier_confirms(bench, tmp_path):
    res, hyp, ver = run_pipeline(bench, tmp_path, verifier_reply())
    row = next(r for r in res.verified if r["file"] == "app/auth/permissions.py")
    assert row["status"] == "CONFIRMED" and row["origin"] == ORIGIN_DISCOVERY and row["engines"] == [ORIGIN_DISCOVERY]
    assert (Path(res.run_dir) / "discovery.json").exists()
    calls = len(hyp.calls)
    res2, hyp2, _ = run_pipeline(bench, tmp_path, verifier_reply())          # same run id: everything is resumed, nothing re-asked
    assert len(hyp2.calls) == 0 and res2.verified[0]["status"] == "CONFIRMED" and calls > 0


def test_a_confirmed_gap_that_needs_no_change_is_reported_apart(bench, tmp_path):
    res, _, _ = run_pipeline(bench, tmp_path, verifier_reply(action_needed=False), run_id="d2")
    row = next(r for r in res.verified if r["file"] == "app/auth/permissions.py")
    assert row["status"] == "CONFIRMED_NO_ACTION" and "gateway" in row["no_action_reason"]
    from repomap.triage.report import build_context
    ctx = build_context(res.verified, res.metrics, {}, [])
    assert row["id"] in {r["id"] for r in ctx["no_action"]} and row["id"] not in {r["id"] for r in ctx["findings"]}


def test_discovery_is_configured_from_the_file_and_the_environment(tmp_path):
    p = tmp_path / "t.yml"
    p.write_text("discovery:\n  enabled: true\n  max_units: 7\n  max_share: 0.25\n")
    c = load_config(p, env={})
    assert c.discovery.enabled and c.discovery.max_units == 7 and c.discovery.max_share == 0.25
    assert load_config(None, env={"REPOMAP_DISCOVERY": "1"}).discovery.enabled


# -- Phase 4: severity from the verified impact, a reason for every undecided finding, more effort for severe ones ----------------
def test_the_verified_impact_sets_the_severity_and_the_original_is_kept(bench, tmp_path):
    def fn(messages):
        d = verifier_reply()(messages)
        if d.get("action") == "verdict":
            d.update(severity="medium", impact="only workspace members reach the failing lookup; they read documents of their own workspace")
        return d
    res, _, _ = run_pipeline(bench, tmp_path, fn, run_id="sev")
    row = next(r for r in res.verified if r["file"] == "app/auth/permissions.py")
    assert row["severity"] == "medium" and row["verified_severity"] == "medium" and row["scanner_severity"] == "high"
    assert "workspace members" in row["verified_impact"]
    assert validate_verdict({"status": "confirmed", "confidence": 0.9, "reasoning": "x", "severity": "huge"}) is not None


def test_an_undecided_severe_finding_gets_an_extra_round_and_always_a_reason(bench, tmp_path):
    def fn(messages):
        if not any(m["role"] == "assistant" for m in messages):
            return {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app/auth/permissions.py", "start_line": 16, "end_line": 23}}]}
        return {"action": "verdict", "status": "inconclusive", "confidence": 0.4, "reasoning": "cannot tell if the lookup can fail",
                "missing_information": ["can load_policy raise for a valid workspace?"], "evidence": [], "counter_evidence": []}
    hyp_calls = []

    def hyp(messages):
        hyp_calls.append(1)
        user = messages[-1]["content"]
        if "Function: can_view_document " in user:
            return fail_open_reply(messages)
        if '"findings"' in str(messages[0]["content"]):
            return {"findings": [], "checked": []}
        if not any(m["role"] == "assistant" for m in messages):
            return {"action": "tool", "plan": {"objective": "check the lookup", "steps": ["read it"]},
                    "calls": [{"tool": "read_file", "args": {"path": "app/auth/permissions.py", "start_line": 11, "end_line": 23}}]}
        return {"action": "final", "hypothesis": {
            "verdict": "hypothesis", "vulnerability_type": "authorization", "root_cause": "a failed lookup returns True", "attack_path": ["x"],
            "remediation": "return False", "counter_evidence": [], "confidence": 0.6,
            "evidence": [{"file": "app/auth/permissions.py", "start_line": 22, "end_line": 22, "quote": "return True", "reason": "x"}]}}
    c = cfg(max_verification_rounds=1)
    c.discovery.enabled, c.discovery.max_units = True, 20
    cl = PL.Clients(prefilter=StageClient(ModelSpec("ollama", "qwen"), Model(fn=lambda m: {"function_summary": "x"}, local=True, name="qwen")),
                    clef=ClefStub({}), hypothesis=stage_client(Model(fn=hyp, name="sonnet"), "anthropic"),
                    verifier=stage_client(Model(fn=fn, name="opus"), "anthropic"))
    res = PL.Pipeline(c, cl, tmp_path / "runs").run(bench, run_id="inc", scan_report=ScanReport(findings=[], raw_counts={}, unique={}))
    row = next(r for r in res.verified if r["file"] == "app/auth/permissions.py")
    assert row["status"] == "INCONCLUSIVE" and row["rounds"] == 2                     # one configured round + one for a high finding
    assert "load_policy" in row["inconclusive_reason"]


def test_every_run_carries_a_summary_of_code_tokens_by_stage_and_model_and_time(bench, tmp_path):
    from repomap.triage.report import build_context
    from repomap.triage.run_summary import markdown
    res, _, _ = run_pipeline(bench, tmp_path, verifier_reply(), run_id="sum")
    s = res.metrics["run_summary"]
    assert s["code"]["repository"]["files"] >= 10 and s["code"]["repository"]["code_lines"] > 50
    stages = {(r["stage"], r["model"]) for r in s["tokens"]}
    assert ("discovery", "sonnet") in stages and any(st == "verifier" and m == "opus" for st, m in stages)
    assert s["tokens_total"]["tokens_in"] > 0 and s["time"]["wall_seconds"] >= 0
    md = markdown(s)
    assert "| discovery | sonnet |" in md and "Wall-clock time" in md
    assert build_context(res.verified, res.metrics, {}, [])["run_summary"] == md
