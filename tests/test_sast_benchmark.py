"""Deduplication, reports, multi-repo tools, the benchmark ground truth and evaluator, blind-mode isolation, CLI."""
import json
from pathlib import Path

import pytest

from _sast_support import IDOR, Scripted, act, hypo, router_for, toolbox, verdict, PLAN, FINISH
from repomap.cli import main
from repomap.sast import benchmark as B
from repomap.sast.agent import Budget
from repomap.sast.dedupe import merge, same_vulnerability, similarity
from repomap.sast.lead import LeadAgent, ScanResult
from repomap.sast.report import render_text, to_html, to_json, to_sarif
from repomap.sast.schema import CONFIRMED, LIKELY, REJECTED, UNCERTAIN, AgentFinding, Evidence


def F(title, file="a.py", start=10, end=12, verdict=CONFIRMED, conf=0.8, desc="", path=(), symbol="", cat="authorization"):
    return AgentFinding(title, category=cat, severity="high", confidence=conf, description=desc, attack_path=list(path),
                        evidence=[Evidence(file, start, end, symbol=symbol, verified=True)], verdict=verdict,
                        sources=[title[:8]]).finalize()


# ---------------------------------------------------------------------------
# deduplication
# ---------------------------------------------------------------------------

def test_three_phrasings_of_one_idor_merge_into_one_finding():
    a = F("Missing authorization on /admin/export", "app/export.py", 40, 44, desc="export endpoint lacks authorization",
          path=["GET /admin/export", "export_all()"], symbol="export_all")
    b = F("Authenticated user can export another user's data", "app/export.py", 42, 48,
          desc="ownership validation is absent in the export endpoint so users export other users records", symbol="export_all")
    c = F("IDOR in export endpoint", "app/export.py", 41, 43, desc="insecure direct object reference on export", conf=0.9)
    out, merged = merge([a, b, c], judge=lambda x, y: True)          # different words, same defect: a judge decides
    assert len(out) == 1 and merged == 2
    assert len(out[0].evidence) == 3 and out[0].confidence == 0.9 and len(out[0].sources) == 3


def test_different_vulnerabilities_in_different_places_stay_separate():
    a = F("Missing authorization on PUT /orders", "orders.py", 10, 12)
    b = F("SQL injection in report search", "reports.py", 200, 205, cat="injection")
    out, merged = merge([a, b])
    assert len(out) == 2 and merged == 0


def test_same_file_far_apart_with_different_claims_is_not_merged():
    a = F("Hard-coded JWT secret", "auth.py", 5, 6, cat="secrets", desc="secret literal in source")
    b = F("Missing rate limiting on login", "auth.py", 400, 410, cat="authentication", desc="no throttle on login")
    assert not same_vulnerability(a, b)


def test_a_model_can_adjudicate_a_borderline_pair_but_a_shared_location_is_not_required_for_near_identical_text():
    a = F("Stored XSS via citation links", "ui/cite.js", 10, 12, desc="citation href accepts javascript: scheme")
    b = F("javascript: URL in citation href", "ui/cite2.js", 80, 82, desc="href accepts attacker scheme in citations")
    calls = []
    assert same_vulnerability(a, b, judge=lambda x, y: calls.append(1) or True, threshold=0.9, borderline=0.05)
    assert calls and not same_vulnerability(a, b, judge=lambda x, y: False, threshold=0.9, borderline=0.05)
    assert similarity(a, a) > 0.65


def test_merge_keeps_the_strongest_verdict_and_unions_evidence():
    weak = F("Missing check", "x.py", 5, 6, verdict=UNCERTAIN, conf=0.4)
    strong = F("Missing check on x", "x.py", 5, 7, verdict=CONFIRMED, conf=0.9)
    out, _ = merge([weak, strong])
    assert out[0].verdict == CONFIRMED and out[0].confidence == 0.9


# ---------------------------------------------------------------------------
# reports
# ---------------------------------------------------------------------------

@pytest.fixture()
def result():
    f = F("Missing object-level authorization", "orders.py", 17, 18, path=["POST /api/orders/{id}", "OrderController.update()",
          "OrderService.update()", "OrderRepository.update()", "NO OWNERSHIP CHECK"], symbol="update_order",
          desc="order is fetched directly by ID")
    f.attacker_controlled = "order_id"
    f.security_invariant = "requesting user must own order"
    f.impact = "authenticated users may modify another user's order"
    f.verification = "CONFIRMED by independent verifier (3 tool calls)."
    f.evidence[0].reason = "updates by id only"
    return ScanResult(findings=[f], metrics={"confirmed": 1, "likely": 0, "uncertain": 0, "rejected": 0, "steps": 9,
                                             "tool_calls": 7, "tokens_in": 100, "tokens_out": 50, "seconds": 1.2},
                      router={"reasoning": "openai:gpt-6-sol", "fast": "openai:gpt-5.6-luna", "local_only": False},
                      analysts=[{"analyst": "A", "limit_hit": "steps", "steps": 3}])


def test_text_report_shows_the_attack_path_expected_control_and_evidence(result):
    t = render_text(result)
    for needle in ("AGENTIC SAST REPORT", "Finding: Missing object-level authorization", "Severity: HIGH",
                   "Attack path:", "OrderService.update()", "↓", "NO OWNERSHIP CHECK", "Attacker-controlled:",
                   "order_id", "Expected security control:", "requesting user must own order", "Observed:",
                   "file: orders.py  lines: 17-18", "symbol: update_order", "Verification:", "independent verifier",
                   "stopped at the steps limit"):
        assert needle in t, needle


def test_json_and_sarif_outputs_are_well_formed_and_carry_the_evidence(result):
    j = json.loads(to_json(result))
    assert j["findings"][0]["evidence"][0]["file"] == "orders.py" and j["metrics"]["tokens_in"] == 100
    s = json.loads(to_sarif(result))
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and run["results"][0]["level"] == "error"
    r = run["results"][0]
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 17
    assert r["properties"]["attackPath"][-1] == "NO OWNERSHIP CHECK" and r["properties"]["confidence"] == 0.8
    assert r["codeFlows"][0]["threadFlows"][0]["locations"]


def test_html_escapes_untrusted_text(result):
    result.findings[0].title = "<script>alert(1)</script>"
    h = to_html(result)
    assert "<script>" not in h and "&lt;script&gt;" in h


def test_reports_never_contain_keys_or_prompts(result):
    result.findings[0].description = "leaked sk-abcdefghijklmnop1234567890 and Bearer abcdefghijklmnopqrstuvwxyz"
    for out in (render_text(result), to_json(result), to_sarif(result), to_html(result)):
        assert "sk-abcdefghijklmnop1234567890" not in out and "abcdefghijklmnopqrstuvwxyz" not in out
        assert "system prompt" not in out.lower() and "repo_data" not in out


def test_reportable_filters_by_verdict_confidence_and_severity():
    hi = F("hi", conf=0.9)
    lo = F("lo", "b.py", conf=0.3)
    lk = F("lk", "c.py", verdict=LIKELY)
    rj = F("rj", "d.py", verdict=REJECTED)
    r = ScanResult(findings=[hi, lo, lk, rj])
    assert {f.title for f in r.reportable()} == {"hi", "lo"}
    assert {f.title for f in r.reportable(min_confidence=0.5)} == {"hi"}
    assert {f.title for f in r.reportable(include=(CONFIRMED, LIKELY))} == {"hi", "lo", "lk"}


# ---------------------------------------------------------------------------
# multi-repo tools
# ---------------------------------------------------------------------------

def test_multi_repo_tools_expose_the_service_graph():
    from repomap.sast.context import SecurityContext
    from repomap.sast.lead import build_contexts
    import tempfile
    demo = Path(__file__).resolve().parent.parent / "examples" / "multirepo-demo"
    contexts, ws = build_contexts(demo, Path(tempfile.mkdtemp()), manifest=demo / "repomap.workspace.json")
    from repomap.sast.tools import ToolBox
    tb = ToolBox(contexts, workspace=ws)
    svcs = {s["name"] for s in json.loads(tb.call("list_services"))["services"]}
    assert {"web", "api", "superset", "ai-services"} <= svcs
    edges = json.loads(tb.call("get_service_edges", {"caller": "web"}))["edges"]
    assert any(e["callee"] == "api" for e in edges)
    links = json.loads(tb.call("trace_cross_repo_call", {"caller": "web"}))
    assert any(l["callee"] == "api" and l["effective_path"] for l in links["links"])
    assert any(u["reason"] == "no-matching-endpoint" for u in links["unlinked"])      # the dead client call
    remote = json.loads(tb.call("find_remote_endpoint", {"path": "/api/v1/security/guest_token", "method": "POST"}))
    assert remote["matches"][0]["service"] == "superset"
    assert "web" in json.loads(tb.call("repo_overview"))["services"]
    single = toolbox(Path(tempfile.mkdtemp()), IDOR)
    assert "single-repository" in single.call("get_service_edges")


# ---------------------------------------------------------------------------
# benchmark ground truth
# ---------------------------------------------------------------------------

def _truth_file(tmp_path, rows=None, checkouts=None):
    rows = rows if rows is not None else [
        {"benchmark": "demo-app", "finding_id": f"F-{i}", "title": f"t{i}", "files": ["app.py"]} for i in range(9)]
    path = tmp_path / "truth.json"
    path.write_text(json.dumps({"findings": rows, **({"checkouts": checkouts} if checkouts else {})}), "utf-8")
    return path


def test_benchmark_names_and_checkouts_come_only_from_the_supplied_truth_file(tmp_path):
    rows = [{"benchmark": "beta", "finding_id": "1"}, {"benchmark": "alpha", "finding_id": "2"},
            {"benchmark": "beta", "finding_id": "3"}]
    path = _truth_file(tmp_path, rows, checkouts={"alpha": "alpha-*"})
    assert B.benchmark_names(B.load_truth(path)) == ("beta", "alpha")
    root = tmp_path / "repos"
    (root / "alpha-1.2").mkdir(parents=True)
    (root / "beta").mkdir()
    globs = B.checkout_globs(path)
    assert B.find_checkout("alpha", root, globs) == root / "alpha-1.2"      # the file's glob
    assert B.find_checkout("beta", root, globs) == root / "beta"            # default: a folder named after the benchmark
    assert B.find_checkout("gamma", root, globs) is None
    assert not hasattr(B, "BENCHMARKS") and not hasattr(B, "DEFAULT_TRUTH")  # nothing about a real repository is built in


def test_the_agent_package_never_imports_the_ground_truth():
    import repomap.sast as pkg
    root = Path(pkg.__file__).parent
    for p in root.glob("*.py"):
        if p.name in ("benchmark.py", "diagnose.py"):          # the evaluator side: it reads truth rows after the scan
            continue
        src = p.read_text("utf-8")
        assert "sast_ground_truth" not in src and "load_truth" not in src and "from .benchmark" not in src, p.name
        assert "diagnose" not in src, p.name


# ---------------------------------------------------------------------------
# semantic matching
# ---------------------------------------------------------------------------

TRUTH = {"benchmark": "x", "finding_id": "SR-09", "title": "Authorization bypass allows unauthorized export",
         "description": "the export endpoint returns every user's records without checking ownership",
         "files": ["app/export.py"], "lines": [None], "severity": "high", "security_category": "absence",
         "known_evidence": [], "current_detection": False}


def test_semantic_match_ignores_titles_and_requires_the_same_defect():
    same = F("Authenticated users can read other users' records", "app/export.py", 10, 20,
             desc="ownership validation is absent so any user exports another user's records")
    other_defect_same_file = F("Hard-coded API key", "app/export.py", 3, 3, cat="secrets", desc="api key literal")
    elsewhere = F("Authorization bypass in export", "app/other.py", 1, 2, desc="export lacks authorization")
    cands = B.shortlist(TRUTH, [same, other_defect_same_file, elsewhere])
    assert same in cands and elsewhere in cands                       # offered: shares a file / shares the wording

    class Judge(Scripted):
        def chat(self, messages, **kw):
            body = messages[-1]["content"]
            pick = same.id if "ownership validation is absent" in body else ""
            from repomap.sast.providers import Reply, Usage
            return Reply(json.dumps({"match": pick or None, "reason": "same root cause"}), Usage(1, 1, 1))
    rows = B.evaluate([TRUTH], [same, other_defect_same_file, elsewhere], router_for(Judge()))
    assert rows[0].matched == same.id and rows[0].method == "llm"


def test_unrelated_findings_are_never_even_shown_to_the_judge():
    unrelated = F("Weak password hashing", "lib/crypto.py", 1, 2, cat="cryptography", desc="md5 password hashing")
    assert B.shortlist(TRUTH, [unrelated]) == []
    rows = B.evaluate([TRUTH], [unrelated], router=None)
    assert rows[0].matched is None and rows[0].method == ""


def test_heuristic_judge_needs_a_shared_file_and_real_wording_overlap():
    good = F("Export endpoint returns other users' records without ownership check", "app/export.py", 5, 9,
             desc="the export endpoint returns every user's records without checking ownership")
    bad = F("Verbose logging", "app/export.py", 1, 2, desc="logging noise", cat="logging")
    assert B.evaluate([TRUTH], [good], None)[0].method == "heuristic"
    assert B.evaluate([TRUTH], [bad], None)[0].matched is None


def test_only_confirmed_findings_count_unless_likely_is_requested():
    likely = F("Export returns other users records without ownership check", "app/export.py", 5, 9, verdict=LIKELY,
               desc="export returns every user's records without checking ownership")
    assert B.evaluate([TRUTH], [likely], None, counted=(CONFIRMED,))[0].matched is None
    assert B.evaluate([TRUTH], [likely], None, counted=(CONFIRMED, LIKELY))[0].matched == likely.id


# ---------------------------------------------------------------------------
# blind evaluation: the scan never sees the benchmark
# ---------------------------------------------------------------------------

def test_blind_scan_receives_nothing_from_the_ground_truth(tmp_path):
    repo = tmp_path / "demo"
    from _sast_support import build
    build(repo, IDOR)
    truth = [dict(TRUTH, benchmark="demo-app", files=["app/routers/orders.py"], title="Zebra-unique-title-9000",
                  description="quokka-unique-description-7000 about orders.py")]
    no = {"match": False, "reason": "x"}
    model = Scripted(investigator=[PLAN, act("list_endpoints"), FINISH] * 80, fast=[no] * 20)
    runs = B.run_repo("demo-app", repo, truth, router_for(model), blind=True, budget=Budget(require_answers=False, max_steps=5), parallel=1,
                      cache_dir=tmp_path / "c", progress=lambda m: None)
    # the scoring judge runs after the scan and must see the reviewer's finding to compare with; the scan must not
    scan_calls = [c for c in model.calls if "REVIEWER FINDING" not in c[-1]["content"]]
    sent = json.dumps(scan_calls)
    assert "Zebra-unique-title-9000" not in sent and "quokka-unique-description-7000" not in sent
    assert "SR-0" not in sent and "benchmark" not in sent.lower().replace("benchmarks", "")
    assert "[native candidate:" not in sent          # blind: the work queue holds surfaces, never a rule-engine lead
    assert runs.result.manifest and runs.total == 1


def test_run_benchmark_reports_a_missing_checkout_instead_of_inventing_a_score(tmp_path):
    runs, text = B.run_benchmark(router_for(Scripted()), truth_path=_truth_file(tmp_path), which=("demo-app",),
                                 checkout_root=tmp_path / "none", paths={})
    assert runs[0].error and "no checkout found" in text and "AI findings: 0/9" in text


def test_report_layout_matches_the_specified_shape(tmp_path):
    r = B.RepoRun("demo-app", 9, ScanResult(metrics={"confirmed": 5, "likely": 1, "uncertain": 1, "rejected": 2, "steps": 40,
                                                   "tool_calls": 30, "tokens_in": 1000, "tokens_out": 200}), native="5/9")
    r.matches["confirmed"] = [B.Match(f"SR-0{i}", "t", "id" if i < 7 else None) for i in range(9)]
    r.matches["likely_or_better"] = r.matches["confirmed"]
    text = B.format_report([r], blind=True, router_desc={"reasoning": "m", "fast": "m"}, judge="model")
    for needle in ("RepoMap Agentic SAST", "demo-app", "Native context: 5/9", "AI findings: 7/9", "Coverage: 77%", "TOTAL",
                   "Detected: 7/9", "BLIND evaluation"):
        assert needle in text, needle


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_agentic_without_any_provider_is_a_clear_error_not_a_fake_scan(tmp_path, capsys, monkeypatch):
    from repomap.sast import providers as P
    monkeypatch.setattr(P.OllamaProvider, "installed_models", staticmethod(lambda base_url=None: []))
    for k in ("REPO_MAP_AI_PROVIDER", "REPO_MAP_AI_MODEL", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "REPOMAP_LLM_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "a.py").write_text("x = 1\n")
    assert main(["security", str(tmp_path), "--agentic", "--research"]) == 2
    err = capsys.readouterr().err
    assert "no usable AI provider" in err and "without --agentic" in err
    assert not (tmp_path / ".repomap" / "agentic-sast.txt").exists()


def test_cli_benchmark_rejects_unknown_repos(capsys, monkeypatch, tmp_path):
    from repomap.sast import providers as P
    monkeypatch.setattr(P.OllamaProvider, "installed_models", staticmethod(lambda base_url=None: [{"name": "m:7b", "details": {"parameter_size": "7B"}}]))
    assert main(["benchmark", "sast", "--truth", str(_truth_file(tmp_path)), "--repos", "nope"]) == 2
    assert "unknown benchmark" in capsys.readouterr().err
    assert main(["benchmark", "sast", "--truth", str(tmp_path / "missing.json")]) == 2
    assert "no ground-truth file" in capsys.readouterr().err


def test_load_findings_reads_the_saved_report_shape_and_judges_it_like_a_live_run(tmp_path):
    from repomap.sast.report import to_json
    f = AgentFinding(title="Order update lacks owner check", description="update by id only", severity="high",
                     evidence=[Evidence("app/routers/orders.py", 17, 18, verified=True)], verdict=CONFIRMED).finalize()
    path = tmp_path / "findings-x.json"
    path.write_text(to_json(ScanResult(findings=[f])), encoding="utf-8")
    back = B.load_findings(path)
    assert [g.title for g in back] == [f.title] and back[0].evidence[0].file == "app/routers/orders.py"
    assert back[0].verdict == CONFIRMED


def test_comparison_table_lists_each_reviewed_finding_for_native_blind_and_agentic():
    r = B.RepoRun("demo-app", 3, ScanResult())
    r.matches["confirmed"] = [B.Match("SR-01", "a", "x"), B.Match("SR-02", "b", None), B.Match("SR-03", "c", "y")]
    r.native_matches = [B.Match("SR-01", "a", "n"), B.Match("SR-02", "b", None), B.Match("SR-03", "c", None)]
    blind = [B.Match("SR-01", "a", "q"), B.Match("SR-02", "b", None), B.Match("SR-03", "c", None)]
    text = B.format_comparison(r, blind)
    lines = {l.split()[0]: l.split() for l in text.splitlines()[2:]}
    assert lines["SR-01"][1:4] == ["yes", "yes", "yes"] and lines["SR-02"][1:4] == ["no", "no", "no"]
    assert lines["SR-03"][1:4] == ["no", "no", "yes"] and lines["TOTAL"][1:4] == ["1/3", "1/3", "2/3"]
    assert "n/a" in B.format_comparison(r)                       # no earlier blind run supplied: not invented


def test_the_judge_needs_a_majority_of_votes_for_a_match():
    f = AgentFinding(title="t", description="d", evidence=[Evidence("a.py", 1, 2)], verdict=CONFIRMED).finalize()
    truth = {"title": "x", "files": ["a.py"], "description": "d"}
    yes, no = {"match": f.id, "reason": "same"}, {"match": None, "reason": "different"}
    hit, why = B.judge_llm(router_for(Scripted(fast=[yes, no, yes])), truth, [f], votes=3)
    assert hit is f and why.startswith("2/3 votes")
    miss, _ = B.judge_llm(router_for(Scripted(fast=[yes, no, no])), truth, [f], votes=3)
    assert miss is None
    early, why2 = B.judge_llm(router_for(Scripted(fast=[yes, yes])), truth, [f], votes=3)      # two agree: stop
    assert early is f and why2.startswith("2/2")


def test_findings_of_different_security_families_are_never_merged_even_on_the_same_code():
    a = F("Missing authentication on chat", "chat.py", 54, 70, cat="authentication", desc="no auth dependency on chat route")
    b = F("Unbounded chat body persisted", "chat.py", 54, 70, cat="input_validation", desc="chat message stored without a size bound")
    a.family, b.family = "access", "input"
    out, _ = merge([a, b], judge=lambda x, y: True)
    assert len(out) == 2


def test_related_is_not_the_same_defect_without_a_judge_and_the_decision_is_logged():
    a = F("Missing authorization on /admin/export", "app/export.py", 40, 50, desc="no role check on export")
    b = F("Export response includes password hashes", "app/export.py", 44, 52, cat="authorization",
          desc="serializer returns hash column")
    log = []
    out, merged = merge([a, b], log=log)
    assert len(out) == 2 and merged == 0
    assert log and log[0]["same"] is False and "different defects" in log[0]["why"] or log[0]["why"].startswith("same class")


def _diag_run(items, pre_merge, final_matched):
    from repomap.sast.lead import ScanResult as SR
    res = SR(items=items, pre_merge=pre_merge, metrics={"confirmed": 1, "likely": 0, "uncertain": 0, "rejected": 0, "steps": 5,
                                                         "tool_calls": 9, "tokens_in": 10, "tokens_out": 5, "surfaces": 4,
                                                         "native_candidates": 1, "items_investigated": 3})
    run = B.RepoRun("demo", 1, res, mode="agentic", seconds=3.0)
    run.matches["confirmed"] = [B.Match("SR-01", "t", "id1" if final_matched else None, votes=[{"pick": "id1", "reason": "a"}] * 3)]
    return run


TRUTH_ROW = {"benchmark": "demo", "finding_id": "SR-01", "title": "Order update lacks ownership check",
             "description": "update_order never compares the order owner with the caller ownership check", "files": ["app/orders.py"],
             "lines": [[10, 30]]}


def _pm(title, verdict, line=12, fid="h1"):
    return {"id": fid, "title": title, "verdict": verdict, "family": "access", "related": [],
            "description": "update_order never compares order owner ownership check with caller", "severity": "high",
            "attack_path": [], "evidence": [["app/orders.py", line, line + 3]]}


def _item(**kw):
    d = {"id": "S-1", "kind": "surface", "file": "app/orders.py", "line": 12, "result": "issue", "read": True, "finding": "", "status": "unresolved"}
    d.update(kw)
    return d


def test_diagnosis_blames_verification_when_the_hypothesis_existed_but_was_rejected():
    from repomap.sast.diagnose import diagnose
    run = _diag_run([_item(finding="h1", status="investigated")], [_pm("Order update lacks ownership check", "REJECTED")], False)
    row = diagnose([TRUTH_ROW], run, None)[0]
    assert row["root_cause"] == "VERIFICATION" and row["layers"]["HYPOTHESIS"] == "PASS" and row["layers"]["ENUMERATION"] == "PASS"


def test_diagnosis_blames_finding_separation_when_an_issue_was_judged_but_filed_elsewhere():
    from repomap.sast.diagnose import diagnose
    run = _diag_run([_item(finding="other", status="investigated")], [_pm("Authentication is missing everywhere", "CONFIRMED")], False)
    run.result.pre_merge[0]["description"] = "no login dependency on any router"
    run.result.pre_merge[0]["evidence"] = [["app/auth.py", 1, 5]]
    row = diagnose([TRUTH_ROW], run, None)[0]
    assert row["root_cause"] == "FINDING SEPARATION" and "filed inside" in row["notes"]["FINDING SEPARATION"]


def test_diagnosis_blames_enumeration_when_nothing_on_the_work_list_touched_the_code():
    from repomap.sast.diagnose import diagnose
    run = _diag_run([_item(file="app/other.py")], [], False)
    assert diagnose([TRUTH_ROW], run, None)[0]["root_cause"] == "ENUMERATION"


def test_diagnosis_blames_investigation_when_items_were_listed_but_never_read_and_judged():
    from repomap.sast.diagnose import diagnose
    run = _diag_run([_item(read=False, result="", status="open")], [], False)
    assert diagnose([TRUTH_ROW], run, None)[0]["root_cause"] == "INVESTIGATION"


def test_diagnosis_blames_deduplication_when_a_confirmed_hypothesis_is_not_credited_after_merging():
    from repomap.sast.diagnose import diagnose
    run = _diag_run([_item(finding="h1", status="investigated")], [_pm("Order update lacks ownership check", "CONFIRMED")], False)
    assert diagnose([TRUTH_ROW], run, None)[0]["root_cause"] == "DEDUPLICATION"


def test_a_credited_row_has_no_root_cause_and_the_final_block_names_provider_cost_and_failures():
    from repomap.sast.diagnose import diagnose, format_diagnosis
    run = _diag_run([_item(finding="h1", status="investigated")], [_pm("Order update lacks ownership check", "CONFIRMED")], True)
    run.diagnosis = diagnose([TRUTH_ROW], run, None)
    assert run.diagnosis[0]["found"] and run.diagnosis[0]["root_cause"] == ""
    assert "SR-01" in format_diagnosis(run.diagnosis, run)
    text = B.format_final(run, {"served_by": {"openai": 12}, "reasoning": "m1", "fast": "m2", "provider_retries": 2,
                                "provider_failures": 1})
    for needle in ("RepoMap Agentic SAST Evaluation", "Repository: demo", "Mode: agentic", "Provider: openai (12 calls)",
                   "Score: 1/1", "SR-01: FOUND", "Provider retries: 2", "Provider failures: 1", "Investigation coverage: 60%",
                   "every reviewed finding was credited"):
        assert needle in text, needle


def test_judge_votes_are_recorded_and_disagreement_is_reported():
    m = B.Match("SR-01", "t", "x", votes=[{"pick": "x", "reason": ""}, {"pick": "x", "reason": ""}, {"pick": None, "reason": ""}])
    assert m.disagreement == "1/3" and B.Match("a", "b", votes=[{"pick": "x", "reason": ""}] * 3).disagreement == ""
