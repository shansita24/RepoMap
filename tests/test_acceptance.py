"""Phase 6 acceptance on the benchmark repository (tests/fixtures/benchmark_repo), with no scanner at all.

The models are scripted, so these pin what the engine must do around a model, not model quality:
- every planted bug becomes an audit unit whose checklist names its bug class, so the model is asked the right question;
- a cited claim at each bug survives the citation check, is verified, and is reported; the safe counterparts are not;
- a pull-request run stays inside its token budget;
- a run stopped part-way (the usage share or a quota) resumes without paying again for finished work.
A run against a real model is described in docs/acceptance.md; it needs a subscription token and is not part of this suite."""
import json
import shutil
from pathlib import Path

import pytest
from test_triage_pipeline import ClefStub, Model, cfg, stage_client

from repomap.core import analyze_repo
from repomap.sast.providers import ProviderError
from repomap.triage import discovery as D
from repomap.triage import pipeline as PL
from repomap.triage.config import ModelSpec
from repomap.triage.llm import StageClient
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import ORIGIN_DISCOVERY

BENCH = Path(__file__).parent / "fixtures" / "benchmark_repo"
LABELS = json.loads((Path(__file__).parents[1] / "evaluation" / "benchmarks" / "labels.json").read_text(encoding="utf-8"))

# function -> (label id, file, cited line, quote, the checklist item the bug falls under)
BUGS = {
    "run_report_query":    ("B-01", "app/agent_tools/report_query.py", 19, 'if not table.startswith(f"tenant_{tenant_id}_"):', "CWE-185"),
    "check_tables":        ("B-02", "app/agent_tools/sql_check.py", 11, "name = str(table.this).lower()", "CWE-1289"),
    "can_view_document":   ("B-03", "app/auth/permissions.py", 22, "return True", "CWE-636"),
    "list_invoices":       ("B-04", "app/repositories/invoices.py", 8, "if tenant_id:", "CWE-639"),
    "count_stale_reports": ("B-05", "app/agent_tools/maintenance.py", 10, '"DELETE FROM reports WHERE tenant_id', "LLM06:2025"),
}
SAFE = {n["symbol"] for n in LABELS["negatives"]}


@pytest.fixture()
def bench(tmp_path):
    dst = tmp_path / "bench"
    shutil.copytree(BENCH, dst)
    return dst


def unit_name(prompt: str) -> str:
    return prompt.split("Function: ", 1)[1].split(" ", 1)[0] if "Function: " in prompt else ""


def auditor(messages):
    """A scripted auditor: it reports a bug only when the prompt shows the function's code AND lists the bug's checklist item."""
    user = messages[-1]["content"]
    name = unit_name(user)
    if name in BUGS:
        _id, file, line, quote, item = BUGS[name]
        if item in user and quote in user:
            return {"findings": [{"title": f"{name}: {item}", "checklist": item, "cwe": item if item.startswith("CWE") else "",
                                  "category": "logic", "severity": "high", "file": file, "line": line, "quote": quote,
                                  "explanation": f"{item} in {name}", "attack_path": ["call the entry point"]}], "checked": [item]}
    return {"findings": [], "checked": [], "no_findings_reason": "nothing found"}


def confirming_verifier(messages):
    text = "\n".join(m["content"] for m in messages if m["role"] == "user" and isinstance(m.get("content"), str))
    bug = next((b for b in BUGS.values() if b[1] in text), None)
    assert bug, "the verifier was asked about a file that has no planted bug"
    _id, file, line, quote, _item = bug
    if not any(m["role"] == "assistant" for m in messages):           # the verifier must look before it may decide
        return {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": file, "start_line": max(1, line - 3), "end_line": line + 3}}]}
    return {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "the cited line does what the claim says",
            "evidence": [{"file": file, "start_line": line, "end_line": line, "quote": quote.strip('"'), "reason": "the flaw"}],
            "counter_evidence": [], "missing_information": []}


def pipeline(tmp_path, hyp_fn=auditor, ver_fn=confirming_verifier, **th):
    c = cfg(**th)
    c.discovery.enabled, c.discovery.max_units = True, 40
    hyp, ver = Model(fn=hyp_fn, name="sonnet"), Model(fn=ver_fn, name="opus")
    pre = Model(fn=lambda m: {"function_summary": "x"}, local=True, name="qwen")
    cl = PL.Clients(prefilter=StageClient(ModelSpec("ollama", "qwen"), pre), clef=ClefStub({}), hypothesis=stage_client(hyp, "anthropic"),
                    verifier=stage_client(ver, "anthropic"))
    return PL.Pipeline(c, cl, tmp_path / "runs"), hyp, ver


NO_SCANNER = ScanReport(findings=[], raw_counts={}, unique={})


# -- 1. the planted bugs, with no scanner -----------------------------------------------------------------------------------------
def test_each_planted_bug_is_a_unit_whose_checklist_names_its_bug_class(bench, tmp_path):
    units = {u.name: u for u in D.build_units(bench, analyze_repo(bench, tmp_path / "c", security=True, use_cache=False))}
    for name, (_id, _f, _l, _q, item) in BUGS.items():
        assert name in units, name
        assert item in dict(D.checklist_for(units[name].signals)), (name, item, units[name].signals)
    assert "regex" in units["run_report_query"].signals            # its allowlist is a regex in a callee (tables_in)


def test_with_no_scanner_discovery_finds_and_verifies_all_five_planted_bugs(bench, tmp_path):
    p, hyp, _ver = pipeline(tmp_path)
    res = p.run(bench, run_id="acc", scan_report=NO_SCANNER)
    confirmed = {r["file"]: r for r in res.verified if r["status"] == "CONFIRMED"}
    for name, (bid, file, _l, _q, _i) in BUGS.items():
        assert file in confirmed, (bid, name, sorted(confirmed))
        assert confirmed[file]["origin"] == ORIGIN_DISCOVERY
    label_files = {loc["file"] for f in LABELS["findings"] for loc in f["locations"]}
    assert {b[1] for b in BUGS.values()} <= label_files
    asked = {unit_name(m[-1]["content"]) for m in hyp.calls}
    assert set(BUGS) <= asked
    for r in res.verified:                                          # nothing is reported in a safe counterpart
        assert not any(s in (r.get("title") or "") for s in SAFE), r["title"]


# -- 2. a pull request stays within its budget ------------------------------------------------------------------------------------
def test_a_pull_request_run_stays_within_its_token_budget(bench, tmp_path):
    # each request reserves its estimated size before it is sent and is refused if that could cross the budget; a scripted call
    # then costs only 15 tokens, so this budget lets some work run and stops the rest
    budget = 2600
    p, hyp, ver = pipeline(tmp_path, max_run_tokens=budget, run_token_reserve=0)
    res = p.run(bench, run_id="pr", scan_report=NO_SCANNER, scope_files={f for _i, f, *_ in BUGS.values()})
    b = res.metrics["accounting"]["budget"]
    assert 0 < b["used"] <= budget and b["overshoot"] == 0, b
    assert b["exhausted"] and b["requests_denied"] >= 1              # it stopped at the budget instead of finishing over it
    assert len(hyp.calls) + len(ver.calls) > 0
    assert any("BUDGET EXHAUSTED" in n or "STOPPED EARLY" in n for n in res.notes)
    open_ = [r for r in res.verified if r["status"] not in ("CONFIRMED", "CONFIRMED_NO_ACTION", "REJECTED")]
    assert all(r.get("inconclusive_reason") for r in open_)           # what the budget left undone says why


# -- 3. a forced stop resumes without paying again --------------------------------------------------------------------------------
def test_a_run_stopped_by_the_usage_limit_resumes_without_paying_again_for_finished_work(bench, tmp_path):
    stop_after = {"n": 3}

    def limited(messages):                                           # the subscription hits the usage share after three answers
        if stop_after["n"] <= 0:
            raise ProviderError("usage_limit: the five_hour window is at 81% (limit 80%); resume with --retry-failed", quota_exhausted=True)
        stop_after["n"] -= 1
        return auditor(messages)

    p1, hyp1, _ = pipeline(tmp_path, hyp_fn=limited)
    res1 = p1.run(bench, run_id="monthly", scan_report=NO_SCANNER)
    disc1 = json.loads((Path(res1.run_dir) / "discovery.json").read_text(encoding="utf-8"))["done"]
    finished = {uid for uid, v in disc1.items() if v.get("status") == "done"}
    assert len(finished) == 3 and not any(v.get("status") == "failed" for v in disc1.values())   # the stopped unit is not "done"
    assert any("usage_limit" in n or "no quota left" in n for n in res1.notes), res1.notes

    p2, hyp2, _ = pipeline(tmp_path)                                 # the window has reset: same run id, --retry-failed
    res2 = p2.run(bench, run_id="monthly", scan_report=NO_SCANNER, retry_failed=True)
    asked_again = [m[-1]["content"] for m in hyp2.calls if "Function: " in m[-1]["content"]]
    assert asked_again, "the resumed run did no work"
    finished_names = {uid.rsplit(":", 1)[-1] for uid in finished}
    assert not ({unit_name(t) for t in asked_again} & finished_names)   # a finished unit is never asked (or paid for) again
    confirmed = {r["file"] for r in res2.verified if r["status"] == "CONFIRMED"}
    assert {b[1] for b in BUGS.values()} <= confirmed
