"""Token levers of the lean profile: import notices and info-level notices cost no model call; the verifier is handed a deterministic guard search."""
from __future__ import annotations

from types import SimpleNamespace

from repomap.triage import pipeline as PL
from repomap.triage.config import LEAN_THRESHOLDS, Thresholds, apply_profile, TriageConfig
from repomap.triage.families import rule_family
from repomap.triage.schema import Finding, State
from repomap.triage.verifier import _opening, guard_search


def finding(rule, sev="low", scanner="bandit", cat="other", file="app.py", line=7):
    f = Finding(scanner, rule, rule, cat, sev, "high", file, line, line, "m", repository="p")
    f.state = State.PREFILTERED.value
    return f


def test_a_bandit_import_notice_is_its_own_low_value_family_and_a_real_deserialization_finding_is_not():
    assert rule_family("bandit", "B403", "deserialization") == "dangerous-import"
    assert rule_family("bandit", "B301", "deserialization") == "insecure-deserialization"
    notice, real = finding("B403", cat="deserialization"), finding("B301", sev="high", cat="deserialization")
    assert PL.apply_low_value_policy([notice, real], {}, Thresholds()) == 1
    assert notice.state == "LOW_PRIORITY" and real.state == "PREFILTERED"


def test_info_level_scanner_notices_are_skipped_only_when_the_lean_policy_is_on():
    a, b = finding("express-check-csurf", sev="info", scanner="semgrep"), finding("express-check-csurf", sev="info", scanner="semgrep")
    assert PL.apply_low_value_policy([a], {}, Thresholds(low_value_families=())) == 0 and a.state == "PREFILTERED"
    an = {}
    assert PL.apply_low_value_policy([b], an, Thresholds(low_value_families=(), skip_info_notices=True)) == 1
    assert b.state == "LOW_PRIORITY" and "Info-level scanner notice" in an[b.id].reasoning and State(b.state) not in PL.REPORTABLE
    med = finding("x", sev="medium")
    assert PL.apply_low_value_policy([med], {}, Thresholds(low_value_families=(), skip_info_notices=True)) == 0


def test_the_lean_profile_turns_both_levers_on_and_an_explicit_setting_still_wins():
    assert LEAN_THRESHOLDS["skip_info_notices"] and LEAN_THRESHOLDS["prefetch_guard_search"]
    cfg = apply_profile(TriageConfig(), "lean")
    assert cfg.thresholds.skip_info_notices and cfg.thresholds.prefetch_guard_search
    assert not TriageConfig().thresholds.skip_info_notices and not TriageConfig().thresholds.prefetch_guard_search


def test_the_guard_search_lists_control_lines_outside_the_flagged_ones_and_says_so_when_there_are_none(tmp_path):
    (tmp_path / "app.py").write_text("import os\n\n\ndef run(host):\n    if not host.isalnum():\n        raise ValueError\n    os.system('ping ' + host)\n", encoding="utf-8")
    ctx = SimpleNamespace(repo=tmp_path)
    f = finding("command-injection", sev="high", cat="command-injection", line=7)
    text = guard_search(f, ctx)
    assert "5: if not host.isalnum()" in text and "7:" not in text.split("sanitiser or restriction:")[1]
    (tmp_path / "bare.py").write_text("import os\nos.system('ls ' + x)\n", encoding="utf-8")
    assert "none: no line outside the flagged ones" in guard_search(finding("command-injection", file="bare.py", line=2), ctx)
    assert guard_search(finding("x", file="missing.py"), ctx) == ""


def test_the_opening_with_a_guard_search_tells_the_verifier_it_may_decide_now():
    from repomap.sast.prompts import DataBoundary
    from repomap.triage.schema import FindingAnalysis
    tools = SimpleNamespace(catalog_text=lambda compact: "tools")
    f = finding("sqli", sev="high")
    text = _opening(f, FindingAnalysis(f.id), SimpleNamespace(), tools, DataBoundary(), Thresholds(), 1, [], 4, "app.py (9 lines). Lines that ...\nnone")
    assert "GUARD SEARCH OF THE FLAGGED FILE" in text and "give your verdict now" in text and "Search for the guard first" not in text
    plain = _opening(f, FindingAnalysis(f.id), SimpleNamespace(), tools, DataBoundary(), Thresholds(), 1, [], 4)
    assert "Search for the guard first" in plain and "GUARD SEARCH" not in plain


def test_with_the_guard_search_a_verdict_on_the_first_turn_is_accepted_and_without_it_the_verifier_is_sent_to_search(tmp_path):
    import json
    from test_triage_pipeline import Model
    from test_triage_verification_v2 import APP, LAB_README, f_debug, make_repo, vd
    from repomap.core import analyze_repo
    from repomap.sast.context import SecurityContext
    from repomap.sast.tools import ToolBox
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import StageClient
    from repomap.triage.schema import FindingAnalysis
    from repomap.triage.tools import TriageTools
    from repomap.triage.verifier import VerificationAgent

    root = make_repo(tmp_path, {"app.py": APP, "README.md": LAB_README})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "c", security=True))
    ev = {"file": "app.py", "start_line": 11, "end_line": 11, "quote": "app.run(host='0.0.0.0', port=5001, debug=True)", "reason": "debug on"}
    verdict = vd("confirmed", evidence=[ev])

    def run(prefetch):
        f = f_debug()
        a = FindingAnalysis(f.id, evidence=[{**ev, "verified": True}])
        t = TriageTools(ctx, ToolBox(ctx))
        calls = []
        m = Model(fn=lambda msgs: (calls.append(1), verdict)[1], name="v")
        return VerificationAgent(StageClient(ModelSpec("openai", "x"), m), Thresholds(prefetch_guard_search=prefetch)).verify(f, a, ctx, t), len(calls)

    res, n = run(True)
    assert res.status == "confirmed" and n == 1 and res.evidence_calls >= 1
    res2, n2 = run(False)
    assert n2 >= 2 or res2.status != "confirmed"          # without it the first verdict is bounced back to search
