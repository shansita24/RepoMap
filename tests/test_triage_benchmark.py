"""The pipeline-vs-benchmark comparison: location matching, layer attribution for misses, and the judge hand-off."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation import triage_benchmark as TB                       # noqa: E402
from repomap.sast.benchmark import Match                           # noqa: E402
from repomap.sast.schema import CONFIRMED, LIKELY                  # noqa: E402
from repomap.triage.schema import Finding, FindingAnalysis, State  # noqa: E402


def F(file, line=10, state="CONFIRMED", rule="r", scanner="semgrep", cat="configuration"):
    f = Finding(scanner, rule, "title " + rule, cat, "high", "high", file, line, line, "message " + rule)
    f.state = state
    return f


REF = {"finding_id": "SR-02", "title": "Werkzeug debugger exposed", "severity": "high", "description": "debug=True on 0.0.0.0",
       "files": ["challenges/a/app2.py", "challenges/b/app3.py"], "lines": [[40, 48], [56, 64]]}
DIR_REF = {"finding_id": "SR-06", "title": "pyc committed", "severity": "medium", "description": "x",
           "files": ["challenges/x/__pycache__"], "lines": [None]}


def test_location_matching_uses_the_file_and_a_line_window_and_treats_a_directory_as_a_prefix():
    assert TB.near(F("challenges/a/app2.py", 44), REF) and TB.near(F("challenges/a/app2.py", 60), REF)       # inside the +/-15 slack
    assert not TB.near(F("challenges/a/app2.py", 200), REF) and not TB.near(F("challenges/a/other.py", 44), REF)
    assert TB.near(F("challenges/b/app3.py", 60), REF)                                                      # the second file, its own span
    assert not TB.near(F("challenges/b/app3.py", 10), REF)                                                  # but not the first file's span
    assert TB.near(F("challenges/x/__pycache__/m.pyc", 1), DIR_REF) and not TB.near(F("challenges/x/m.py", 1), DIR_REF)
    assert TB.near(F("anything.py", 1), {**REF, "files": ["anything.py"], "lines": [None]})                  # no line numbers: whole file


def run(refs, findings, analyses=None, strict=None, inclusive=None):
    return TB.diagnose(refs, findings, analyses or {}, strict or {}, inclusive or {}, scanner_total=len(findings))


def test_a_reference_no_scanner_touched_is_a_scanner_miss():
    rows = run([REF], [F("elsewhere.py")])
    assert rows[0]["layer"] == "SCANNER" and "none of the 1 scanner findings" in rows[0]["explanation"] and not rows[0]["detected"]


def test_each_downstream_loss_is_attributed_to_its_own_layer():
    a = F("challenges/a/app2.py", 44, state="DROPPED")
    an = {a.id: FindingAnalysis(a.id, prefilter={"reason": "test file"})}
    assert run([REF], [a], an)[0]["layer"] == "PREFILTER" and run([REF], [a], an)[0]["candidates"][0]["why"] == "test file"
    assert run([REF], [F("challenges/a/app2.py", 44, state="LOW_PRIORITY")])[0]["layer"] == "CLEF"
    assert run([REF], [F("challenges/a/app2.py", 44, state="REFUTED")])[0]["layer"] == "VERIFICATION"
    assert run([REF], [F("challenges/a/app2.py", 44, state="INCONCLUSIVE")])[0]["layer"] == "VERIFICATION"
    assert run([REF], [F("challenges/a/app2.py", 44, state="CONFIRMED")])[0]["layer"] == "WRONG_ISSUE"


def test_the_furthest_progressed_candidate_names_the_layer():
    dropped, refuted = F("challenges/a/app2.py", 44, state="DROPPED", rule="a"), F("challenges/a/app2.py", 45, state="REFUTED", rule="b")
    assert run([REF], [dropped, refuted])[0]["layer"] == "VERIFICATION"


def test_a_credited_reference_has_no_layer_and_an_undecided_one_is_not_a_detection():
    f = F("challenges/a/app2.py", 44)
    ok = run([REF], [f], strict={"SR-02": Match("SR-02", "t", "pf_x", votes=[{"pick": "pf_x", "reason": ""}] * 3)})[0]
    assert ok["detected"] and ok["layer"] == "" and ok["matched_pipeline_finding"] == "pf_x"
    inc = F("challenges/a/app2.py", 44, state="INCONCLUSIVE")
    und = run([REF], [inc], strict={"SR-02": Match("SR-02", "t")}, inclusive={"SR-02": Match("SR-02", "t", "pf_i")})[0]
    assert not und["detected"] and und["reported_undecided"] and und["layer"] == "VERIFICATION"


def test_pipeline_findings_become_judgeable_findings_with_their_verdict_class():
    c, i, r = F("a.py", 1, "CONFIRMED", "c"), F("a.py", 2, "INCONCLUSIVE", "i"), F("a.py", 3, "REFUTED", "r")
    d = F("k.py", 1, "DIRECT_REPORT", "d", "gitleaks", "secret")
    analyses = {c.id: FindingAnalysis(c.id, hypothesis={"vulnerability_type": "SQL injection", "root_cause": "concatenation", "attack_path": ["a", "b"]},
                                      evidence=[{"file": "a.py", "start_line": 1, "end_line": 2, "reason": "x"}], verifier_reasoning="traced")}
    out = TB.to_agent_findings([c, i, r, d], analyses)
    assert [x.verdict for x in out] == [CONFIRMED, LIKELY, CONFIRMED] and len(out) == 3                      # the refuted one is not offered
    assert "SQL injection" in out[0].title and "concatenation" in out[0].description and out[0].id == "pf_" + c.id
    assert out[1].evidence[0].file == "a.py"                                                                 # falls back to the scanner location


def test_the_report_lists_every_reference_with_its_layer_and_candidates():
    rows = run([REF, DIR_REF], [F("challenges/a/app2.py", 44, state="REFUTED")])
    text = TB.format_report("promptme", rows, {"models": {"hypothesis": "luna"}}, None)
    assert "detected: 0/2" in text and "SR-02" in text and "VERIFICATION" in text and "SR-06" in text and "SCANNER" in text
    assert "misses by layer:" in text and "semgrep r challenges/a/app2.py:44-44" in text


# ---------------------------------------------------------------------------
# relevance: a nearby finding about a DIFFERENT issue is not progress (this mislabelled SR-07 in the first PromptMe diagnosis)
# ---------------------------------------------------------------------------

def test_a_nearby_finding_about_a_different_defect_is_a_scanner_miss_not_a_verification_miss():
    csrf = F("challenges/a/app2.py", 44, state="REFUTED", rule="django-no-csrf-token", cat="authentication")
    rows = TB.diagnose([REF], [csrf], {}, {}, {}, 1, relevance={"SR-02": None})
    assert rows[0]["layer"] == "SCANNER" and "none describes the reference defect" in rows[0]["explanation"]
    assert "django-no-csrf-token" in rows[0]["explanation"]
    asked_but_no = TB.diagnose([REF], [csrf], {}, {}, {}, 1, relevance={"SR-02": Match("SR-02", "t", None, votes=[{"pick": None, "reason": "different issue"}] * 3)})
    assert asked_but_no[0]["layer"] == "SCANNER" and asked_but_no[0]["votes_relevance"]


def test_a_nearby_finding_that_does_describe_the_defect_names_the_layer_it_died_in():
    f = F("challenges/a/app2.py", 44, state="REFUTED", rule="debug-enabled")
    rel = {"SR-02": Match("SR-02", "t", "pf_" + f.id)}
    row = TB.diagnose([REF], [f, F("challenges/a/app2.py", 45, state="CONFIRMED", rule="unrelated")], {}, {}, {}, 2, relevance=rel)[0]
    assert row["layer"] == "VERIFICATION" and "the finding about this defect" in row["explanation"]     # judged on the relevant one only
    confirmed = F("challenges/a/app2.py", 44, state="CONFIRMED", rule="debug-enabled")
    row2 = TB.diagnose([REF], [confirmed], {}, {}, {}, 1, relevance={"SR-02": Match("SR-02", "t", "pf_" + confirmed.id)})[0]
    assert row2["layer"] == "JUDGE"           # a confirmed finding on this defect exists but the strict judge did not credit it: inspect the votes


def test_without_a_relevance_judgement_the_old_attribution_still_applies():
    assert TB.diagnose([REF], [F("challenges/a/app2.py", 44, state="REFUTED")], {}, {}, {}, 1)[0]["layer"] == "VERIFICATION"


def test_candidates_for_the_judge_include_findings_in_every_state():
    from repomap.triage.schema import FindingAnalysis
    fs = [F("challenges/a/app2.py", 44, state="DROPPED", rule="a"), F("challenges/a/app2.py", 46, state="LOW_PRIORITY", rule="b"),
          F("elsewhere.py", 1, state="CONFIRMED", rule="c")]
    out = TB.candidate_findings(fs, {fs[0].id: FindingAnalysis(fs[0].id, hypothesis={"vulnerability_type": "debug mode", "root_cause": "debug=True"})}, REF)
    assert len(out) == 2 and all(c.verdict == CONFIRMED for c in out) and "debug mode" in out[0].title and out[0].id == "pf_" + fs[0].id
