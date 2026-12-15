"""The reference-recall scorer: matching by location and rule family, grouped findings, and what a Clef cutoff would cost."""
from evaluation.reference_recall import cutoff_recall, load_refs, outcome_for, resolve, score_findings, summarize
from repomap.triage.schema import Finding, FindingAnalysis

REFS = [{"finding_id": "SR-A", "title": "debug console", "severity": "high", "files": ["app/one.py", "app/two.py"], "lines": [[10, 12], [20, 22]], "hit_rules": ["flask-debug-enabled"]},
        {"finding_id": "SR-B", "title": "curl pipe", "severity": "medium", "files": ["Dockerfile"], "lines": [[3, 3]], "hit_rules": ["curl-pipe-shell"]},
        {"finding_id": "SR-C", "title": "history", "severity": "critical", "files": ["old.json"], "lines": [None], "hit_rules": ["secret-in-history"]}]


def finding(rule, file, line, state, scanner="repomap", category="configuration"):
    f = Finding(scanner, rule, rule, category, "high", "high", file, line, line, "m", repository="p")
    f.state = state
    return f


def analysis(f, p=None, **kw):
    a = FindingAnalysis(f.id)
    a.clef = {"p_exploitable": p} if p is not None else {}
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_a_reference_is_credited_only_for_an_on_topic_finding_near_its_location():
    debug = finding("flask-debug-enabled", "app/one.py", 11, "CONFIRMED")
    other = finding("flask-debug-enabled", "elsewhere.py", 11, "CONFIRMED")          # right rule, wrong place
    wrong_topic = finding("hardcoded-secret", "Dockerfile", 3, "CONFIRMED", category="secret")   # right place, a different issue
    rows = score_findings(REFS, [debug, other, wrong_topic], {f.id: analysis(f, 0.8) for f in (debug, other, wrong_topic)})
    by = {r["id"]: r for r in rows}
    assert by["SR-A"]["outcome"] == "SETTLED" and by["SR-B"]["outcome"] == "NOT_REPORTED" and by["SR-C"]["outcome"] == "NOT_REPORTED"


def test_every_outcome_is_distinct_and_a_dismissal_of_a_real_defect_is_a_false_negative():
    assert outcome_for(["CONFIRMED"]) == "SETTLED" and outcome_for(["DIRECT_REPORT", "REFUTED"]) == "SETTLED"
    assert outcome_for(["NEEDS_REVIEW", "REFUTED"]) == "HELD" and outcome_for(["UNVERIFIED"]) == "HELD" and outcome_for(["INCONCLUSIVE"]) == "HELD"
    assert outcome_for(["REFUTED", "REFUTED"]) == "WRONGLY_DISMISSED" and outcome_for(["DROPPED"]) == "FILTERED" and outcome_for([]) == "NOT_REPORTED"
    rows = [{"outcome": o} for o in ("SETTLED", "HELD", "WRONGLY_DISMISSED", "FILTERED", "NOT_REPORTED")]
    s = summarize(rows)
    assert s["false_negatives"] == 1 and s["reached_a_verdict_or_a_person"] == 2 and s["references"] == 5


def test_a_finding_grouped_into_another_is_judged_by_the_one_that_was_investigated():
    rep = finding("flask-debug-enabled", "app/zzz.py", 99, "CONFIRMED")                # the representative is on no reference line
    member = finding("flask-debug-enabled", "app/two.py", 21, "DROPPED")
    a_member = analysis(member)
    a_member.prefilter = {"grouped_into": rep.id}
    rows = score_findings(REFS, [rep, member], {rep.id: analysis(rep, 0.9), member.id: a_member})
    assert next(r for r in rows if r["id"] == "SR-A")["outcome"] == "SETTLED"
    assert resolve(member, {rep.id: rep, member.id: member}, {member.id: a_member}) is rep


def test_the_cutoff_report_names_the_references_a_threshold_would_have_lost_and_never_loses_a_deterministic_report():
    rows = [{"id": "SR-A", "outcome": "SETTLED", "clef_p_exploitable": 0.84}, {"id": "SR-B", "outcome": "SETTLED", "clef_p_exploitable": 0.24},
            {"id": "SR-C", "outcome": "SETTLED", "clef_p_exploitable": None}, {"id": "SR-D", "outcome": "NOT_REPORTED", "clef_p_exploitable": None}]
    out = {c["cutoff"]: c for c in cutoff_recall(rows, thresholds=(0.2, 0.5))}
    assert out[0.2]["references_kept"] == 3 and out[0.2]["lost"] == [] and out[0.5]["lost"] == ["SR-B"] and out[0.5]["of"] == 3 and out[0.5]["recall"] == 0.67


def test_the_benchmark_references_carry_their_rule_families(tmp_path):
    import json
    truth = tmp_path / "truth.json"
    truth.write_text(json.dumps({"findings": [
        {"benchmark": "demo-app", "finding_id": "R-1", "files": ["app.py"], "hit_rules": ["flask-debug-enabled"]},
        {"benchmark": "demo-app", "finding_id": "R-2", "files": ["db.py"]},
        {"benchmark": "other", "finding_id": "R-3", "files": ["x.py"]}]}), "utf-8")
    refs = load_refs("demo-app", truth)
    assert [r["finding_id"] for r in refs] == ["R-1", "R-2"]
    assert refs[0]["hit_rules"] == ["flask-debug-enabled"] and refs[1]["hit_rules"] == []
