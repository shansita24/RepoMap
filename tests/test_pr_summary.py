"""The pull-request comment (repomap/triage/pr_summary.py): one population, three separate properties per finding (severity,
PR attribution, verification), explicit status rules, and never a clean result while analysis is incomplete."""
from repomap.triage import pr_summary as P
from repomap.triage import report as R
from repomap.triage.pipeline import pr_outcomes
from repomap.triage.schema import Finding


def row(**over):
    base = {"id": "f1", "scanner": "repomap", "rule_id": "sqli", "title": "SQL injection", "category": "sql-injection", "severity": "high",
            "status": "CONFIRMED", "file": "app/db.py", "line_start": 12, "line_end": 12, "location": "app/db.py:12-12", "cwe": "CWE-89",
            "owasp": "A03:2021-Injection", "evidence": ["app/api.py:4 - source: request.args['q']", "app/db.py:12 - sink: execute"],
            "remediation": "Use bound parameters.", "failure": "", "pr_attribution": "new", "pr_reason": "not present at the merge base abc"}
    base.update(over)
    return base


CONTROL = {"endpoint": "POST /users/<id>/delete", "file": "app/routes.py", "line": 12, "title": "Authentication check removed from POST /users/<id>/delete",
           "severity": "high", "cwe": "CWE-306", "owasp": "A07:2021-Identification and Authentication Failures",
           "evidence": ["app/routes.py:15 - at the merge base: @login_required", "app/routes.py:12 - now: no authentication guard"],
           "reason": "at the merge base POST /users/<id>/delete was protected by `@login_required` (decorator); this pull request leaves it with "
                     "no authentication guard", "impact": "Callers who could not reach it before can now.", "remediation": "Restore the check."}


def metrics(**pb):
    base = {"merge_base": "abc1234567890", "unique": {"pre_existing_touched": 1, "pre_existing": 7}, "touched_list": [], "fixed_list": [],
            "superseded_list": [], "removed_controls": []}
    base.update(pb)
    return {"final": {"false_positives_refuted": 0}, "pr_baseline": base,
            "usage": {"runtime_seconds": 146, "total": {"hosted_tokens": 26069}}, "accounting": {"hosted": {"calls": 18}}}


def comment(rows, m, notes=None, banner=""):
    return R.pr_comment(rows, m, {"repository": "/work/proj", "run_id": "pr-check"}, notes=notes, banner=banner)


# -- one population, consistent counts ------------------------------------------------------------------------------------------------------

def test_severity_attribution_and_verification_breakdowns_describe_the_same_listed_findings():
    rows = [row(id="a", severity="critical"), row(id="b", severity="medium", status="UNVERIFIED", failure="budget_exhausted: run budget spent"),
            row(id="c", severity="medium", pr_attribution="worsened", pr_reason="made reachable")]
    m = P.build(rows, metrics(removed_controls=[CONTROL]))
    n = len(m["listed"])
    assert n == 4                                                                  # 3 findings + 1 removed control
    assert sum(m["severity"].values()) == n
    assert sum(m["attribution"].values()) == n
    assert len(m["confirmed"]) + len(m["unresolved"]) + sum(1 for r in m["listed"] if r["_ver"] == "unverified") == n


def test_detections_merged_unique_and_final_states_reconcile():
    def f(rule, line, state, tier, drop=""):
        x = Finding("semgrep", rule, rule, "sqli", "high", "high", "a.py", line, line, "m")
        x.state, x.drop_reason, x.metadata = state, drop, {"pr_tier": tier}
        return x
    fs = [f("r1", 3, "CONFIRMED", "new"), f("r1-dup", 3, "DROPPED", "new", "DUPLICATE"), f("r2", 9, "REFUTED", "new"),
          f("r3", 20, "UNVERIFIED", "worsened"), f("r4", 30, "DROPPED", "new", "FILTERED_TEST"), f("r5", 40, "LOW_PRIORITY", "new")]
    o = pr_outcomes(fs)
    assert o["detections"] == 6 and o["merged_duplicates"] == 1 and o["unique"] == 5
    assert o["unique"] == sum(sum(v.values()) for v in o["by_attribution"].values())
    text = comment([row(id="x"), row(id="y", status="UNVERIFIED", failure="budget_exhausted: spent", pr_attribution="worsened")],
                   {**metrics(), "pr_outcomes": o})
    assert ("From 6 scanner detection(s) attributed to this change: 1 merged as duplicates of the same issue, leaving 5 unique finding(s): "
            "2 still open, 1 refuted by the verifier (not listed), 2 filtered or deprioritised before review") in text


def test_a_finding_is_in_exactly_one_attribution_and_one_verification_state():
    m = P.build([row(id="a", pr_attribution="worsened")], metrics())
    r = m["listed"][0]
    assert (r["_attr"], r["_ver"]) == ("worsened", "confirmed")
    assert m["attribution"]["worsened"] == 1 and m["attribution"]["new"] == 0


# -- verification is the recorded verdict, never inferred from severity -----------------------------------------------------------------------

def test_high_severity_without_a_verdict_is_not_confirmed():
    m = P.build([row(severity="critical", status="UNVERIFIED", failure="no_model: --no-ai")], metrics())
    assert m["listed"][0]["_ver"] == "unverified" and m["confirmed"] == []


def test_quota_budget_and_model_failures_stay_unresolved_with_their_recorded_reason():
    reasons = ["budget_exhausted: the verifier model has no quota left (HTTP 429)", "verifier unavailable: connection refused",
               "the verifier failed 3 time(s) to produce a verdict: malformed JSON"]
    rows = [row(id=str(i), status="UNVERIFIED" if i < 2 else "INCONCLUSIVE", failure=r) for i, r in enumerate(reasons)]
    text = comment(rows, metrics())
    for r in reasons:
        assert r in text                                                                 # the recorded reason, verbatim
    assert "**Review status: Review incomplete**" in text
    assert "These are not cleared: none of them is treated as safe." in text


def test_an_unknown_reason_is_said_not_guessed():
    m = P.build([row(status="UNVERIFIED", failure="")], metrics())
    assert m["unresolved"][0]["_why_ver"] == "no verdict was obtained; the reason was not recorded"
    m2 = P.build([row(status="INCONCLUSIVE", failure="", verifier_reasoning="")], metrics())
    assert m2["unresolved"][0]["_why_ver"] == "the verifier could not decide"


def test_needs_review_is_unresolved_with_its_reason():
    m = P.build([row(status="NEEDS_REVIEW", needs_review_reason="the refutation cited a guard that is not on this path")], metrics())
    assert m["unresolved"][0]["_why_ver"] == "the refutation cited a guard that is not on this path"


# -- removed security controls ------------------------------------------------------------------------------------------------------------------

def test_a_removed_control_is_prominent_worsened_and_counted_once():
    text = comment([], metrics(removed_controls=[CONTROL]))
    assert "**Review status: Action required**" in text
    assert "#### Removed security controls (1)" in text
    assert "**POST /users/<id>/delete** at `app/routes.py:12`" in text and "`@login_required`" in text and "Classified as *worsened*" in text
    assert "**1 open finding(s)** (1 worsened)" in text
    m = P.build([row(id="dup", rule_id="security-control-removed", file="app/routes.py", line_start=12, pr_attribution="worsened")],
                metrics(removed_controls=[CONTROL]))
    assert len(m["listed"]) == 1 and m["controls"] == []                              # a row already reporting it: not counted twice


def test_the_verification_breakdown_covers_every_listed_finding_including_controls():
    text = comment([row()], metrics(removed_controls=[CONTROL]))
    assert "**2 open finding(s)** (1 new, 1 worsened) · verification: 1 confirmed, 1 unverified · severity: 2 high" in text


def test_verifier_evidence_records_show_location_and_reason():
    ev = [{"file": "app/api.py", "start_line": 26, "end_line": 27, "quote": "x", "reason": "user input concatenated into a shell command",
           "verified": True}]
    text = comment([row(evidence=ev)], metrics())
    assert "- Evidence: app/api.py:26-27: user input concatenated into a shell command (checked by the verifier)" in text


def test_a_removed_control_is_not_labelled_confirmed():
    m = P.build([], metrics(removed_controls=[CONTROL]))
    assert m["listed"][0]["_ver"] == "unverified" and "no model reviewed it" in m["listed"][0]["_why_ver"]


# -- pre-existing, fixed, inconclusive -----------------------------------------------------------------------------------------------------------

def test_pre_existing_findings_are_counted_and_marked_not_reviewed():
    text = comment([row()], metrics(touched_list=[{"title": "Old SQL injection", "file": "app/db.py", "line": 5, "reason": "edits `report`"}]))
    assert "1 pre-existing issue(s) in code this pull request edits and 7 elsewhere" in text
    assert "not re-investigated by AI in this review and are not necessarily safe or fixed" in text
    assert "<details><summary>1 pre-existing issue(s) in code this pull request edits (FYI)</summary>" in text


def test_fixed_and_superseded_are_reported_separately():
    text = comment([], metrics(fixed_list=[{"title": "Path traversal", "file": "app/files.py", "line": 8}],
                               superseded_list=[{"title": "No ownership check", "file": "app/routes.py", "line": 15, "by": "missing-authorization"}]))
    assert "- Resolved: `app/files.py:8` (line at the merge base) Path traversal" in text
    assert "- Not fixed, replaced by a worse finding: `app/routes.py:15` No ownership check is now `missing-authorization`" in text


def test_one_issue_reported_by_two_tools_is_one_issue():
    from repomap.triage.pipeline import pr_issue_key
    semgrep = {"rule_id": "formatted-sql-query|CWE-89", "file": "app/store.py", "line": 15}
    native = {"rule_id": "sqli|CWE-89", "file": "app/store.py", "line": 15}
    other_line = {"rule_id": "sqli|CWE-89", "file": "app/store.py", "line": 19}
    no_cwe = {"rule_id": "debug-enabled|", "file": "app/store.py", "line": 15}
    assert pr_issue_key(semgrep) == pr_issue_key(native)
    assert pr_issue_key(native) != pr_issue_key(other_line) and pr_issue_key(native) != pr_issue_key(no_cwe)


def test_a_scanner_finding_without_its_own_cwe_keys_by_the_derived_one():
    """The real records: Semgrep's formatted-sql-query has an empty cwe; RepoMap's sqli has CWE-89. Same issue, one key."""
    from repomap.triage.baseline import adapt
    from repomap.triage.pipeline import pr_issue_key
    sem = Finding("semgrep", "python.lang.security.audit.formatted-sql-query.formatted-sql-query", "formatted sql query", "sql-injection",
                  "medium", "medium", "app/store.py", 15, 15, "m")
    nat = Finding("repomap", "sqli", "SQL injection", "sql-injection", "high", "high", "app/store.py", 15, 15, "m", cwe="CWE-89")
    assert sem.cwe == ""
    assert pr_issue_key(adapt(sem)) == pr_issue_key(adapt(nat))


def test_no_fixed_finding_says_so():
    assert "None: no finding present at the merge base is gone after this change." in comment([], metrics())


# -- status rules: never clean while incomplete ---------------------------------------------------------------------------------------------------

def test_status_rules():
    assert P.build([], metrics())["status"] == "No new issues detected"
    assert P.build([row()], metrics())["status"] == "Action required"
    assert P.build([row(status="UNVERIFIED", failure="budget_exhausted: x")], metrics())["status"] == "Review incomplete"
    assert P.build([row(), row(id="u", status="UNVERIFIED", failure="x")], metrics())["status"] == "Action required · review incomplete"
    gap = ["INCONCLUSIVE: unresolved-call at app.py:9: http-parameter data reaches `x.y`, which RepoMap could not resolve"]
    assert P.build([], metrics(), notes=gap)["status"] == "Review incomplete"
    assert P.build([], metrics(), notes=["scanner bandit DID NOT RUN: not installed"])["status"] == "Review incomplete"
    assert P.build([], metrics(), notes=["PR BASELINE UNAVAILABLE: no merge base"])["status"] == "Review incomplete"
    assert P.build([row(status="UNVERIFIED", failure="no_model: --no-ai")], metrics())["status"] == "Review incomplete"


def test_a_clean_result_is_only_claimed_with_nothing_open_and_nothing_incomplete():
    text = comment([], metrics())
    assert "**Review status: No new issues detected**" in text and "Unresolved or incomplete analysis" not in text


# -- formatting ------------------------------------------------------------------------------------------------------------------------------

def test_every_listed_finding_shows_its_fields():
    text = comment([row()], metrics())
    for needle in ("| 1 | High | Confirmed | New | **SQL injection**<br>`sqli` | `app/db.py:12` | CWE-89 · A03:2021 |",
                   "- Why this pull request: not present at the merge base abc", "- Evidence: app/api.py:4 - source: request.args['q']",
                   "- Verification: Confirmed, a verifier checked the evidence in the repository", "- Fix: Use bound parameters.",
                   "**AI usage:** 26,069 hosted tokens, 18 model calls, 146 s."):
        assert needle in text, needle


def test_missing_optional_fields_do_not_break_the_layout():
    bare = {"id": "z", "scanner": "x", "rule_id": "r", "title": "a | b\nc", "severity": "low", "status": "CONFIRMED", "file": "f.py"}
    text = comment([bare], {})
    line = next(l for l in text.splitlines() if l.startswith("| 1 |"))
    assert line.replace("\\|", "").count("|") == 8                                       # 7 columns; the title's own "|" is escaped
    assert "a \\| b c" in line and "`f.py`" in line and "n/a" in line
    assert "Pre-existing findings and backlog" not in text                               # no merge-base comparison ran: no such section
