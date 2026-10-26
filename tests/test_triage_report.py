"""Phase H: Jinja2 reporting renders verified JSON and decides nothing."""
import json
import re
from pathlib import Path

import pytest

from repomap.triage import report as R

META = {"run_id": "r1", "repository": "/work/proj", "config_fingerprint": "abc",
        "models": {"prefilter": "ollama:qwen2.5:7b", "confidence": "clef:clef-flash-9b", "hypothesis": "openai:gpt-5.6-luna",
                   "verification": "openai:gpt-5.6-sol"}}
METRICS = {"final": {"confirmed_vulnerabilities": 1, "direct_reports": 1, "inconclusive": 1, "false_positives_refuted": 3,
                     "low_priority_logged": 2}}


def row(**kw):
    d = {"id": "fnd_1", "status": "CONFIRMED", "scanner": "bandit", "rule_id": "B608", "title": "sql", "category": "sql-injection",
         "severity": "high", "file": "app/repo.py", "line_start": 6, "line_end": 6, "location": "app/repo.py:6-6", "function": "query",
         "message": "possible SQL injection", "snippet": "conn.execute(q)", "also_reported_by": [{"scanner": "semgrep", "rule_id": "sqli"}],
         "vulnerability_type": "SQL injection", "root_cause": "string formatting into a query", "attack_path": ["search", "query", "execute"],
         "evidence": [{"file": "app/repo.py", "start_line": 6, "end_line": 6, "reason": "formats input"}],
         "counter_evidence": [{"file": "app/repo.py", "start_line": 4, "end_line": 4, "reason": "no guard found"}],
         "exploitable": True, "exploitability_confidence": 0.91, "reasoning": "r", "verification_status": "confirmed",
         "verifier_reasoning": "traced the flow end to end", "missing_information": [], "remediation": "use a parameterised query",
         "rounds": 2, "failure": "",
         "routing": {"prefilter_model": "qwen", "confidence_model": "clef", "hypothesis_model": "luna", "verification_model": "sol",
                     "fallback_used": False, "hypothesis_route": "luna", "escalated": False}}
    d.update(kw)
    return d


FINDINGS = [row(), row(id="fnd_2", status="DIRECT_REPORT", scanner="gitleaks", rule_id="generic-api-key", title="key", category="secret",
                       severity="high", vulnerability_type=None, root_cause=None, attack_path=[], evidence=[], counter_evidence=[],
                       verification_status="direct_report", rounds=0, snippet="KEY = [REDACTED_SECRET]", also_reported_by=[]),
            row(id="fnd_3", status="INCONCLUSIVE", severity="low", verification_status="inconclusive", rounds=3,
                missing_information=["is term attacker-controlled?"], failure="")]


def render(fmt, findings=FINDINGS, **kw):
    return R.render(fmt, findings, METRICS, META, **kw)


def test_markdown_shows_every_verified_field():
    md = render("md")
    for needle in ("# RepoMap SAST report: proj", "1 confirmed · 1 direct · 3 refuted (not listed) · 2 low priority",
                   "app/repo.py:6-6", "bandit `B608`", "also semgrep `sqli`", "SQL injection", "string formatting into a query",
                   "search → query → execute", "traced the flow end to end", "after 2 rounds", "Clef P(exploitable) 0.91",
                   "use a parameterised query", "is term attacker-controlled?", "Counter-evidence considered", "no guard found",
                   "hypothesis luna", "verification sol", "ollama:qwen2.5:7b", "[REDACTED_SECRET]"):
        assert needle in md, needle


def test_html_is_escaped_so_repository_text_cannot_inject_markup():
    evil = row(title="<script>alert(1)</script>", message="<img src=x onerror=alert(1)>", snippet="</pre><script>x()</script>",
               root_cause="a & b < c", function="f<script>")
    html = render("html", [evil])
    assert "<script>" not in html and "<img src=x" not in html and "&lt;script&gt;" in html and "a &amp; b &lt; c" in html


def test_markdown_is_not_html_escaped():
    md = render("md", [row(root_cause="it's a & b -> c")])
    assert "it's a & b -> c" in md and "&amp;" not in md and "&#39;" not in md


def test_sarif_is_valid_json_with_locations_levels_and_properties():
    doc = json.loads(render("sarif"))
    assert doc["version"] == "2.1.0"
    res = doc["runs"][0]["results"]
    assert [r["level"] for r in res] == ["error", "error", "note"]
    r0 = res[0]
    assert r0["ruleId"] == "bandit/B608" and r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/repo.py"
    assert r0["locations"][0]["physicalLocation"]["region"]["startLine"] == 6
    assert r0["properties"]["verificationStatus"] == "confirmed" and r0["properties"]["routing"]["hypothesis_model"] == "luna"
    assert {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]} == {"bandit/B608", "gitleaks/generic-api-key"}


def test_sarif_survives_quotes_newlines_and_unicode_in_findings():
    nasty = row(title='say "hi"\nnow', root_cause="line1\nline2 • \\ end", message="m")
    doc = json.loads(render("sarif", [nasty]))
    assert "say \"hi\"\nnow" in doc["runs"][0]["results"][0]["message"]["text"]


def test_json_output_is_the_verified_data_plus_run_metadata():
    doc = json.loads(render("json", notes=["scanner semgrep: not installed"]))
    assert doc["findings"][0]["id"] == "fnd_1" and doc["run"]["run_id"] == "r1" and doc["metrics"]["final"]["direct_reports"] == 1
    assert doc["notes"] == ["scanner semgrep: not installed"]


def test_an_empty_run_says_so_in_every_format():
    assert "No finding survived verification" in render("md", [])
    assert "No finding survived verification" in render("html", [])
    assert json.loads(render("sarif", []))["runs"][0]["results"] == []


def test_the_fallback_model_is_called_out_in_the_report():
    f = row(routing={**row()["routing"], "fallback_used": True, "hypothesis_route": "qwen-fallback", "hypothesis_model": "qwen"})
    assert "fallback model used" in render("md", [f]) and "fallback model used" in render("html", [f])


def test_a_secret_that_slipped_into_the_data_is_still_redacted_in_the_rendered_report():
    leak = row(snippet="API_KEY = 'sk-live-9fA2kQ7zLm4Xv8Rt1Bc6'")
    for fmt in ("md", "html"):
        assert "9fA2kQ7zLm4Xv8Rt1Bc6" not in render(fmt, [leak])


def test_unknown_format_is_an_error():
    with pytest.raises(ValueError, match="unknown report format"):
        render("pdf")


def test_templates_only_display_they_make_no_security_decisions():
    """A template may format and loop; it must not branch on a verdict, a severity or a status to decide what is shown."""
    forbidden = re.compile(r"\{%-?\s*(if|elif)\b[^%]*\b(severity|status|verification_status|exploitable|category)\b\s*(==|!=|in|>=|<=|>|<)")
    for t in R.TEMPLATES.glob("*.j2"):
        text = t.read_text("utf-8")
        assert not forbidden.search(text), f"{t.name} branches on a security field"
    # and every field a template reads comes from the verified JSON or the run metadata
    allowed_roots = {"f", "meta", "models", "summary", "findings", "notes", "rules", "r", "e", "p", "m", "n", "loop", "purpose", "removed_before_models", "by_design", "unverified", "l", "x", "c"}
    for t in R.TEMPLATES.glob("*.j2"):
        used = set(re.findall(r"\b([A-Za-z_]\w*)\.[A-Za-z_]\w*", re.sub(r"'[^']*'|\"[^\"]*\"", "", t.read_text("utf-8"))))
        assert used <= allowed_roots | {"loop", "e", "p"}, (t.name, used - allowed_roots)


def test_write_reports_writes_each_requested_format(tmp_path):
    files = R.write_reports(tmp_path / "out", FINDINGS, METRICS, META, formats=("md", "sarif", "json", "html"))
    assert sorted(p.name for p in files) == ["triage-report.html", "triage-report.json", "triage-report.md", "triage-report.sarif"]
    assert all(p.stat().st_size > 100 for p in files)


# ---------------------------------------------------------------------------
# the permanent format
# ---------------------------------------------------------------------------

def test_the_html_report_has_a_fixed_formal_structure_and_no_run_details_section():
    html = render("html")
    for heading in ("<h2>Summary</h2>", "<h2>Overview (", "<h2>Findings</h2>"):
        assert heading in html, heading
    assert "About this run" not in html and "Models:" not in html
    assert html.index("<h2>Summary</h2>") < html.index("<h2>Overview (") < html.index("<h2>Findings</h2>")


def test_the_html_report_uses_no_colour():
    css = (R.TEMPLATES / "report.html.j2").read_text("utf-8").split("</style>")[0]
    for hexa in re.findall(r"#([0-9a-fA-F]{3,6})\b", css):
        h = hexa if len(hexa) == 6 else "".join(c * 2 for c in hexa)
        assert h[0:2] == h[2:4] == h[4:6], f"#{hexa} is a colour; the report is monochrome"
    assert not re.search(r"\b(rgb|hsl)a?\(", css)


def test_the_condensed_summary_is_a_short_table_of_numbers_in_plain_words():
    many = [row(id=f"fnd_{i}", title=f"finding {i}", severity=("critical" if i < 2 else "medium")) for i in range(10)]
    metrics = {**METRICS, "usage": {"total": {"hosted_tokens": 12345, "model_calls": 99}, "runtime_seconds": 61.4, "ai_candidates": 7},
               "accounting": {"hosted": {"calls": 8}}, "funnel": [{"stage": "scanner output (raw)", "remaining": 120}, {"stage": "after scope (changed files / --only)", "remaining": 16, "removed": 104}]}
    s = R.render("summary", many, metrics, META)
    assert s.startswith("### RepoMap security review") and len(s.strip().splitlines()) <= 22
    for needle in ("| Confirmed vulnerabilities | 1 |", "| Reported without AI (git history, known-vulnerable dependency) | 1 |", "| Refuted (not listed) | 3 |", "run `r1`",
                   "**By severity:** 2 critical, 0 high, 8 medium, 0 low", "the scan produced 120 findings; 16 are in the changed files and 7 went to AI review.",
                   "12,345 tokens, 8 model calls, 61 seconds.", "**Highest finding:** Critical: finding 0"):
        assert needle in s, needle
    assert "<" not in s and "No finding survived verification" in render("summary", [])
    assert s.rstrip().endswith("in the same folder as this summary.") and "`triage-report.html`" in s and "`triage-report.json`" in s     # the saved file names the report too
    one = R.render("summary", [row(unverified=True)], METRICS, META)
    assert "1 finding has no verdict yet" in one and "It is not cleared" in one


def test_every_run_writes_the_same_report_and_the_summary_file(tmp_path):
    files = R.write_reports(tmp_path / "out", FINDINGS, METRICS, META)
    assert sorted(p.name for p in files) == ["pr-comment.md", "triage-report.html", "triage-report.json", "triage-report.md", "triage-report.sarif", "triage-summary.md"]


def test_the_pr_comment_lists_findings_with_location_severity_confidence_standard_and_fix():
    std = dict(cwe="CWE-89", cwe_all=["CWE-89"], owasp="A03:2021-Injection", confidence={"label": "High", "score": 0.91, "basis": "verifier"})
    c = R.pr_comment([row(**std)], METRICS, META)
    assert c.startswith("<!-- repomap-review -->")
    for needle in ("| # | Severity | Verification | PR | Finding | Location | CWE · OWASP |", "`app/repo.py:6`", "CWE-89 · A03:2021",
                   "use a parameterised query"):
        assert needle in c, needle
    assert "**Full report:**" not in c


def test_the_pr_comment_is_capped_at_ten_rows_and_under_githubs_limit():
    many = [row(id=f"f{i}", file=f"a{i}.py", line_start=i + 1, line_end=i + 1, location=f"a{i}.py:{i + 1}-{i + 1}", title="t" * 400, remediation="x" * 5000)
            for i in range(40)]
    c = R.pr_comment(many, METRICS, META)
    from repomap.triage.pr_summary import LIST_CAP
    assert sum(1 for l in c.splitlines() if l.startswith("| ") and "| High |" in l) == LIST_CAP == 15
    assert "more in the full report" in c and len(c) < R.COMMENT_LIMIT + 100


def test_the_pr_comment_escapes_table_breaking_text_and_redacts_secrets():
    c = R.pr_comment([row(title="a | b", remediation="line1\nline2 | AKIAIOSFODNN7EXAMPLE")], METRICS, META)
    assert "a \\| b" in c and "\n| line" not in c and "AKIAIOSFODNN7EXAMPLE" not in c
