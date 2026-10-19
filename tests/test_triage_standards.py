"""Every reported issue carries: exact file and line, severity, confidence, CWE + OWASP and a fix."""
from __future__ import annotations

import json

from repomap.triage.report import render
from repomap.triage.schema import Finding
from repomap.triage.standards import REMEDIATION_BY_CATEGORY, confidence, remediation_for, standards


def f(**kw):
    base = dict(scanner="semgrep", rule_id="r", title="t", category="other", severity="high", confidence="high", file="a.py", line_start=3, line_end=3, message="m")
    base.update(kw)
    return Finding(**base)


def test_a_scanner_reported_cwe_and_owasp_win_over_the_default():
    s = standards(f(category="xss", metadata={"cwe": ["CWE-89: SQL Injection"], "owasp": ["A03:2021 - Injection"]}))
    assert s["cwe"] == "CWE-89" and s["cwe_source"] == "scanner" and s["owasp"].startswith("A03:2021")


def test_a_missing_cwe_falls_back_to_the_rule_then_the_category_and_says_so():
    assert standards(f(rule_id="flask-debug-true", category="configuration"))["cwe"] == "CWE-489"
    s = standards(f(category="path-traversal"))
    assert s["cwe"] == "CWE-22" and s["cwe_source"] == "default" and s["owasp"].startswith("A01")


def test_owasp_is_derived_from_the_cwe_when_the_scanner_gave_none():
    s = standards(f(category="other", cwe="CWE-918"))
    assert s["owasp"].startswith("A10") and s["owasp_source"] == "cwe"


def test_every_category_resolves_to_a_cwe_an_owasp_category_and_a_fix():
    from repomap.triage.schema import CATEGORIES
    for cat in CATEGORIES:
        s = standards(f(category=cat))
        assert s["owasp"].startswith("A") and ":2021-" in s["owasp"], cat
        assert remediation_for(cat), cat
        if cat != "other":
            assert s["cwe"].startswith("CWE-"), cat
    assert set(REMEDIATION_BY_CATEGORY) >= set(CATEGORIES)


def test_confidence_is_never_high_without_a_verdict_and_high_for_established_facts():
    assert confidence("UNVERIFIED", "unverified_lead", None, 0.95, False, False, "high")["label"] != "High"
    assert confidence("CONFIRMED", "direct_report", None, None, True, False)["label"] == "High"
    assert confidence("CONFIRMED", "confirmed", 0.9, 0.2, False, False)["label"] == "High"
    assert confidence("CONFIRMED", "confirmed", 0.55, None, False, False)["label"] == "Medium"
    nr = confidence("NEEDS_REVIEW", "needs_review", 0.99, None, False, False)
    assert nr["label"] in ("Medium", "Low") and nr["score"] <= 0.6 and "not cleared" in nr["basis"]


from tests.test_triage_report import row as _base


def _row(**kw):
    return _base(title="SQL built from input", file="app/db.py", line_start=42, line_end=44, location="app/db.py:42-44",
                 remediation="Use bound parameters.", cwe="CWE-89", cwe_all=["CWE-89"], cwe_source="scanner", owasp="A03:2021-Injection",
                 confidence={"label": "High", "score": 0.91, "basis": "verifier's confidence"}, **kw)


def test_the_html_md_and_sarif_reports_show_all_six_things_per_issue():
    meta = {"repository_name": "r", "run_id": "1"}
    row = _row()
    html = render("html", [row], {}, meta)
    md = render("md", [row], {}, meta)
    for text in (html, md):
        for needle in ("app/db.py", "42", "High", "0.91", "CWE-89", "A03:2021-Injection", "Use bound parameters."):
            assert needle in text, needle
    sarif = json.loads(render("sarif", [row], {}, meta))
    res = sarif["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 42 and res["level"] == "error"
    assert res["properties"]["cwe"] == ["CWE-89"] and res["properties"]["owasp"] == "A03:2021-Injection"
    assert res["properties"]["confidence"]["label"] == "High" and res["properties"]["remediation"]


def test_an_older_record_without_the_new_fields_still_renders_with_a_category_fix():
    old = _row()
    for k in ("cwe", "cwe_all", "cwe_source", "owasp", "confidence"):
        old.pop(k)
    old["remediation"] = ""
    html = render("html", [old], {}, {"repository_name": "r", "run_id": "1"})
    assert "bound parameters" in html


def test_a_rule_specific_fix_beats_the_category_text_and_only_for_the_rules_it_names():
    assert "helmet" in remediation_for("other", "repomap/missing-security-headers No CSP")
    assert "timeout" in remediation_for("dos", "bandit/B113 request without timeout")
    assert "debug" in remediation_for("configuration", "flask-debug-enabled").lower()
    assert remediation_for("deserialization", "insecure-deserialization") == REMEDIATION_BY_CATEGORY["deserialization"]       # "unsafe" is not "| safe"
    assert remediation_for("authentication", "session-timeout") == REMEDIATION_BY_CATEGORY["authentication"]
    assert remediation_for("xss", "") == REMEDIATION_BY_CATEGORY["xss"]


def test_a_hardcoded_secret_key_rule_gets_the_credential_fix_not_a_configuration_fix():
    assert remediation_for("configuration", "python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY") == REMEDIATION_BY_CATEGORY["secret"]
