"""Rule families, fingerprints, deterministic deduplication with provenance, and the native/Checkov adapters.

Nothing here talks to a model or runs a scanner: the engines are exercised through canned output and tiny temporary repositories.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from repomap.triage import native as N
from repomap.triage import scanners as S
from repomap.triage.dedupe import SLACK, absorb, cluster_duplicates, family_of, primary_of
from repomap.triage.families import normalise_rule_id, rule_family
from repomap.triage.schema import Finding


def F(file="app.py", line=5, scanner="semgrep", rule="r1", cat="sql-injection", sev="high", conf="high", end=None, **meta):
    return Finding(scanner, rule, "t", cat, sev, conf, file, line, end or line, "msg", snippet="x = 1", metadata=meta)


# ---------------------------------------------------------------------------
# families and fingerprints
# ---------------------------------------------------------------------------

def test_the_same_defect_class_from_three_engines_shares_one_family():
    assert rule_family("semgrep", "python.flask.security.injection.tainted-sql-string", "") != "unknown"
    fams = {rule_family("bandit", "B201", "configuration"), rule_family("repomap", "flask-debug-enabled", ""),
            rule_family("semgrep", "python.flask.security.audit.debug-enabled.debug-enabled", "configuration")}
    assert fams == {"flask-debug-enabled"}


def test_an_unknown_rule_is_its_own_family_and_two_unknown_rules_never_collide():
    a = rule_family("semgrep", "vendor.pack.rule-alpha", "configuration")
    b = rule_family("semgrep", "vendor.pack.rule-beta", "configuration")
    assert a != b and a and b


def test_new_hygiene_and_access_control_rules_have_families():
    assert rule_family("repomap", "env-file-committed", "") == "committed-env-file"
    assert rule_family("repomap", "credential-file-committed", "") == "committed-credential-file"
    assert {rule_family("repomap", r, "") for r in ("idor-missing-ownership-check", "privileged-route-unguarded", "missing-authorization",
                                                      "sibling-route-missing-guard")} == {"missing-authorization"}


def test_rule_id_normalisation_strips_namespaces_and_case():
    assert normalise_rule_id("python.lang.security.audit.subprocess-shell-true") == "subprocess-shell-true"
    assert normalise_rule_id("B608") == "b608" and normalise_rule_id("CKV_K8S_20") == "ckv-k8s-20"


def test_fingerprint_is_stable_across_line_numbers_and_distinguishes_defects():
    a, b = F(line=5, rule="sqli", scanner="repomap"), F(line=6, rule="sqli", scanner="repomap")
    assert a.fingerprint == b.fingerprint and a.id != b.id
    assert F(rule="sqli", scanner="repomap").fingerprint != F(rule="command-injection", scanner="repomap", cat="command-injection").fingerprint
    assert F(file="a.py").fingerprint != F(file="b.py").fingerprint


def test_finding_round_trips_with_every_canonical_field():
    f = F(rule="sqli", scanner="repomap")
    f.cwe, f.owasp, f.column, f.evidence, f.drop_reason, f.confidence_score = "CWE-89", "A03", 7, ["app.py:5 — x"], "DUPLICATE", 0.8
    g = Finding.from_dict(f.as_dict())
    assert (g.cwe, g.owasp, g.column, g.evidence, g.drop_reason, g.confidence_score, g.fingerprint, g.engines) == \
        ("CWE-89", "A03", 7, ["app.py:5 — x"], "DUPLICATE", 0.8, f.fingerprint, ["repomap"])


# ---------------------------------------------------------------------------
# deterministic duplicate clusters
# ---------------------------------------------------------------------------

def test_same_family_same_file_overlapping_lines_is_one_cluster():
    a, b = F(line=5, scanner="semgrep", rule="sqli"), F(line=5 + SLACK, scanner="bandit", rule="B608")
    assert [len(g) for g in cluster_duplicates([a, b])] == [2]


def test_same_file_and_line_but_different_families_stay_apart():
    debug, bind = F(line=1, scanner="bandit", rule="B201", cat="configuration"), F(line=1, scanner="bandit", rule="B104", cat="configuration")
    assert sorted(len(g) for g in cluster_duplicates([debug, bind])) == [1, 1]


def test_same_family_far_apart_or_in_another_file_or_another_history_status_stays_apart():
    base = F(line=5, scanner="repomap", rule="sqli")
    assert len(cluster_duplicates([base, F(line=50, scanner="repomap", rule="sqli")])) == 2
    assert len(cluster_duplicates([base, F(file="other.py", line=5, scanner="repomap", rule="sqli")])) == 2
    hist = F(line=5, scanner="repomap", rule="sqli", history=True, commit="abc")
    assert len(cluster_duplicates([base, hist])) == 2


def test_clusters_are_independent_of_input_order():
    fs = [F(line=n, scanner=s, rule="sqli") for n, s in ((9, "bandit"), (5, "semgrep"), (6, "repomap"))]
    one = sorted(sorted(f.id for f in g) for g in cluster_duplicates(fs))
    two = sorted(sorted(f.id for f in g) for g in cluster_duplicates(list(reversed(fs))))
    assert one == two


def test_primary_is_the_highest_severity_then_the_richest_engine():
    low = F(line=5, scanner="semgrep", rule="sqli", sev="medium")
    high = F(line=5, scanner="bandit", rule="B608", sev="high")
    assert primary_of([low, high]) is high
    same_a, same_b = F(line=5, scanner="bandit", rule="B608"), F(line=5, scanner="repomap", rule="sqli")
    assert primary_of([same_a, same_b]) is same_b


def test_absorb_keeps_every_report_as_provenance_and_fills_gaps_without_overwriting():
    primary = F(line=5, scanner="repomap", rule="sqli")
    other = F(line=6, scanner="semgrep", rule="python.lang.tainted-sql-string", sev="medium")
    other.cwe, other.owasp, other.evidence = "CWE-89", "A03:2021", ["app.py:6 — tainted"]
    absorb(primary, other)
    assert primary.engines == ["repomap", "semgrep"] and primary.cwe == "CWE-89" and primary.owasp == "A03:2021"
    assert primary.provenance[0]["scanner"] == "semgrep" and primary.provenance[0]["line"] == 6 and primary.provenance[0]["id"] == other.id
    primary.cwe = "CWE-1"
    third = F(line=5, scanner="bandit", rule="B608")
    third.cwe = "CWE-2"
    absorb(primary, third)
    assert primary.cwe == "CWE-1" and [p["scanner"] for p in primary.provenance] == ["semgrep", "bandit"]
    assert family_of(primary) == family_of(other)


# ---------------------------------------------------------------------------
# the native engine and Checkov as sources of canonical findings
# ---------------------------------------------------------------------------

NATIVE = {"rule_id": "sqli", "title": "SQL injection", "severity": "high", "confidence": 0.9, "cwe": "CWE-89", "owasp": "A03:2021-Injection",
          "file": "app.py", "line": 3, "message": "tainted", "evidence": ["app.py:3 — flow"], "impact": "bad", "remediation": "fix",
          "source": "http-parameter", "sink": "sql-execution", "status": "reported", "id": "find_1", "engines": ["repomap"], "category": None}


@pytest.fixture()
def repo(tmp_path):
    (tmp_path / "app.py").write_text("a = 1\nb = 2\nq = 'select ' + a\n", encoding="utf-8")
    return tmp_path


def test_conversion_is_lossless_for_the_fields_the_pipeline_uses(repo):
    f = N.convert(NATIVE, repo)
    assert (f.scanner, f.rule_id, f.file, f.line_start, f.cwe, f.owasp, f.severity, f.confidence) == \
        ("repomap", "sqli", "app.py", 3, "CWE-89", "A03:2021-Injection", "high", "high")
    assert f.category == "sql-injection" and f.confidence_score == 0.9 and f.evidence == ["app.py:3 — flow"] and f.snippet.strip() == "q = 'select ' + a"
    assert f.metadata["sink"] == "sql-execution" and f.metadata["impact"] == "bad" and f.metadata["native_id"] == "find_1"


def test_native_findings_count_suppressed_ones_instead_of_dropping_them_silently(repo):
    model = {"security": {"findings": [NATIVE, {**NATIVE, "id": "find_2", "line": 1, "status": "suppressed"}], "versions": {"rules": 24, "taint": 3},
                          "summary": {"files_analyzed": 1}}}
    out, diag = N.native_findings(model, repo)
    assert len(out) == 1 and diag.status == "ok" and diag.findings_raw == 2 and diag.findings_normalized == 1
    assert any("suppressed" in n for n in diag.notes)


def test_native_findings_report_a_model_without_a_security_section_as_a_failure(repo):
    out, diag = N.native_findings({}, repo)
    assert out == [] and diag.status == "failed" and "security=True" in diag.error


def test_history_request_and_hygiene_errors_are_surfaced_in_the_diagnostic(repo):
    model = {"security": {"findings": [], "history": {"requested": True, "error": "shallow clone"}, "hygiene": {"error": "not a git repository"}}}
    _, diag = N.native_findings(model, repo)
    assert diag.mode == "native-engine+git-history"
    assert any("shallow clone" in n for n in diag.notes) and any("not a git repository" in n for n in diag.notes)


def test_checkov_adapter_reports_not_installed_and_failed_distinctly(repo, monkeypatch):
    from repomap.external import checkov as C
    from repomap.external.base import ScanDiagnostic

    class Missing:
        def run(self, repo, timeout=300):
            return [], ScanDiagnostic(engine="checkov", binary="checkov", available=False, ran=False, error="checkov is not installed")

    monkeypatch.setattr(C, "CheckovScanner", Missing)
    out, diag = N.checkov_findings(repo)
    assert out == [] and diag.status == "not_installed"

    class Broken:
        def run(self, repo, timeout=300):
            return [], ScanDiagnostic(engine="checkov", binary="checkov", available=True, ran=False, error="exit 2: boom")

    monkeypatch.setattr(C, "CheckovScanner", Broken)
    out, diag = N.checkov_findings(repo)
    assert out == [] and diag.status == "failed" and "boom" in diag.error


# ---------------------------------------------------------------------------
# Gitleaks: working tree versus history
# ---------------------------------------------------------------------------

def test_gitleaks_uses_dir_mode_by_default_and_git_mode_for_history_and_always_redacts(tmp_path):
    wt = S.gitleaks_command(tmp_path, tmp_path / "r.json")
    hist = S.gitleaks_command(tmp_path, tmp_path / "r.json", history=True)
    assert wt[1] == "dir" and hist[1] == "git"
    assert "--redact=100" in wt and "--redact=100" in hist
