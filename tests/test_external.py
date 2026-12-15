"""External scanner ingestion: normalization, dedup, graceful degradation.

Mapping-logic tests use canned engine output (no subprocess). End-to-end tests
run the real binary and are skipped when it isn't on PATH — bandit and semgrep
are pip-installable so they typically run in CI; gitleaks is a separate Go
binary and is expected to be skipped on most machines.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from repomap.external import dedup
from repomap.external.bandit import BanditScanner, _python_files
from repomap.external.bandit import _to_finding as bandit_finding
from repomap.external.base import ExternalScanner, ScanDiagnostic, rel
from repomap.external.checkov import CheckovScanner
from repomap.external.checkov import _to_finding as checkov_finding
from repomap.external.gitleaks import _default_allowlist_config
from repomap.external.gitleaks import _to_finding as gitleaks_finding
from repomap.external.normalize import confidence_of, make_finding, severity_of
from repomap.external.runner import resolve_engines, run_external
from repomap.external.semgrep import _to_finding as semgrep_finding

REPO = Path("D:/x") if Path("D:/").exists() else Path("/x")


# -- normalize.py --------------------------------------------------------

def test_confidence_and_severity_words():
    assert confidence_of("HIGH") > confidence_of("LOW")
    assert confidence_of(None, default=0.4) == 0.4
    assert severity_of("ERROR") == "high"
    assert severity_of("warning") == "medium"
    assert severity_of("bogus", default="low") == "low"


def test_make_finding_namespaces_rule_id():
    f = make_finding(engine="acme", rule_id="R1", category="sqli", title="t",
                     severity="high", confidence=0.5, file="a.py", line=3,
                     language="python", message="m")
    assert f.rule_id == "acme:R1"
    assert f.engines == ["acme"]
    assert f.category == "sqli"
    assert f.id           # finalize() ran


# -- per-engine mapping (canned data, no subprocess) --------------------

def test_bandit_mapping():
    f = bandit_finding(REPO, {
        "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
        "filename": str(REPO / "app.py"), "line_number": 4,
        "issue_severity": "HIGH", "issue_confidence": "HIGH",
        "issue_text": "subprocess call with shell=True identified.",
        "issue_cwe": {"id": 78}, "more_info": "https://bandit.readthedocs.io/x",
    })
    assert f.rule_id == "bandit:B602"
    assert f.category == "command-injection"
    assert f.severity == "high" and f.cwe == "CWE-78"
    assert f.file == "app.py" and f.line == 4
    assert f.engines == ["bandit"]


def test_bandit_unmapped_test_id_falls_back_to_other():
    f = bandit_finding(REPO, {
        "test_id": "B999", "test_name": "made_up", "filename": "x.py",
        "line_number": 1, "issue_severity": "LOW", "issue_confidence": "LOW",
        "issue_text": "n/a",
    })
    assert f.category == "other" and f.cwe is None


# -- bandit scoping (regression: `bandit -r <repo>` recurses into a
# committed-but-gitignored venv/node_modules and times out without reporting
# anything real; bandit must only ever see RepoMap's own discovered files) --

def test_python_files_excludes_vendor_dirs(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    vendored = tmp_path / "env" / "site-packages"
    vendored.mkdir(parents=True)
    (vendored / "pkg.py").write_text("import os\nos.system('rm -rf /')\n")

    files = _python_files(tmp_path)
    names = {Path(f).relative_to(tmp_path).as_posix() for f in files}
    assert names == {"app.py"}


def test_bandit_invoke_chunks_and_merges_across_calls(monkeypatch, tmp_path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("import subprocess\n"
                                           "subprocess.call('x', shell=True)\n")
    monkeypatch.setattr("repomap.external.bandit._CHUNK", 2)   # force 3 chunks

    import json as _json
    import subprocess as _subprocess
    from types import SimpleNamespace
    real_run = _subprocess.run
    calls = []

    def fake_run(cmd, **kw):
        if cmd[0] != "bandit":            # let discover_files' `git ls-files` through untouched
            return real_run(cmd, **kw)
        calls.append(cmd)
        targets = [c for c in cmd if c.endswith(".py")]
        results = [{"test_id": "B602", "test_name": "x", "filename": t,
                    "line_number": 2, "issue_severity": "HIGH",
                    "issue_confidence": "HIGH", "issue_text": "t"} for t in targets]
        return SimpleNamespace(stdout=_json.dumps({"results": results}),
                               stderr="", returncode=1)

    monkeypatch.setattr("repomap.external.bandit.subprocess.run", fake_run)
    findings, diag = BanditScanner().run(tmp_path)
    assert len(calls) == 3                    # 5 files / chunk size 2 -> 3 calls
    assert len(findings) == 5 and diag.ran and diag.error is None


@pytest.mark.skipif(not shutil.which("bandit"), reason="bandit not installed")
def test_bandit_end_to_end_ignores_vendor_dir(tmp_path):
    (tmp_path / "app.py").write_text("import subprocess\n"
                                     "subprocess.call('x', shell=True)\n")
    vendored = tmp_path / "venv" / "lib"
    vendored.mkdir(parents=True)
    (vendored / "bad.py").write_text("import subprocess\n"
                                     "subprocess.call('y', shell=True)\n")
    findings, diags = run_external(tmp_path, "bandit")
    files_hit = {f.file for f in findings}
    assert "app.py" in files_hit
    assert not any("venv" in f for f in files_hit)


# -- gitleaks default allowlist (best-effort, untestable end-to-end without
# gitleaks installed — verified as generated TOML content instead) ---------

def test_gitleaks_default_allowlist_extends_builtin_rules():
    cfg = _default_allowlist_config()
    assert "[extend]" in cfg and "useDefault = true" in cfg
    assert "[allowlist]" in cfg
    for name in ("node_modules", "venv", "__pycache__", "vendor"):
        assert name in cfg


def test_semgrep_mapping(tmp_path):
    (tmp_path / "app.py").write_text("x = eval(y)\n")
    f = semgrep_finding(tmp_path, {
        "check_id": "local.rules.python-eval-exec",
        "path": str(tmp_path / "app.py"),
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {"message": "eval detected", "severity": "ERROR",
                  "metadata": {"category": "code-injection", "confidence": "HIGH",
                              "cwe": ["CWE-94: x"], "owasp": ["A03:2021 - Injection"]}},
    })
    assert f.rule_id == "semgrep:python-eval-exec"
    assert f.category == "code-injection" and f.severity == "high"
    assert f.cwe == "CWE-94: x" and f.owasp == "A03:2021 - Injection"
    assert "eval(y)" in f.evidence[0]           # read from disk, not the redacted `lines` field


def test_gitleaks_mapping_redacts_secret():
    f = gitleaks_finding(REPO, {
        "File": str(REPO / "config.py"), "StartLine": 9, "RuleID": "generic-api-key",
        "Description": "Generic API Key", "Entropy": 4.8,
        "Secret": "sk_live_THIS_MUST_NEVER_APPEAR", "Match": "sk_live_THIS_MUST_NEVER_APPEAR",
    })
    assert f.rule_id == "gitleaks:generic-api-key"
    assert f.category == "hardcoded-secret" and f.cwe == "CWE-798"
    blob = f.message + " ".join(f.evidence) + f.reasoning
    assert "sk_live_THIS_MUST_NEVER_APPEAR" not in blob


# -- dedup.py -------------------------------------------------------------

def _native(rule_id="command-injection", file="a.py", line=10, conf=0.6, sev="high"):
    from repomap.model import Finding
    return Finding(rule_id=rule_id, title="t", severity=sev, confidence=conf,
                   cwe="CWE-78", owasp=None, file=file, line=line, language="python",
                   message="m", sink="command-execution").finalize()


def _ext(engine="bandit", category="command-injection", file="a.py", line=11, conf=0.55):
    return make_finding(engine=engine, rule_id="B602", category=category, title="t",
                        severity="high", confidence=conf, file=file, line=line,
                        language="python", message="m")


def test_dedup_merges_native_and_external_when_close():
    native = [_native(line=10)]
    merged = dedup.merge(native, [_ext(line=11)])
    assert len(merged) == 1
    m = merged[0]
    assert set(m.engines) == {"repomap", "bandit"}
    assert m.confidence > 0.6                    # corroboration bump
    assert m.confidence <= dedup._CAP
    assert m.id == native[0].id                   # native stays primary


def test_dedup_keeps_separate_when_far_apart():
    native = [_native(line=10)]
    merged = dedup.merge(native, [_ext(line=50)])
    assert len(merged) == 2
    assert {f.rule_id for f in merged} == {"command-injection", "bandit:B602"}


def test_dedup_keeps_separate_when_different_category():
    native = [_native(rule_id="sqli", line=10)]
    merged = dedup.merge(native, [_ext(category="command-injection", line=10)])
    assert len(merged) == 2


def test_dedup_corroborates_two_external_engines():
    e1 = _ext(engine="semgrep", line=10)
    e2 = _ext(engine="bandit", line=11)
    merged = dedup.merge([], [e1, e2])
    assert len(merged) == 1
    assert set(merged[0].engines) == {"semgrep", "bandit"}


def test_dedup_external_only_never_gets_native_confidence_boost():
    e1 = _ext(engine="bandit", conf=0.4, line=10)
    merged = dedup.merge([], [e1])
    assert len(merged) == 1 and merged[0].confidence == 0.4     # untouched


def test_dedup_never_collapses_two_same_engine_findings_at_the_same_line():
    # reproduces a real bug found comparing repomap against a full manual
    # review of a deliberately vulnerable application: Checkov reports both CKV_DOCKER_2 (missing
    # HEALTHCHECK) and CKV_DOCKER_3 (runs as root) on the same Dockerfile at
    # the same line range. Neither check_type is in checkov.py's category
    # table, so both fall back to the same generic category -- before this
    # guard, the second one silently vanished as if it were a duplicate of
    # the first, even though they're two unrelated findings from one engine.
    e1 = make_finding(engine="checkov", rule_id="CKV_DOCKER_2", category="infra-misconfig",
                      title="missing healthcheck", severity="medium", confidence=0.5,
                      file="Dockerfile", line=1, language="dockerfile", message="m")
    e2 = make_finding(engine="checkov", rule_id="CKV_DOCKER_3", category="infra-misconfig",
                      title="runs as root", severity="medium", confidence=0.5,
                      file="Dockerfile", line=1, language="dockerfile", message="m")
    merged = dedup.merge([], [e1, e2])
    assert len(merged) == 2
    assert {f.rule_id for f in merged} == {"checkov:CKV_DOCKER_2", "checkov:CKV_DOCKER_3"}


def test_dedup_still_corroborates_same_engine_finding_against_a_different_engine():
    # the same-engine guard must not block a genuinely different engine from
    # corroborating a finding that a same-engine pair already produced.
    e1 = _ext(engine="bandit", line=10)
    e2 = _ext(engine="bandit", line=11)          # would collide with e1 pre-fix
    e3 = _ext(engine="semgrep", line=10)          # a real second engine
    merged = dedup.merge([], [e1, e2, e3])
    assert len(merged) == 2
    by_engines = {frozenset(f.engines) for f in merged}
    assert frozenset({"bandit", "semgrep"}) in by_engines
    assert frozenset({"bandit"}) in by_engines


# -- base.py / graceful degradation --------------------------------------

class _FakeScanner(ExternalScanner):
    name = "fake"
    binary = "definitely-not-a-real-binary-xyz"

    def _invoke(self, repo, *, timeout, config):
        raise AssertionError("must not be called when unavailable")


def test_scanner_degrades_when_binary_missing(tmp_path):
    findings, diag = _FakeScanner().run(tmp_path)
    assert findings == [] and diag.available is False and diag.ran is False
    assert "not found" in diag.error


class _CrashingScanner(ExternalScanner):
    name = "crash"
    binary = "python"           # exists in this environment

    def _invoke(self, repo, *, timeout, config):
        raise RuntimeError("boom")


def test_scanner_run_never_raises_on_invoke_failure(tmp_path):
    findings, diag = _CrashingScanner().run(tmp_path)
    assert findings == [] and diag.ran is False and "boom" in diag.error


def test_rel_normalizes_absolute_and_backslash_paths(tmp_path):
    (tmp_path / "sub").mkdir()
    p = tmp_path / "sub" / "f.py"
    assert rel(tmp_path, str(p)) == "sub/f.py"
    assert rel(tmp_path, "sub\\f.py") == "sub/f.py"


# -- runner.py --------------------------------------------------------

def test_resolve_engines():
    assert set(resolve_engines(None)[0]) == {"semgrep", "bandit", "gitleaks", "checkov", "shellcheck"}
    assert set(resolve_engines("all")[0]) == {"semgrep", "bandit", "gitleaks", "checkov", "shellcheck"}
    assert resolve_engines("all")[1] == []
    known, unknown = resolve_engines("bandit,nope")
    assert known == ["bandit"] and unknown == ["nope"]


def test_run_external_all_missing_binaries_returns_diagnostics_only(monkeypatch, tmp_path):
    for scanner in __import__("repomap.external.runner", fromlist=["ENGINES"]).ENGINES.values():
        monkeypatch.setattr(scanner, "binary", "definitely-not-a-real-binary-xyz")
    findings, diags = run_external(tmp_path, "all")
    assert findings == []
    assert len(diags) == 5 and all(not d.ran for d in diags)


# -- end-to-end (skipped unless the real binary is installed) -----------

@pytest.mark.skipif(not shutil.which("bandit"), reason="bandit not installed")
def test_bandit_end_to_end(tmp_path):
    (tmp_path / "app.py").write_text("import subprocess\n"
                                     "subprocess.call('x', shell=True)\n")
    findings, diags = run_external(tmp_path, "bandit")
    assert any(f.rule_id == "bandit:B602" for f in findings)


# -- checkov (canned data, no subprocess) --------------------------------

def test_checkov_mapping_infra_check():
    f = checkov_finding(REPO, "dockerfile", {
        "check_id": "CKV_DOCKER_8", "check_name": "Ensure the last USER is not root",
        "file_abs_path": str(REPO / "Dockerfile"), "file_line_range": [2, 2],
        "severity": None, "resource": "/Dockerfile.USER",
        "guideline": "https://docs.prismacloud.io/x",
    })
    assert f.rule_id == "checkov:CKV_DOCKER_8"
    assert f.category == "infra-misconfig"          # not secrets -> new category
    assert f.severity == "medium"                    # no self-reported severity -> fallback
    assert f.file == "Dockerfile" and f.line == 2
    assert f.remediation == "https://docs.prismacloud.io/x"
    assert f.engines == ["checkov"]


def test_checkov_mapping_secrets_check_type_correlates_with_native():
    f = checkov_finding(REPO, "secrets", {
        "check_id": "CKV_SECRET_6", "check_name": "Base64 High Entropy String",
        "file_abs_path": str(REPO / "config.yml"), "file_line_range": [5, 6],
        "severity": None, "resource": "abc123", "guideline": "",
    })
    assert f.category == "hardcoded-secret"          # correlates via existing dedup
    assert f.severity == "high"                       # secrets get the higher fallback


def test_checkov_uses_its_own_severity_when_present():
    f = checkov_finding(REPO, "terraform", {
        "check_id": "CKV_AWS_1", "check_name": "x", "file_abs_path": str(REPO / "main.tf"),
        "file_line_range": [1, 1], "severity": "CRITICAL", "resource": "", "guideline": "",
    })
    assert f.severity == "critical"


def test_checkov_invoke_handles_both_dict_and_list_json_shapes(monkeypatch, tmp_path):
    import json as _json
    import subprocess as _subprocess
    from types import SimpleNamespace
    real_run = _subprocess.run

    def make_fake(payload):
        def fake_run(cmd, **kw):
            if "checkov" not in cmd[0].lower():   # cmd[0] is the resolved full path
                return real_run(cmd, **kw)
            return SimpleNamespace(stdout=_json.dumps(payload), stderr="", returncode=1)
        return fake_run

    one_check = {"check_id": "CKV_DOCKER_8", "check_name": "x",
                "file_abs_path": str(tmp_path / "Dockerfile"), "file_line_range": [1, 1],
                "severity": None, "resource": "", "guideline": ""}
    single_block = {"check_type": "dockerfile", "results": {"failed_checks": [one_check]}}

    # single dict (one framework matched)
    monkeypatch.setattr("repomap.external.checkov.subprocess.run", make_fake(single_block))
    findings, diag = CheckovScanner().run(tmp_path)
    assert len(findings) == 1 and diag.ran and diag.error is None

    # list of dicts (several frameworks matched)
    monkeypatch.setattr("repomap.external.checkov.subprocess.run",
                        make_fake([single_block, single_block]))
    findings, diag = CheckovScanner().run(tmp_path)
    assert len(findings) == 2 and diag.ran


def test_checkov_passes_relative_dot_not_absolute_repo_path(monkeypatch, tmp_path):
    # regression: `-d <absolute path>` together with `cwd=<that same path>`
    # makes checkov silently return a zero-resource summary -- exit 0, no
    # error, just nothing scanned. Confirmed live against a real repo with
    # real Kubernetes/Dockerfile misconfigurations checkov otherwise finds
    # correctly. `-d "."` with a matching `cwd` is the fix -- pin it down
    # so it can't quietly regress back to the absolute path.
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["cwd"] = kw.get("cwd")
        from types import SimpleNamespace
        return SimpleNamespace(stdout='{"check_type":"dockerfile","results":'
                                      '{"failed_checks":[]}}', stderr="", returncode=0)

    monkeypatch.setattr("repomap.external.checkov.subprocess.run", fake_run)
    CheckovScanner().run(tmp_path)

    assert captured["cwd"] == str(tmp_path)
    d_index = captured["cmd"].index("-d")
    assert captured["cmd"][d_index + 1] == "."


@pytest.mark.skipif(not shutil.which("checkov"), reason="checkov not installed")
def test_checkov_end_to_end(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM ubuntu:18.04\nUSER root\n")
    findings, diags = run_external(tmp_path, "checkov")
    assert any(f.rule_id.startswith("checkov:CKV_DOCKER_") for f in findings)
    assert any(d.engine == "checkov" and d.ran for d in diags)


# -- resources_scanned / suspicious (silent-scanner-failure detection) --

def test_checkov_summary_only_shape_is_flagged_suspicious(monkeypatch, tmp_path):
    # this is the EXACT JSON shape the `-d <absolute path>` bug produced --
    # exit 0, no error, no findings, and (the point of this test) zero
    # confirmed resources. Reproduced live against a real repo with real
    # Kubernetes/Dockerfile misconfigurations checkov otherwise finds.
    from types import SimpleNamespace
    bug_shape = ('{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, '
                '"resource_count": 0, "checkov_version": "3.3.19"}')
    monkeypatch.setattr("repomap.external.checkov.subprocess.run",
                        lambda cmd, **kw: SimpleNamespace(stdout=bug_shape, stderr="",
                                                          returncode=0))
    findings, diag = CheckovScanner().run(tmp_path)
    assert findings == []
    assert diag.resources_scanned == 0
    assert diag.suspicious is True


def test_checkov_normal_scan_reports_real_resource_count(monkeypatch, tmp_path):
    from types import SimpleNamespace
    payload = ('{"check_type": "dockerfile", "results": {"failed_checks": []}, '
              '"summary": {"resource_count": 6, "passed": 5, "failed": 0}}')
    monkeypatch.setattr("repomap.external.checkov.subprocess.run",
                        lambda cmd, **kw: SimpleNamespace(stdout=payload, stderr="",
                                                          returncode=0))
    findings, diag = CheckovScanner().run(tmp_path)
    assert diag.resources_scanned == 6
    assert diag.suspicious is False   # real resources scanned, even with 0 findings


def test_semgrep_reports_resources_scanned(monkeypatch, tmp_path):
    import repomap.external.semgrep as semgrep_mod
    from types import SimpleNamespace
    payload = ('{"results": [], "paths": {"scanned": ["a.py", "b.py", "c.py"]}}')
    monkeypatch.setattr(semgrep_mod.subprocess, "run",
                        lambda cmd, **kw: SimpleNamespace(stdout=payload, stderr="",
                                                          returncode=0))
    findings, diag = semgrep_mod.SemgrepScanner().run(tmp_path)
    assert diag.findings == 0
    assert diag.resources_scanned == 3
    assert diag.suspicious is False  # 3 real files scanned, just none flagged -- not suspicious


def test_bandit_no_python_files_is_not_suspicious(tmp_path):
    (tmp_path / "app.js").write_text("console.log(1)\n")
    findings, diag = BanditScanner().run(tmp_path)
    assert diag.ran and diag.findings == 0
    assert diag.resources_scanned is None   # nothing to scan -- not a failure
    assert diag.suspicious is False


def test_bandit_real_targets_but_zero_confirmed_is_suspicious(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    from types import SimpleNamespace
    real_run = __import__("subprocess").run

    def fake_run(cmd, **kw):
        if cmd[0] != "bandit":
            return real_run(cmd, **kw)
        # bandit "succeeds" but its own metrics confirm touching nothing
        return SimpleNamespace(stdout='{"results": [], "metrics": {"_totals": {}}}',
                               stderr="", returncode=0)

    monkeypatch.setattr("repomap.external.bandit.subprocess.run", fake_run)
    findings, diag = BanditScanner().run(tmp_path)
    assert diag.resources_scanned == 0
    assert diag.suspicious is True   # we handed it a real file; it confirms scanning none


def test_gitleaks_clean_scan_never_trips_suspicious(monkeypatch, tmp_path):
    import repomap.external.gitleaks as gitleaks_mod
    from types import SimpleNamespace
    real_run = __import__("subprocess").run

    def fake_run(cmd, **kw):
        if cmd[0] != "gitleaks":
            return real_run(cmd, **kw)
        return SimpleNamespace(stdout="", stderr="no leaks found", returncode=0)

    monkeypatch.setattr(gitleaks_mod.subprocess, "run", fake_run)
    findings, diag = gitleaks_mod.GitleaksScanner().run(tmp_path)
    assert diag.resources_scanned is None
    assert diag.suspicious is False   # no signal -> never falsely flagged


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")
def test_semgrep_end_to_end(tmp_path):
    (tmp_path / "app.py").write_text("x = eval(y)\n")
    findings, diags = run_external(tmp_path, "semgrep")
    assert any(f.rule_id == "semgrep:python-eval-exec" for f in findings)


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")
def test_semgrep_yaml_rule_excludes_safe_loader(tmp_path):
    """Regression: the bundled pack must not flag yaml.load(f, Loader=yaml.SafeLoader)
    or yaml.safe_load(f) — only yaml.load(f) with no/unsafe Loader is a real issue."""
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "def safe1(f): return yaml.load(f, Loader=yaml.SafeLoader)\n"
        "def safe2(f): return yaml.safe_load(f)\n"
        "def unsafe(f): return yaml.load(f)\n")
    findings, diags = run_external(tmp_path, "semgrep")
    hits = {f.line: f.rule_id for f in findings
           if f.rule_id == "semgrep:python-yaml-load-unsafe-loader"}
    assert hits == {4: "semgrep:python-yaml-load-unsafe-loader"}


@pytest.mark.skipif(not (shutil.which("bandit") and shutil.which("semgrep")),
                    reason="needs bandit and semgrep")
def test_security_scan_end_to_end_with_external(tmp_path):
    from repomap.core import analyze_repo
    (tmp_path / "app.py").write_text(
        "import subprocess\n\n"
        "def run(cmd):\n    subprocess.call(cmd, shell=True)\n\n"
        "def calc(expr):\n    return eval(expr)\n")
    model = analyze_repo(tmp_path, tmp_path / ".repomap", security=True, external="all")
    sec = model["security"]
    assert sec["external"]["diagnostics"]
    assert any(len(f["engines"]) > 1 for f in sec["findings"]), \
        "expected at least one corroborated (multi-engine) finding"


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks not installed")
def test_gitleaks_end_to_end(tmp_path):
    (tmp_path / "config.py").write_text(
        'AWS_KEY = "AKIAABCDEFGHIJKLMNOP"\n')
    findings, diags = run_external(tmp_path, "gitleaks")
    assert diags[0].ran
