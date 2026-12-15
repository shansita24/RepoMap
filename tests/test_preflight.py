"""Scanner preflight: a scanner that is installed but broken is reported, never treated as a clean scan."""
from __future__ import annotations

import json
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import pytest

import repomap.preflight as P
from repomap import pr_check
from tests.test_pr_check import ns, write_report
from tests.test_triage_report import row

pytestmark = pytest.mark.real_preflight


def fake_runner(behaviour):
    """behaviour: name -> dict(version=..., results=[...], crash=bool). Answers the commands check_scanner issues."""
    def run(argv, timeout, cwd=None):
        exe = Path(argv[0]).stem.lower()
        b = behaviour.get(exe, {})
        if argv[1:2] in (["--version"], ["version"]):
            return (0, b.get("version", "1.0.0"), "") if b.get("version", "1.0.0") else (1, "", "")
        if b.get("crash"):
            return 1, "", "Traceback (most recent call last):\nImportError: cannot import name x"
        if exe == "gitleaks":
            report = Path(argv[argv.index("--report-path") + 1])
            report.write_text(json.dumps(b.get("results", [{"RuleID": "k"}])), encoding="utf-8")
            return 0, "", ""
        if exe == "shellcheck":
            return 1, json.dumps({"comments": b.get("results", [{"code": 2086, "level": "info"}])}), ""
        return 0, json.dumps({"results": b.get("results", [{"id": "x"}])}), ""
    return run


def which_all(name):
    return f"/bin/{name}"


def test_every_scanner_that_finds_the_planted_issue_is_healthy():
    res = P.run_preflight(runner=fake_runner({}), which=which_all, registry=False)
    assert [h.ok for h in res] == [True] * 5 and not P.failing(res)
    assert {h.name: h.how for h in res} == {"semgrep": "probe", "bandit": "probe", "gitleaks": "probe", "checkov": "version", "shellcheck": "probe"}
    assert "preflight ok" in P.format_report(res)


def test_a_scanner_that_starts_but_crashes_when_it_scans_is_unhealthy_with_the_reason():
    """The real failure: semgrep answers --version and then dies on import the moment it scans."""
    res = P.run_preflight(("semgrep",), runner=fake_runner({"semgrep": {"crash": True}}), which=which_all, registry=False)
    h = res[0]
    assert not h.ok and h.required and h.version == "1.0.0" and "printed no JSON" in h.detail and "ImportError" in h.detail
    assert P.failing(res) == [h] and "PREFLIGHT FAILED: semgrep" in P.format_report(res)


def test_a_scanner_that_runs_but_finds_nothing_in_a_file_with_a_known_finding_is_unhealthy():
    res = P.run_preflight(("bandit", "gitleaks"), runner=fake_runner({"bandit": {"results": []}, "gitleaks": {"results": []}}), which=which_all, registry=False)
    assert [h.ok for h in res] == [False, False] and "did not find the planted" in res[0].detail and "did not find the planted key" in res[1].detail


def test_a_missing_scanner_is_unhealthy_if_required_and_only_a_note_if_optional():
    res = P.run_preflight(runner=fake_runner({}), which=lambda n: None if n in ("gitleaks", "checkov", "shellcheck") else f"/bin/{n}", registry=False)
    by = {h.name: h for h in res}
    assert not by["gitleaks"].ok and "not installed" in by["gitleaks"].detail and by["gitleaks"].required
    assert not by["checkov"].ok and not by["checkov"].required
    assert [h.name for h in P.failing(res)] == ["gitleaks"]


def test_a_timeout_and_an_unparseable_version_are_unhealthy():
    def slow(argv, timeout, cwd=None):
        raise subprocess.TimeoutExpired(argv, timeout)

    assert "timed out" in P.run_preflight(("semgrep",), runner=slow, which=which_all, registry=False)[0].detail
    assert not P.run_preflight(("bandit",), runner=fake_runner({"bandit": {"version": ""}}), which=which_all, registry=False)[0].ok


def test_the_planted_secret_is_assembled_at_run_time_so_no_key_shaped_string_is_in_the_source():
    import re
    src = Path(P.__file__).read_text(encoding="utf-8")
    assert not re.search(r"AKIA[0-9A-Z]{16}", src) and re.search(r"AKIA[0-9A-Z]{16}", P.PROBE_SECRET)


def test_the_real_scanners_installed_here_pass_the_preflight_or_the_failure_is_explained():
    res = P.run_preflight(("bandit",), registry=False)                       # bandit is a hard dependency of the project's own tests
    assert res[0].ok, res[0].detail


def test_pr_check_states_a_preflight_failure_in_the_comment_and_the_dashboard_and_still_exits_zero(tmp_path, monkeypatch):
    bad = [P.Health("semgrep", False, True, "1.177.0", "printed no JSON: ImportError", 1.0, "probe"), P.Health("bandit", True, True, "1", "ok", 0, "probe")]
    monkeypatch.setattr(P, "run_preflight", lambda *a, **k: bad)

    def fake_main(argv):
        write_report(Path(argv[argv.index("-o") + 1]), argv[argv.index("--run-id") + 1], [row()])
        return 0

    a = ns(tmp_path)
    a.dashboard_dir, a.dashboard_url, a.pr_number, a.pr_title = str(tmp_path / "dash"), None, 5, "t"
    assert pr_check.run(a, fake_main) == 0
    text = (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")
    assert "review incomplete" in text.lower()
    assert "**Scanner did not run:** scanner semgrep DID NOT RUN: the preflight found it unusable" in text
    from repomap import dashboard as D
    rec = D.Registry(tmp_path / "dash").list()[0]
    assert "semgrep" in D.Registry(tmp_path / "dash").get(rec["key"])["scanners_down"]


def test_the_preflight_command_exits_one_when_a_required_scanner_is_broken(monkeypatch, capsys):
    from repomap.cli import main
    monkeypatch.setattr(P, "run_preflight", lambda *a, **k: [P.Health("semgrep", False, True, "", "not installed", 0, "")])
    assert main(["preflight"]) == 1 and "PREFLIGHT FAILED" in capsys.readouterr().out
    monkeypatch.setattr(P, "run_preflight", lambda *a, **k: [P.Health("semgrep", True, True, "1", "ok", 0, "probe")])
    assert main(["preflight", "--json"]) == 0 and '"ok": true' in capsys.readouterr().out
