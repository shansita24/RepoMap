"""ShellCheck adapter (repomap/external/shellcheck.py and the triage pipeline's shellcheck branch): canned json1 output, and the real
binary when it is installed."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from repomap.external import shellcheck as SC
from repomap.triage import scanners as S

SCRIPT = "#!/bin/sh\nrm -rf $1/build\ncd $2\n"
DOC = {"comments": [
    {"file": "deploy/clean", "line": 2, "endLine": 2, "column": 8, "level": "info", "code": 2086, "message": "Double quote to prevent globbing and word splitting."},
    {"file": "deploy/clean", "line": 3, "endLine": 3, "column": 1, "level": "warning", "code": 2164, "message": "Use 'cd ... || exit' in case cd fails."},
    {"file": "deploy/clean", "line": 1, "endLine": 1, "column": 1, "level": "style", "code": 2250, "message": "Prefer braces."}]}


@pytest.fixture()
def repo(tmp_path):
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "clean").write_text(SCRIPT, encoding="utf-8")            # no extension: found by its shebang
    (tmp_path / "run.sh").write_text("echo ok\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("#!/bin/sh but a text file\n", encoding="utf-8")
    return tmp_path


def test_shell_scripts_are_found_by_extension_and_shebang(repo):
    assert sorted(SC.shell_files(repo, ["deploy/clean", "run.sh", "notes.txt"])) == ["deploy/clean", "run.sh"]


def test_canned_output_is_normalised_and_style_notes_are_left_out(repo):
    calls = []

    def runner(argv, timeout, cwd=None):
        calls.append((argv, cwd))
        return 1, json.dumps(DOC), ""
    rep = S.run_scanners(repo, ("shellcheck",), runner=runner)
    assert rep.errors == {} and [f.rule_id for f in rep.findings] == ["SC2086", "SC2164"]
    f = rep.findings[0]
    assert f.file == "deploy/clean" and f.line_start == 2 and f.category == "command-injection" and f.metadata["cwe"] == ["CWE-78"]
    argv, cwd = calls[0]
    assert "--format=json1" in argv and Path(cwd) == repo.resolve()


def test_a_crash_is_an_error_not_a_clean_scan(repo):
    rep = S.run_scanners(repo, ("shellcheck",), runner=lambda argv, t, cwd=None: (3, "", "boom"))
    assert "boom" in rep.errors["shellcheck"]


def test_the_stack_plan_skips_shellcheck_without_shell_scripts():
    from repomap.triage.stack import Stack, plan_scanners
    plan = plan_scanners(Stack(languages={"python": 3}), ("shellcheck", "bandit"))
    assert "shellcheck" in plan.skipped and "bandit" in plan.run


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_the_real_shellcheck_finds_the_unquoted_variable(repo):
    rep = S.run_scanners(repo, ("shellcheck",))
    assert rep.errors == {} and any(f.rule_id == "SC2086" and f.file == "deploy/clean" for f in rep.findings)
    from repomap.external.shellcheck import ShellCheckScanner
    found, diag = ShellCheckScanner().run(repo)
    assert diag.ran and any(f.rule_id == "shellcheck:SC2086" for f in found)
