"""`repomap pr-check`: advisory, scoped, budgeted, and it never fails the build."""
from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest

from repomap import pr_check
from tests.test_triage_report import METRICS, row

ROOT = Path(__file__).resolve().parent.parent


def ns(tmp_path, **kw):
    d = dict(path=str(tmp_path), base="auto", token_budget=150000, max_seconds=900, output=str(tmp_path / "out"), comment_file=None,
             run_id="pr-check", triage_config=None, scanners=None)
    d.update(kw)
    return Namespace(**d)


def write_report(out: Path, run_id: str, findings):
    d = out / "triage" / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "triage-report.json").write_text(json.dumps({"findings": findings, "metrics": METRICS, "run": {"repository": "/work/proj"}}), encoding="utf-8")


def test_the_review_is_scoped_to_the_change_budgeted_and_never_gates(tmp_path):
    seen = []

    def fake_main(argv):
        seen.append(argv)
        write_report(Path(argv[argv.index("-o") + 1]), argv[argv.index("--run-id") + 1], [row()])
        return 1                                                # even a failing exit code from the pipeline cannot fail the check

    assert pr_check.run(ns(tmp_path), fake_main) == 0
    argv = seen[0]
    assert argv[:3] == ["security", str(tmp_path), "--agentic"] and "--fail-on" not in argv
    assert argv[argv.index("--changed-since") + 1] == "auto"
    assert argv[argv.index("--token-budget") + 1] == "150000" and argv[argv.index("--time-limit") + 1] == "900"
    assert argv[argv.index("--profile") + 1] == "lean"
    text = (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")
    assert text.startswith("<!-- repomap-review -->") and "app/repo.py:6" in text


def test_without_model_credentials_it_still_reports_scanner_leads_and_says_they_are_unverified(tmp_path):
    seen = []

    def fake_main(argv):
        seen.append(argv)
        if "--no-ai" not in argv:
            return 2
        write_report(Path(argv[argv.index("-o") + 1]), argv[argv.index("--run-id") + 1], [row(status="UNVERIFIED", unverified=True)])
        return 0

    assert pr_check.run(ns(tmp_path), fake_main) == 0
    assert len(seen) == 2 and "--no-ai" in seen[1] and seen[1][seen[1].index("--run-id") + 1] == "pr-check-noai"
    text = (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")
    assert "AI verification did not run" in text and "nobody has verified" in text and "app/repo.py:6" in text


@pytest.mark.parametrize("boom", [RuntimeError("scanner exploded"), SystemExit(2), ValueError("bad")])
def test_a_crash_still_exits_zero_and_leaves_an_honest_comment(tmp_path, boom):
    def fake_main(argv):
        raise boom

    assert pr_check.run(ns(tmp_path), fake_main) == 0
    text = (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")
    assert "could not be completed" in text and "Nothing was blocked" in text


def test_no_report_produced_exits_zero_with_a_comment(tmp_path):
    assert pr_check.run(ns(tmp_path), lambda argv: 0) == 0
    assert "produced no report" in (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")


def test_the_workflow_runs_on_pull_requests_only_reads_the_diff_and_cannot_block_a_merge():
    yml = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "pull_request:" in yml and "repomap pr-check" in yml
    code = "\n".join(l.split(" #")[0] for l in yml.splitlines() if not l.lstrip().startswith("#"))
    assert "--fail-on" not in code and "required" not in code
    assert (ROOT / "docs" / "ci" / "repomap-github-actions.yml").read_text(encoding="utf-8") == yml
    assert yml.count("continue-on-error: true") >= 2          # the job and the comment step
    assert "pull-requests: write" in yml and "fetch-depth: 0" in yml


def test_a_scanner_that_did_not_run_is_called_out_as_a_coverage_gap(tmp_path):
    def fake_main(argv):
        out = Path(argv[argv.index("-o") + 1])
        write_report(out, argv[argv.index("--run-id") + 1], [])
        p = out / "triage" / argv[argv.index("--run-id") + 1] / "triage-report.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["notes"] = ["scanner semgrep DID NOT RUN: semgrep produced no JSON (exit 1)"]
        p.write_text(json.dumps(d), encoding="utf-8")
        return 0

    assert pr_check.run(ns(tmp_path), fake_main) == 0
    text = (tmp_path / "out" / "pr-comment.md").read_text(encoding="utf-8")
    assert "**Review status: Review incomplete**" in text
    assert "**Scanner did not run:** scanner semgrep DID NOT RUN: semgrep produced no JSON (exit 1)" in text


def test_no_workflow_step_puts_attacker_controlled_pull_request_text_into_a_shell_script():
    import re
    import yaml
    d = yaml.safe_load((ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8"))
    for job in d["jobs"].values():
        for step in job["steps"]:
            assert not re.search(r"\$\{\{\s*github\.(event\.(pull_request|head_commit|comment|issue)|head_ref)", step.get("run", "")), step.get("name")


def test_the_workflow_pins_every_scanner_installs_gitleaks_with_a_checksum_and_runs_the_preflight():
    yml = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    # every install goes through constraints.txt, which pins each scanner and the parser
    assert all("-c constraints.txt" in line for line in yml.splitlines() if "pip install" in line)
    pins = (ROOT / "constraints.txt").read_text(encoding="utf-8")
    for pin in ("semgrep==", "bandit==", "checkov==", "tree-sitter==", "tree-sitter-language-pack=="):
        assert f"\n{pin}" in pins, pin
    assert "--grammars" in yml
    assert "gitleaks_${GITLEAKS_VERSION}_linux_x64" in yml and "sha256sum -c" in yml and "GITLEAKS_SHA256" in yml
    assert "repomap preflight" in yml
    assert "semgrep bandit checkov\n" not in yml                    # no unpinned install line left


def test_the_sarif_upload_has_the_permissions_a_private_repo_needs_and_can_never_fail_the_check():
    import yaml
    d = yaml.safe_load((ROOT / ".github" / "workflows" / "full-scan.yml").read_text(encoding="utf-8"))
    assert d["permissions"]["actions"] == "read" and d["permissions"]["security-events"] == "write"
    step = next(s for s in d["jobs"]["full-scan"]["steps"] if "upload-sarif" in s.get("uses", ""))
    review = yaml.safe_load((ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8"))
    assert "security-events" not in review["permissions"] and "repomap-ci" not in review["jobs"]   # the review job needs no code-scanning write
    import re
    assert step["continue-on-error"] is True and re.fullmatch(r"github/codeql-action/upload-sarif@[0-9a-f]{40}", step["uses"])
