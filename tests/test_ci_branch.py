"""repomap in CI, starting with a GitHub branch: base resolution, branch-scoped review, SARIF, and the agentic pipeline's scope and gate."""
import json
import subprocess
from pathlib import Path

import pytest
from test_triage_cost_and_surface import write
from test_triage_pipeline import FILES, HYPO_ROUND, VERIFY_ROUND, Model, canned, cfg, clients, state_of

from repomap import ci as CI
from repomap.triage import pipeline as PL

G = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
DEBUG = "from flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n"
PLAIN = "from flask import Flask\napp = Flask(__name__)\n"


def git(repo, *a):
    return subprocess.run([*G, "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def branch_repo(tmp_path):
    """main has a flaw in old.py; the feature branch adds a different flaw in new.py. A bare 'origin' makes origin/main exist, as in CI."""
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    repo = write(tmp_path / "work", {"old.py": DEBUG, "ok.py": PLAIN})
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "main")
    git(repo, "remote", "add", "origin", str(origin))
    git(repo, "push", "-q", "-u", "origin", "main")
    git(repo, "checkout", "-q", "-b", "feature/x")
    (repo / "new.py").write_text(DEBUG, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "feature")
    return repo


# ---------------------------------------------------------------------------
# which base
# ---------------------------------------------------------------------------

def test_an_explicit_ref_is_used_as_it_is(branch_repo):
    assert CI.resolve_base(branch_repo, "origin/main", env={}) == ("origin/main", "given on the command line")


def test_a_push_to_a_feature_branch_diffs_against_the_default_branch(branch_repo):
    base, why = CI.resolve_base(branch_repo, "auto", env={})
    assert base == "origin/main" and "feature/x against origin/main" in why
    assert CI.resolve_base(branch_repo, None, env={"GITHUB_REF_NAME": "feature/x"})[0] == "origin/main"


def test_a_pull_request_job_uses_its_base_branch(branch_repo):
    assert CI.resolve_base(branch_repo, "auto", env={"GITHUB_BASE_REF": "main"})[0] == "origin/main"


def test_the_default_branch_and_unresolvable_bases_scan_the_whole_repository_and_say_so(branch_repo):
    git(branch_repo, "checkout", "-q", "main")
    base, why = CI.resolve_base(branch_repo, "auto", env={})
    assert base is None and "default branch (main)" in why
    git(branch_repo, "checkout", "-q", "feature/x")
    base, why = CI.resolve_base(branch_repo, "auto", env={"GITHUB_BASE_REF": "nope"})
    assert base is None and "not fetched" in why and "fetch-depth: 0" in why


def test_a_checkout_with_no_remote_is_a_whole_repository_scan_not_an_error(tmp_path):
    repo = write(tmp_path / "solo", {"a.py": PLAIN})
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "x")
    assert CI.resolve_base(repo, "auto", env={})[0] is None


# ---------------------------------------------------------------------------
# the command
# ---------------------------------------------------------------------------

def run_ci(repo, tmp_path, *extra, env=None, monkeypatch=None):
    import repomap.cli as cli
    for k in ("GITHUB_ACTIONS", "GITHUB_BASE_REF", "GITHUB_REF_NAME", "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    sarif = tmp_path / "out" / "repomap.sarif"
    rc = cli.main(["ci", str(repo), "--sarif", str(sarif), "--step-summary", str(tmp_path / "out" / "summary.md"), "--rebuild", "--cache-dir", str(tmp_path / "out"), *extra])
    return rc, sarif


def sarif_files(sarif):
    return {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in json.loads(sarif.read_text("utf-8"))["runs"][0]["results"]}


def test_a_branch_run_reports_only_what_the_branch_changed(branch_repo, tmp_path, monkeypatch, capsys):
    rc, sarif = run_ci(branch_repo, tmp_path, monkeypatch=monkeypatch)
    err = capsys.readouterr().err
    assert rc == 0 and sarif_files(sarif) == {"new.py"} and "base: origin/main" in err        # old.py has the same flaw but is not this branch's change
    assert "new.py" in (tmp_path / "out" / "summary.md").read_text("utf-8")


def test_the_default_branch_run_reviews_everything(branch_repo, tmp_path, monkeypatch, capsys):
    git(branch_repo, "checkout", "-q", "main")
    rc, sarif = run_ci(branch_repo, tmp_path, monkeypatch=monkeypatch)
    assert rc == 0 and "old.py" in sarif_files(sarif) and "none (whole repository)" in capsys.readouterr().err


def test_fail_on_gates_a_branch_but_only_on_its_own_changes(branch_repo, tmp_path, monkeypatch):
    assert run_ci(branch_repo, tmp_path, "--fail-on", "high", monkeypatch=monkeypatch)[0] == 1
    (branch_repo / "new.py").write_text(PLAIN, encoding="utf-8")                               # the branch fixes its own flaw; old.py still has one
    git(branch_repo, "commit", "-qam", "fix")
    assert run_ci(branch_repo, tmp_path, "--fail-on", "high", monkeypatch=monkeypatch)[0] == 0


def test_sarif_is_valid_and_adds_no_verdict():
    f = {"id": "find_1", "rule_id": "flask-debug-enabled", "title": "debug", "severity": "high", "message": "debug=True", "file": "a" + chr(92) + "b.py",
         "line": 7, "confidence": 0.9, "cwe": "CWE-489", "owasp": "A05", "engines": ["repomap"]}
    doc = json.loads(CI.to_sarif([f], "1.0"))
    r = doc["runs"][0]["results"][0]
    assert doc["version"] == "2.1.0" and r["level"] == "error" and r["kind"] == "review"
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a/b.py"
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 7 and r["partialFingerprints"]["repomapFinding/v1"] == "find_1"
    assert doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"] == ["CWE-489", "A05"]
    assert json.loads(CI.to_sarif([]))["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# the agentic pipeline in CI
# ---------------------------------------------------------------------------

def test_a_scoped_agentic_run_spends_nothing_on_findings_outside_the_changed_files(tmp_path):
    root = write(tmp_path / "proj", FILES)
    luna, sol = Model(HYPO_ROUND(), name="luna"), Model(VERIFY_ROUND(), name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="sc1", scan_report=canned(root), scope_files={"app/repo.py"})
    secret = next(f for f in res.findings if f.rule_id == "generic-api-key")
    assert secret.state == "DROPPED" and secret.drop_reason == "OUT_OF_SCOPE" and state_of(res, "B608") == "CONFIRMED"
    assert len(luna.calls) == 2 and "app/config.py" not in luna.calls[0][1]["content"]
    assert res.analyses[secret.id].prefilter["classification"] == "out_of_scope"
    meta = json.loads((res.run_dir / "run.json").read_text("utf-8"))
    assert meta["scope"] == {"files": 1, "findings_out_of_scope": 1}


def test_without_a_scope_nothing_is_left_out(tmp_path):
    root = write(tmp_path / "proj", FILES)
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="sc2", scan_report=canned(root))
    assert all(f.drop_reason != "OUT_OF_SCOPE" for f in res.findings)


def test_agentic_fail_on_gates_on_confirmed_findings_only(tmp_path, monkeypatch, capsys):
    import repomap.cli as cli
    root = write(tmp_path / "proj", FILES)

    def go(level, run_id):
        cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
        monkeypatch.setattr(PL, "build_clients", lambda c, env=None: (cl, []))
        monkeypatch.setattr(PL, "run_scanners", lambda *a, **k: canned(root))
        monkeypatch.setattr(PL, "preflight", lambda c: [])
        monkeypatch.setattr("repomap.triage.config.load_config", lambda path=None, env=None: cfg())
        return cli.main(["security", str(root), "--agentic", "--run-id", run_id, "-o", str(tmp_path / "o"), "--quiet", "--fail-on", level])
    assert go("medium", "g1") == 1 and "failing:" in capsys.readouterr().err                     # the confirmed medium SQL injection
    assert go("critical", "g2") == 0


def test_a_checkout_with_no_remote_uses_the_local_default_branch_as_the_base(tmp_path):
    repo = write(tmp_path / "solo", {"a.py": PLAIN})
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "checkout", "-q", "-b", "pr")
    (repo / "b.py").write_text(DEBUG, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "change")
    base, why = CI.resolve_base(repo, "auto", env={})
    assert base == "main" and "local branch main" in why
