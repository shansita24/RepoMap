"""Git-history secret scanning — reproduces a shape seen in a real manual review:
a real credential committed once, then deleted from a later commit. The
working tree has nothing left to find; history_secrets.py must find it
anyway, and must not re-report a secret that's still live at HEAD (that's
the live secrets.py scan's job).
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from repomap.history_secrets import scan


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "test")


def _w(repo: Path, name: str, content: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"


def test_finds_a_secret_committed_then_deleted(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "README.md", "hello\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    _w(repo, "config/box_config.json", f'{{"aws_key": "{_AWS_KEY}"}}\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add box config (oops)")

    _git(repo, "rm", "-q", "config/box_config.json")
    _git(repo, "commit", "-q", "-m", "remove broken box config")

    # working tree has nothing left -- confirm the fixture is genuinely gone
    assert not (repo / "config" / "box_config.json").exists()

    findings, diag = scan(repo)
    assert diag.ran and diag.error is None
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "secret-in-history"
    assert f.file == "config/box_config.json"
    assert f.severity == "critical"
    assert "deleted since" in f.message
    assert any("first seen in commit" in e for e in f.evidence)
    # the raw key value is never present in any finding field
    for value in (f.message, f.reasoning, *(f.evidence)):
        assert _AWS_KEY not in value


def test_does_not_reduplicate_a_secret_still_live_at_head(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "config.json", f'{{"aws_key": "{_AWS_KEY}"}}\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add config with a real key")
    # never deleted -- still present at HEAD exactly as committed

    findings, diag = scan(repo)
    assert diag.ran
    # already covered by the live secrets.py scan of the working tree --
    # history_secrets.py's job is only what that scan can't see.
    assert findings == []


def test_not_a_git_repo_is_never_fatal(tmp_path):
    repo = tmp_path / "not_a_repo"
    repo.mkdir()
    findings, diag = scan(repo)
    assert findings == []
    assert diag.ran is False
    assert diag.error is not None


def test_placeholder_looking_value_is_not_reported(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "README.md", "hello\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    _w(repo, ".env", 'secret_key = "changeme"\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add env example")
    _git(repo, "rm", "-q", ".env")
    _git(repo, "commit", "-q", "-m", "remove")

    findings, diag = scan(repo)
    assert diag.ran
    assert findings == []
