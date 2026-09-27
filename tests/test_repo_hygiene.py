"""Repository hygiene — files that shouldn't be tracked at all. Reproduces
the exact PromptMe SR-06/SR-08 shape: committed `__pycache__`/`.pyc` files
and a populated `.db` file, both unreviewable as binary diffs in a PR.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from repomap.repo_hygiene import scan


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "test")


def _w(repo: Path, name: str, content: bytes) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def test_flags_compiled_bytecode_db_and_os_metadata(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "app.py", b"x = 1\n")
    _w(repo, "utils/__pycache__/helper.cpython-311.pyc", b"\x00fake")
    _w(repo, "data/app.db", b"SQLite format 3\x00fake")
    _w(repo, ".DS_Store", b"fake")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    findings, diag = scan(repo)
    assert diag.ran and diag.error is None
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["compiled-bytecode-committed"].file == "utils/__pycache__"
    assert by_rule["database-file-committed"].file == "data/app.db"
    assert by_rule["os-metadata-committed"].file == ".DS_Store"


def test_one_finding_per_pycache_directory_not_per_file(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "app.py", b"x = 1\n")
    _w(repo, "utils/__pycache__/a.cpython-311.pyc", b"\x00a")
    _w(repo, "utils/__pycache__/b.cpython-311.pyc", b"\x00b")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    findings, diag = scan(repo)
    bytecode_hits = [f for f in findings if f.rule_id == "compiled-bytecode-committed"]
    assert len(bytecode_hits) == 1
    assert bytecode_hits[0].file == "utils/__pycache__"


def test_clean_repo_reports_nothing(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "app.py", b"x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    findings, diag = scan(repo)
    assert diag.ran and findings == []


def test_not_a_git_repo_is_never_fatal(tmp_path):
    repo = tmp_path / "not_a_repo"
    repo.mkdir()
    findings, diag = scan(repo)
    assert findings == []
    assert diag.ran is False
    assert diag.error is not None


def test_never_reads_file_content_only_file_shape(tmp_path):
    """This module's whole job is "what kind of file is tracked" -- it
    must never inspect a file's content (that's secrets.py's job), so a
    .env or .pem file committed with real-looking content is out of scope
    here even though it's exactly the shape secrets.py/history_secrets.py
    exist to catch."""
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, ".env", b"SECRET_KEY=whatever\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    findings, diag = scan(repo)
    assert diag.ran and findings == []
