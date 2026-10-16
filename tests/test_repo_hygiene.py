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


def _commit(repo: Path) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")


KEY = b"""-----BEGIN OPENSSH PRIVATE KEY-----
AAAA
-----END OPENSSH PRIVATE KEY-----
"""
CERT = b"""-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
"""


def test_generic_file_type_rules_flag_env_keys_credentials_backups_and_vendored_trees(tmp_path):
    """Superseding the earlier "never look at .env/.pem" scope: these are potential exposures by file type, found without naming any repository."""
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, "app.py", b"x = 1")
    _w(repo, "config/.env.production", b"DATABASE_URL=postgres://u:p@h/db")
    _w(repo, "deploy/id_rsa", KEY)
    _w(repo, "infra/terraform.tfstate", b"{}")
    _w(repo, "web/config.php.bak", b"<?php")
    _w(repo, "db/prod_dump.sql", b"INSERT INTO t VALUES (1);")
    _w(repo, "ui/node_modules/a/index.js", b"x")
    _w(repo, "ui/node_modules/b/index.js", b"x")
    _commit(repo)
    findings, diag = scan(repo)
    rules = sorted(f.rule_id for f in findings)
    assert rules == ["backup-file-committed", "backup-file-committed", "credential-file-committed", "env-file-committed",
                     "private-key-file-committed", "vendored-dependencies-committed"]
    assert all("RM-HYG-" in f.evidence[0] for f in findings)
    assert not any("postgres://" in repr(f) or "BEGIN OPENSSH" in repr(f) for f in findings)      # content never reaches a finding


def test_templates_certificates_and_public_keys_are_not_flagged_and_fixtures_are_demoted(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _w(repo, ".env.example", b"SECRET_KEY=changeme")
    _w(repo, "certs/server.pem", CERT)
    _w(repo, "keys/id_rsa.pub", b"ssh-rsa AAAA")
    _w(repo, "tests/fixtures/.env", b"API_TOKEN=fake")
    _commit(repo)
    findings, _ = scan(repo)
    assert [(f.file, f.severity) for f in findings] == [("tests/fixtures/.env", "info")]
    assert "probably sample data" in findings[0].message
