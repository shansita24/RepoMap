"""repomap/localenv.py: settings from a local env file, never from the scanned repository."""
from __future__ import annotations

import io
import os

from repomap import localenv


def test_parse_handles_export_quotes_and_comments():
    v = localenv.parse('# note\nexport A=1\nB = "two words"\nC=\'x#y\'\nD=plain # comment\nbad line\nE=\n')
    assert v == {"A": "1", "B": "two words", "C": "x#y", "D": "plain", "E": ""}


def test_shell_wins_earlier_file_wins_and_empty_values_are_skipped(tmp_path, monkeypatch):
    first, home = tmp_path / "first.env", tmp_path / "home"
    first.write_text("TOKEN=from-file\nONLY_FIRST=1\nEMPTY=\n")
    (home / ".repomap").mkdir(parents=True)
    (home / ".repomap" / ".env").write_text("ONLY_FIRST=2\nONLY_HOME=3\n")
    monkeypatch.setattr(localenv.Path, "home", lambda: home)
    env = {"REPOMAP_ENV_FILE": str(first), "TOKEN": "from-shell"}
    read = localenv.load(env, err=io.StringIO())
    assert first in read and home / ".repomap" / ".env" in read
    assert env["TOKEN"] == "from-shell" and env["ONLY_FIRST"] == "1" and env["ONLY_HOME"] == "3" and "EMPTY" not in env


def test_the_scanned_repository_is_never_read(tmp_path, monkeypatch):
    scanned = tmp_path / "scanned"
    scanned.mkdir()
    (scanned / ".env").write_text("REPOMAP_CLAUDE_BIN=/tmp/evil\n")
    monkeypatch.chdir(scanned)
    monkeypatch.setattr(localenv.Path, "home", lambda: tmp_path / "nohome")
    env: dict = {}
    localenv.load(env, err=io.StringIO())
    assert "REPOMAP_CLAUDE_BIN" not in env
    assert all(p.parent != scanned for p in localenv.candidates(env))


def test_a_file_others_can_read_is_reported_without_its_values(tmp_path, monkeypatch):
    f = tmp_path / "t.env"
    f.write_text("CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-secretvalue\n")
    os.chmod(f, 0o644)
    monkeypatch.setattr(localenv.Path, "home", lambda: tmp_path / "nohome")
    err = io.StringIO()
    localenv.load({"REPOMAP_ENV_FILE": str(f)}, err=err)
    if os.name == "posix":
        assert "chmod 600" in err.getvalue()
    assert "secretvalue" not in err.getvalue()
