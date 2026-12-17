"""The flipped CI defaults (repomap/cli.py): external scanners and the AI
pipeline are ON by default for the `security` and `ci` commands, so a bare
command is the complete scan. These tests pin the external-scanner resolution;
the AI-default routing and its graceful degradation when no model is available
are covered in test_triage_pipeline / test_triage_stack.
"""
from __future__ import annotations

from types import SimpleNamespace

from repomap.cli import _resolve_external


def _args(cmd, **kw):
    base = {"cmd": cmd, "external": None, "no_external": False}
    base.update(kw)
    return SimpleNamespace(**base)


def test_external_is_on_by_default_for_security_and_ci():
    assert _resolve_external(_args("security")) == "all"
    assert _resolve_external(_args("ci")) == "all"


def test_external_stays_off_by_default_for_analyze():
    assert _resolve_external(_args("analyze")) is None


def test_no_external_flag_disables_it():
    assert _resolve_external(_args("security", no_external=True)) is None
    assert _resolve_external(_args("ci", no_external=True)) is None


def test_external_none_literal_disables_it():
    assert _resolve_external(_args("security", external="none")) is None
    assert _resolve_external(_args("security", external="NONE")) is None


def test_an_explicit_engine_list_is_preserved():
    assert _resolve_external(_args("security", external="semgrep,bandit")) == "semgrep,bandit"
    assert _resolve_external(_args("ci", external="all")) == "all"


def test_no_external_wins_over_an_explicit_list():
    assert _resolve_external(_args("security", external="semgrep", no_external=True)) is None
