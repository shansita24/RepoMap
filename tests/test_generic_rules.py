"""Generic rules (repomap/generic_rules.py): every rule fires on its made-up positive fixture and stays quiet on the safe variant.

Fixtures live in tests/fixtures/generic_rules/<rule>/{bad,good}/. Notebook fixtures are built here, so no credential-shaped string is
committed to this repository."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from repomap import generic_rules as G

FIX = Path(__file__).parent / "fixtures" / "generic_rules"
RULES = sorted(p.name for p in FIX.iterdir() if p.is_dir())


def _files(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def _scan(root: Path):
    return G.scan(root, _files(root))


def test_every_rule_has_a_positive_and_a_negative_fixture():
    assert set(RULES) >= {"untrusted-query-execute", "sql-regex-table-allowlist", "sql-identifier-quoted-compare", "authz-fail-open",
                          "optional-tenant-filter", "readonly-tool-writes", "getenv-insecure-default", "unpinned-npx",
                          "unpinned-package-install", "container-image-latest", "sensitive-data-logged"}
    for r in RULES:
        assert (FIX / r / "bad").is_dir() and (FIX / r / "good").is_dir(), r


@pytest.mark.parametrize("rule", RULES)
def test_the_rule_fires_on_every_positive_file(rule):
    root = FIX / rule / "bad"
    hit_files = {f.file for f in _scan(root) if f.rule_id == rule}
    # every positive file that is not a helper (helpers live under store/) must carry a finding
    expected = {f for f in _files(root) if not f.startswith("store/")}
    assert expected <= hit_files, sorted(expected - hit_files)


@pytest.mark.parametrize("rule", RULES)
def test_the_rule_is_quiet_on_the_safe_variant(rule):
    found = [f for f in _scan(FIX / rule / "good") if f.rule_id == rule]
    assert found == [], [(f.file, f.line, f.message) for f in found]


def test_untrusted_query_covers_every_kind_of_entry_point_and_follows_the_helper():
    found = [f for f in _scan(FIX / "untrusted-query-execute" / "bad") if f.rule_id == "untrusted-query-execute"]
    by_file = {f.file: f for f in found}
    assert "LLM/agent tool argument" in by_file["tools/search.py"].message and "fetch" in by_file["tools/search.py"].message
    assert "queue message" in by_file["workers/consumer.py"].message
    assert "webhook" in by_file["api/hooks.py"].message
    assert "LLM/agent tool argument" in by_file["agent/loop.py"].message
    task = by_file["workers/jobs.py"]                                  # a Celery task: lower trust, reported at low
    assert "background task" in task.message and task.severity == "low"
    assert all(f.severity == "high" and f.cwe == "CWE-89" for f in found if f is not task)


def test_a_query_that_passes_a_check_first_is_reported_at_medium():
    root = Path(__file__).parent / "fixtures" / "benchmark_repo"
    found = {(f.file, f.rule_id): f for f in _scan(root)}
    assert found[("app/agent_tools/report_query.py", "untrusted-query-execute")].severity == "high"
    checked = [f for (file, rule), f in found.items() if file == "app/agent_tools/export.py" and rule == "untrusted-query-execute"]
    assert checked and all(f.severity == "medium" and "after a check" in f.message for f in checked)


def test_the_benchmark_repositorys_planted_bugs_are_all_found_by_rules_and_its_safe_twins_are_not():
    root = Path(__file__).parent / "fixtures" / "benchmark_repo"
    found = {(f.rule_id, f.file, f.line) for f in _scan(root)}
    rules_at = {(r, file) for r, file, _ in found}
    assert ("sql-regex-table-allowlist", "app/agent_tools/report_query.py") in rules_at
    assert ("sql-identifier-quoted-compare", "app/agent_tools/sql_check.py") in rules_at
    assert ("authz-fail-open", "app/auth/permissions.py") in rules_at
    assert ("optional-tenant-filter", "app/repositories/invoices.py") in rules_at
    assert ("readonly-tool-writes", "app/agent_tools/maintenance.py") in rules_at
    lines = {(r, file): ln for r, file, ln in found}
    assert lines[("sql-identifier-quoted-compare", "app/agent_tools/sql_check.py")] == 11          # check_tables, not check_tables_strict
    assert lines[("authz-fail-open", "app/auth/permissions.py")] == 22                               # can_view_document, not can_edit_document
    assert lines[("optional-tenant-filter", "app/repositories/invoices.py")] == 8                    # list_invoices, not list_invoices_for_tenant
    assert lines[("readonly-tool-writes", "app/agent_tools/maintenance.py")] == 10                   # count_stale_reports, not list_stale_reports


def _notebook(tmp_path: Path, outputs: list[str]) -> Path:
    cells = [{"cell_type": "markdown", "source": ["# Analysis"]}]
    cells += [{"cell_type": "code", "source": ["print(x)"], "outputs": [{"output_type": "stream", "name": "stdout", "text": [o]}]}
              for o in outputs]
    (tmp_path / "analysis.ipynb").write_text(json.dumps({"cells": cells, "nbformat": 4}, indent=1), encoding="utf-8")
    return tmp_path


def test_a_notebook_output_with_a_credential_or_personal_data_is_reported_without_the_value(tmp_path):
    key = "AKIA" + "QWERTYUIOPASDFGH"                                   # assembled at run time: no key-shaped literal in the source
    card = "4111 " + "1111 1111 1111"
    root = _notebook(tmp_path, ["rows: 3\n", f"aws key {key}\n", f"jane.roe@acme-widgets.io paid with {card}\n"])
    found = _scan(root)
    sec = [f for f in found if f.rule_id == "notebook-output-secret"]
    pii = [f for f in found if f.rule_id == "notebook-output-personal-data"]
    assert len(sec) == 1 and "Cell 3" in sec[0].message and key not in json.dumps([vars(f) for f in found])
    assert len(pii) == 1 and "email address" in pii[0].message and "payment card number" in pii[0].message
    assert "jane.roe" not in json.dumps([vars(f) for f in found])


def test_a_notebook_with_clean_outputs_is_quiet(tmp_path):
    root = _notebook(tmp_path, ["rows: 3\n", "mean 4.2, contact support@example.com\n"])
    assert [f for f in _scan(root) if f.rule_id.startswith("notebook-")] == []


def test_the_rules_run_inside_the_native_security_scan(tmp_path):
    from repomap.core import analyze_repo
    root = FIX / "authz-fail-open" / "bad"
    sec = analyze_repo(root, tmp_path / "cache", security=True, use_cache=False)["security"]
    assert any(f["rule_id"] == "authz-fail-open" for f in sec["findings"])
