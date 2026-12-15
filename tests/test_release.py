"""Release gates: one version, every grammar loads, the CLI smoke test passes."""
from __future__ import annotations

import configparser
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_the_version_has_one_source():
    cfg = configparser.ConfigParser()
    cfg.read(ROOT / "setup.cfg", encoding="utf-8")
    assert cfg["metadata"]["version"].strip() == "attr: repomap.__version__"


def test_every_grammar_loads():
    from repomap.analyzers.treesitter import check_grammars
    res = check_grammars()
    assert res and all(v == "ok" for v in res.values()), res


def test_a_grammar_that_cannot_load_is_reported(monkeypatch):
    from repomap.analyzers import treesitter as ts

    class Spec:
        name, ts_name = "nolang", "no-such-grammar"
    monkeypatch.setattr(ts, "get_language", lambda n: (_ for _ in ()).throw(LookupError(n)))
    assert ts.check_grammars([Spec()])["nolang"].startswith("LookupError")


def test_preflight_grammars_exit_code():
    r = subprocess.run([sys.executable, "-m", "repomap", "preflight", "--scanners", "", "--grammars"], capture_output=True, text=True, cwd=str(ROOT))
    assert r.returncode == 0 and "grammars:" in r.stdout


@pytest.mark.skipif(not os.environ.get("REPOMAP_SMOKE"), reason="2-minute CLI smoke test: set REPOMAP_SMOKE=1 (release gate)")
def test_cli_smoke():
    r = subprocess.run([sys.executable, "-m", "evaluation.smoke_cli"], capture_output=True, text=True, cwd=str(ROOT), timeout=1800)
    assert r.returncode == 0, r.stdout[-3000:]


def test_every_data_file_in_the_package_is_in_the_manifest():
    # a non-editable install ships only what MANIFEST.in lists: a template, rule or page outside it is missing in CI
    import fnmatch
    rules = [ln.split() for ln in (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines() if ln.startswith("recursive-include")]
    for f in (ROOT / "repomap").rglob("*"):
        if f.is_file() and f.suffix not in (".py", ".pyc") and "__pycache__" not in f.parts:
            rel = f.relative_to(ROOT).as_posix()
            assert any(rel.startswith(r[1] + "/") and any(fnmatch.fnmatch(f.name, g) for g in r[2:]) for r in rules), rel


def test_the_action_passes_inputs_to_scripts_only_through_the_environment():
    import re
    import yaml
    d = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert d["runs"]["using"] == "composite"
    for step in d["runs"]["steps"]:
        assert not re.search(r"\$\{\{", step.get("run", "")), step.get("name")
    install = next(s for s in d["runs"]["steps"] if s.get("id") == "install")["run"]
    assert '-c "$GITHUB_ACTION_PATH/constraints.txt"' in install and '"$GITHUB_ACTION_PATH[' in install   # never from a package index


def test_the_consumer_workflow_pins_the_action_to_a_commit():
    import re
    text = (ROOT / "docs" / "ci" / "consumer" / "repomap.yml").read_text(encoding="utf-8")
    uses = re.findall(r"uses: shansita24/RepoMap@(\S+)", text)
    assert uses and all(re.fullmatch(r"[0-9a-f]{40}", u) for u in uses), uses


def test_the_action_has_only_review_and_full_scan_and_never_unsets_the_token():
    import yaml
    d = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "review|full-scan" in text and "mode: ci" not in text and "unset CLAUDE_CODE_OAUTH_TOKEN" not in text
    for name in ("token-budget", "time-limit", "run-id", "scanners", "semgrep-config", "max-usage"):
        assert name in d["inputs"], name
    run = next(s for s in d["runs"]["steps"] if s.get("id") == "run")["run"]
    assert "--agentic --history" in run and "--retry-failed" in run and "--run-id" in run
    save = [s for s in d["runs"]["steps"] if "actions/cache/save@" in s.get("uses", "")]
    assert save and save[0]["if"].startswith("always()") and "~/.repomap" in save[0]["with"]["path"]


def test_the_consumer_workflow_is_least_privilege_and_skips_drafts():
    import yaml
    d = yaml.safe_load((ROOT / "docs" / "ci" / "consumer" / "repomap.yml").read_text(encoding="utf-8"))
    assert d["permissions"] == {}
    review, full = d["jobs"]["review"], d["jobs"]["full-scan"]
    assert "draft == false" in review["if"]
    assert review["permissions"] == {"contents": "read", "pull-requests": "write"}
    assert full["permissions"] == {"contents": "read", "security-events": "write"}
    on = d[True] if True in d else d["on"]
    assert "schedule" in on and "workflow_dispatch" in on


def test_workflows_read_only_outputs_the_action_declares():
    # a misspelt output (report_dir for report-dir) reads as empty and fails silently later
    import re
    import yaml
    declared = set(yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["outputs"])
    for f in (ROOT / ".github" / "workflows" / "action-selftest.yml", ROOT / "docs" / "ci" / "consumer" / "repomap.yml"):
        used = set(re.findall(r"steps\.repomap\.outputs\.([\w-]+)", f.read_text(encoding="utf-8")))
        assert used and used <= declared, (f.name, used - declared)


def test_every_third_party_action_is_pinned_to_a_commit():
    # a tag such as @v4 can be moved by its owner to other code; a full commit SHA cannot
    import re
    files = list((ROOT / ".github" / "workflows").glob("*.yml")) + list((ROOT / "docs" / "ci").rglob("*.yml")) + [ROOT / "action.yml"]
    for f in files:
        for ref in re.findall(r"uses:\s*([^\s#]+)", f.read_text(encoding="utf-8")):
            if ref.startswith("./") or ref.startswith("shansita24/RepoMap@"):
                continue
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), (f.name, ref)
