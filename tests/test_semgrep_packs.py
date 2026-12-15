"""Semgrep rule packs (repomap/external/semgrep_packs.py): registry packs picked by language, downloaded once into a cache, used from the cache
when the registry cannot be reached, and always handed to Semgrep as local files with metrics off. No test reaches the network: the fetcher is
a stand-in that serves canned packs or fails like an unreachable host."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from repomap.external import semgrep_packs as SP
from repomap.triage import scanners as S

PACK = {"rules": [{"id": "demo-eval", "languages": ["python"], "severity": "ERROR", "message": "eval of input", "pattern": "eval(...)"}]}


class Fetcher:
    """Serves a canned pack for every URL, or raises like an unreachable registry; records what it was asked for."""

    def __init__(self, body: bytes | None = None, fail: Exception | None = None):
        self.body, self.fail, self.urls = (json.dumps(PACK).encode() if body is None else body), fail, []

    def __call__(self, url: str, timeout: float) -> bytes:
        self.urls.append(url)
        if self.fail:
            raise self.fail
        return self.body


def env(tmp_path: Path, **extra) -> dict:
    return {"REPOMAP_SEMGREP_CACHE": str(tmp_path / "cache"), **extra}


def test_registry_packs_follow_the_languages_in_the_repository():
    assert SP.packs_for({"python", "typescript"}) == ["p/default", "p/secrets", "p/security-audit", "p/python", "p/typescript"]
    assert SP.packs_for({"java", "go", "javascript"})[3:] == ["p/javascript", "p/java", "p/go"]
    assert SP.packs_for({"ruby"}) == list(SP.BASE_PACKS)
    assert SP.packs_for(()) == list(SP.BASE_PACKS)


def test_languages_come_from_file_names_when_there_is_no_index(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "b.ts").write_text("let x = 1\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "c.go").write_text("package c\n")
    langs = SP.repo_languages(tmp_path)
    assert {"python", "typescript"} <= langs and "go" not in langs
    assert SP.repo_languages(tmp_path, {"files": [{"language": "java"}]}) == {"java"}


def test_a_downloaded_pack_is_cached_and_reused_without_another_download(tmp_path):
    f = Fetcher()
    res = SP.resolve("registry", languages={"python"}, fetcher=f, env=env(tmp_path), now=1000.0)
    assert res.mode == "registry" and res.reachable is True and res.notes == []
    assert f.urls == [SP.REGISTRY_URL + p for p in ("p/default", "p/secrets", "p/security-audit", "p/python")]
    assert all(Path(c).is_file() and Path(c).parent == tmp_path / "cache" for c in res.configs)
    assert [p.source for p in res.packs] == ["registry"] * 4 and res.packs[0].rules == 1
    meta = json.loads((tmp_path / "cache" / "p_python.meta.json").read_text())
    assert meta["pack"] == "p/python" and meta["rules"] == 1 and len(meta["sha256"]) == 64
    again = SP.resolve("registry", languages={"python"}, fetcher=f, env=env(tmp_path), now=1000.0 + 3600)
    assert len(f.urls) == 4 and [p.source for p in again.packs] == ["cache"] * 4 and again.reachable is None
    assert again.configs == res.configs


def test_an_old_cache_is_refreshed_and_an_unreachable_registry_falls_back_to_it(tmp_path):
    SP.resolve("registry", fetcher=Fetcher(), env=env(tmp_path), now=0.0)
    down = Fetcher(fail=OSError("Connection refused"))
    res = SP.resolve("registry", fetcher=down, env=env(tmp_path), now=5 * 86400.0)
    assert len(down.urls) == 3 and res.reachable is False
    assert [p.source for p in res.packs] == ["stale-cache"] * 3 and len(res.configs) == 3
    assert any("not refreshed" in n and "5.0 days old" in n for n in res.notes)


def test_with_no_cache_and_no_registry_the_bundled_pack_runs_and_the_run_says_so(tmp_path):
    res = SP.resolve(None, languages={"python"}, fetcher=Fetcher(fail=OSError("blocked")), env=env(tmp_path), now=0.0)
    assert res.configs == [str(SP.LOCAL_PACK)] and res.reachable is False
    assert all(p.source == "missing" for p in res.packs[:-1]) and res.packs[-1].source == "local"
    assert any("bundled pack only" in n for n in res.notes) and any("p/python" in n for n in res.notes)


def test_an_answer_that_is_not_a_pack_never_replaces_a_good_cached_copy(tmp_path):
    SP.resolve(["p/python"], fetcher=Fetcher(), env=env(tmp_path), now=0.0)
    res = SP.resolve(["p/python"], fetcher=Fetcher(body=b"<html>maintenance</html>"), env=env(tmp_path), now=3 * 86400.0)
    assert res.packs[0].source == "stale-cache" and "not a rule pack" in res.packs[0].error
    assert json.loads(Path(res.configs[0]).read_text()) == PACK
    with pytest.raises(ValueError):
        SP.parse_pack(b'{"rules": []}')
    assert SP.parse_pack(json.dumps({"rule_config": json.dumps(PACK)}).encode()) == PACK


def test_offline_mode_never_downloads(tmp_path):
    f = Fetcher()
    res = SP.resolve("registry", fetcher=f, env=env(tmp_path, REPOMAP_SEMGREP_OFFLINE="1"), now=0.0)
    assert f.urls == [] and res.configs == [str(SP.LOCAL_PACK)]


def test_local_mode_is_the_bundled_pack_with_no_network(tmp_path):
    f = Fetcher()
    res = SP.resolve("local", languages={"python"}, fetcher=f, env=env(tmp_path))
    assert res.mode == "local" and res.configs == [str(SP.LOCAL_PACK)] and f.urls == []


def test_a_custom_list_keeps_paths_and_caches_registry_ids(tmp_path):
    rules = tmp_path / "mine.yml"
    rules.write_text("rules: []\n")
    f = Fetcher()
    res = SP.resolve(f"{rules}, p/flask", fetcher=f, env=env(tmp_path), now=0.0)
    assert res.mode == "custom" and res.configs[0] == str(rules) and res.configs[1].endswith("p_flask.json")
    assert f.urls == [SP.REGISTRY_URL + "p/flask"]


def test_config_auto_is_replaced_because_it_needs_metrics_on(tmp_path):
    res = SP.resolve("auto", fetcher=Fetcher(), env=env(tmp_path), now=0.0)
    assert res.mode == "registry" and "auto" not in res.configs and any("metrics on" in n for n in res.notes)


def test_a_mirror_can_stand_in_for_the_registry(tmp_path):
    f = Fetcher()
    SP.resolve(["p/go"], fetcher=f, env=env(tmp_path, REPOMAP_SEMGREP_REGISTRY="https://mirror.example/c"), now=0.0)
    assert f.urls == ["https://mirror.example/c/p/go"]


# ---------------------------------------------------------------------------
# the scanners Semgrep is run from
# ---------------------------------------------------------------------------

def _record():
    seen = []

    def runner(argv, timeout, cwd=None):
        seen.append(argv)
        return 0, json.dumps({"results": [], "paths": {"scanned": ["a.py"]}}), ""
    return runner, seen


def test_the_pipeline_scanner_gives_semgrep_only_local_files_and_metrics_off(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text("eval(input())\n")
    monkeypatch.setenv("REPOMAP_SEMGREP_OFFLINE", "0")
    runner, seen = _record()
    f = Fetcher()
    rep = S.run_scanners(tmp_path / "repo", ("semgrep",), runner=runner, semgrep_fetcher=f)
    argv = seen[-1]
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert argv[argv.index("--metrics") + 1] == "off"
    assert configs and all(Path(c).is_file() for c in configs) and not any(c.startswith(("p/", "r/")) or c == "auto" for c in configs)
    diag = rep.diagnostics["semgrep"]
    assert diag.rulesets == ["p/default", "p/secrets", "p/security-audit", "p/python"] and diag.packs["registry_reachable"] is True


def test_the_default_offline_with_an_empty_cache_runs_the_bundled_pack_and_notes_it(tmp_path):
    runner, seen = _record()
    rep = S.run_scanners(tmp_path, ("semgrep",), runner=runner)
    assert str(SP.LOCAL_PACK) in seen[-1]
    assert any("bundled pack only" in n for n in rep.diagnostics["semgrep"].notes)


def test_semgrep_rules_come_from_arguments_then_environment_then_the_default(tmp_path, monkeypatch):
    rules = tmp_path / "r.yml"
    rules.write_text("rules: []\n")
    runner, seen = _record()
    monkeypatch.setenv("REPOMAP_SEMGREP_CONFIG", str(rules))
    S.run_scanners(tmp_path, ("semgrep",), runner=runner)
    assert str(rules) in seen[-1] and str(SP.LOCAL_PACK) not in seen[-1]
    S.run_scanners(tmp_path, ("semgrep",), runner=runner, semgrep_config=("local",))
    assert str(SP.LOCAL_PACK) in seen[-1] and str(rules) not in seen[-1]


def test_the_external_adapter_uses_the_same_packs(tmp_path, monkeypatch):
    from repomap.external import semgrep as ES
    (tmp_path / "a.py").write_text("x = 1\n")
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"results": [], "paths": {"scanned": ["a.py"]}}), "")
    monkeypatch.setattr(ES.subprocess, "run", fake_run)
    import repomap.external.base as EB
    monkeypatch.setattr(EB.shutil, "which", lambda b: "/bin/" + b)
    found, diag = ES.SemgrepScanner().run(tmp_path, config=None)
    cmd = calls[-1]
    assert "--metrics=off" in cmd and str(SP.LOCAL_PACK) in cmd          # offline in tests: the bundled pack, and the diagnostic says why
    assert diag.rulesets == ["local"] and any("bundled pack only" in n for n in diag.notes)


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------

def test_preflight_reports_reachability_packs_and_cache_age(tmp_path):
    from repomap import preflight as P
    e = env(tmp_path)
    h = P.check_semgrep_registry(None, ("python",), fetcher=Fetcher(), env=e)
    assert h.ok and not h.required and "registry reachable" in h.detail and "p/python: registry (1 rules" in h.detail
    assert h.version == "4/4 packs" and h.extra["registry_reachable"] is True
    h2 = P.check_semgrep_registry(None, ("python",), fetcher=Fetcher(fail=OSError("blocked")), env=e)
    assert h2.ok and "registry not asked" in h2.detail and "cached 0.0 h ago" in h2.detail
    h3 = P.check_semgrep_registry(None, (), fetcher=Fetcher(fail=OSError("blocked")), env=env(tmp_path / "other"))
    assert not h3.ok and "registry NOT reachable" in h3.detail and not P.failing([h3])
    assert "DEGRADED (optional)" in h3.line()
    assert P.check_semgrep_registry("local").ok


# ---------------------------------------------------------------------------
# the real Semgrep, when it is installed
# ---------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_real_semgrep_runs_a_cached_pack_with_metrics_off_and_no_network(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text("x = input()\neval(x)\n")
    monkeypatch.setenv("REPOMAP_SEMGREP_OFFLINE", "0")
    SP.resolve(["p/demo"], fetcher=Fetcher(), env={"REPOMAP_SEMGREP_CACHE": str(Path(__import__("os").environ["REPOMAP_SEMGREP_CACHE"]))})
    monkeypatch.setenv("REPOMAP_SEMGREP_OFFLINE", "1")                     # the registry is now out of reach: the cached pack must still run
    rep = S.run_scanners(tmp_path / "repo", ("semgrep",), semgrep_config=("p/demo",))
    assert rep.errors == {} and [f.rule_id.rsplit(".", 1)[-1] for f in rep.findings] == ["demo-eval"]
    assert rep.diagnostics["semgrep"].packs["packs"][0]["source"] == "cache"
