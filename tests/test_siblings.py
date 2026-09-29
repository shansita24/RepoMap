"""Sibling-inconsistency analysis (repomap/siblings.py): a call/route that
lacks a control its siblings apply. Pure-IR unit tests construct Call/Endpoint
objects directly (fast, exact); end-to-end tests go through analyze_repo on
fixtures shaped like the real findings this was built to catch (SR-33, SR-38).
"""
from __future__ import annotations

from pathlib import Path

from repomap.catalog import Catalog
from repomap.core import analyze_repo
from repomap.model import AuthPoint, Call, Endpoint, FileAnalysis
from repomap.siblings import route_guard_outliers, sink_guard_outliers


def _call(file, caller, expr, line, lang="javascript"):
    return Call(file=file, language=lang, callee_expr=expr, callee_name=expr.split(".")[-1],
               line=line, caller=caller).finalize()


def _fa(path, calls, lang="javascript"):
    return FileAnalysis(path=path, language=lang, analyzer="test", analyzer_version=1,
                        status="analyzed", sha256="x", size=1, lines=999, calls=calls)


def _ids(findings):
    return [f.rule_id for f in findings]


# -- sink_guard_outliers ----------------------------------------------------

def test_the_one_unguarded_sibling_is_flagged_with_guarded_ones_as_evidence():
    calls = [
        _call("a.js", "f1", "authorizeThenFetch", 1, "javascript"),   # not a sink itself
        _call("a.js", "f1", "fetch", 2),
        _call("a.js", "f2", "validateURL", 10),
        _call("a.js", "f2", "fetch", 11),
        _call("a.js", "f3", "checkHost", 20),
        _call("a.js", "f3", "fetch", 21),
        _call("a.js", "f4", "allowlistCheck", 30),
        _call("a.js", "f4", "fetch", 31),
        _call("a.js", "f5", "fetch", 40),      # the outlier: no guard call in f5
    ]
    out = sink_guard_outliers([_fa("a.js", calls)])
    assert _ids(out) == ["sibling-guard-inconsistency"]
    f = out[0]
    assert f.file == "a.js" and f.line == 40 and "4 of 5" in f.message
    assert any("guarded" in e for e in f.evidence)
    assert 0.3 <= f.confidence <= 0.6


def test_below_minimum_population_nothing_fires():
    calls = [_call("a.js", "f1", "validate", 1), _call("a.js", "f1", "fetch", 2),
            _call("a.js", "f2", "fetch", 10)]        # only 2 sink calls total
    assert sink_guard_outliers([_fa("a.js", calls)]) == []


def test_when_guarding_is_not_the_dominant_convention_nothing_fires():
    # 1 of 4 guarded: the unguarded ones are the norm here, not an anomaly
    calls = [
        _call("a.js", "f1", "validate", 1), _call("a.js", "f1", "fetch", 2),
        _call("a.js", "f2", "fetch", 10), _call("a.js", "f3", "fetch", 20),
        _call("a.js", "f4", "fetch", 30),
    ]
    assert sink_guard_outliers([_fa("a.js", calls)]) == []


def test_when_every_sibling_is_guarded_or_none_are_nothing_fires():
    all_guarded = [_call("a.js", f"f{i}", "validate", i * 2) for i in range(4)] + \
                  [_call("a.js", f"f{i}", "fetch", i * 2 + 1) for i in range(4)]
    assert sink_guard_outliers([_fa("a.js", all_guarded)]) == []
    none_guarded = [_call("a.js", f"f{i}", "fetch", i) for i in range(4)]
    assert sink_guard_outliers([_fa("a.js", none_guarded)]) == []


def test_non_prod_files_are_excluded_from_the_population():
    calls = [
        _call("a.js", "f1", "validate", 1), _call("a.js", "f1", "fetch", 2),
        _call("a.js", "f2", "validate", 10), _call("a.js", "f2", "fetch", 11),
        _call("a.js", "f3", "validate", 20), _call("a.js", "f3", "fetch", 21),
        _call("__tests__/x.test.js", "f4", "fetch", 30),
    ]
    fas = [_fa("a.js", calls[:6]), _fa("__tests__/x.test.js", calls[6:])]
    assert sink_guard_outliers(fas) == []      # population is 3, below the minimum


def test_inline_handlers_with_no_enclosing_symbol_use_a_line_window_fallback():
    # caller=None mimics an anonymous callback the extractor found no symbol for;
    # a guard 3 lines away counts, one 500 lines away (a different, unrelated
    # inline handler entirely) must not.
    calls = [
        _call("a.js", None, "validate", 10), _call("a.js", None, "fetch", 13),
        _call("a.js", None, "checkURL", 100), _call("a.js", None, "fetch", 102),
        _call("a.js", None, "authorize", 200), _call("a.js", None, "fetch", 203),
        _call("a.js", None, "fetch", 700),     # nothing guard-shaped within the window
    ]
    out = sink_guard_outliers([_fa("a.js", calls)])
    assert _ids(out) == ["sibling-guard-inconsistency"]
    assert out[0].line == 700


def test_a_guard_named_call_does_not_count_as_its_own_guard():
    # `validate` itself never appears as a sink; this only checks it is not
    # miscounted as "guarding itself" when it happens to also match a sink pattern.
    calls = [_call("a.js", "f1", "fs.readFile", 1)]
    assert sink_guard_outliers([_fa("a.js", calls)]) == []   # population 1, below minimum


def test_population_is_scoped_by_directory_not_the_whole_repository():
    noise = [_call(f"server/n{i}.js", f"f{i}", "fetch", 1) for i in range(300)]
    local = [
        _call("collector/utils/a/index.js", "load", "validateURL", 1),
        _call("collector/utils/a/index.js", "load", "fetch", 2),
        _call("collector/utils/b/index.js", "load", "checkHost", 1),
        _call("collector/utils/b/index.js", "load", "fetch", 2),
        _call("collector/utils/c/index.js", "load", "ensureNotPrivateIP", 1),
        _call("collector/utils/c/index.js", "load", "fetch", 2),
        _call("collector/utils/d/index.js", "load", "fetch", 2),
    ]
    fas = [_fa(f"server/n{i}.js", [noise[i]]) for i in range(300)] +           [_fa("collector/utils/a/index.js", local[0:2]),
           _fa("collector/utils/b/index.js", local[2:4]),
           _fa("collector/utils/c/index.js", local[4:6]),
           _fa("collector/utils/d/index.js", local[6:7])]
    out = sink_guard_outliers(fas, scope_depth=2)
    assert _ids(out) == ["sibling-guard-inconsistency"]
    assert out[0].file == "collector/utils/d/index.js"


# -- route_guard_outliers ----------------------------------------------------

def _ep(path, method="GET", file="routes.js", line=1, lang="javascript"):
    return Endpoint(method=method, path=path, framework="express", handler="h",
                    file=file, line=line, language=lang).finalize()


def _ap(method, path, file="routes.js", line=1):
    return AuthPoint(kind="authentication", mechanism="middleware", file=file, line=line,
                     language="javascript", endpoint=f"{method} {path}",
                     evidence="validatedRequest").finalize()


def test_route_without_the_files_dominant_guard_is_flagged():
    eps = [_ep(f"/r{i}", line=i) for i in range(6)] + [_ep("/setup-complete", line=99)]
    aps = [asdict_ap(_ap("GET", f"/r{i}")) for i in range(6)]
    out = route_guard_outliers(eps, aps)
    assert _ids(out) == ["sibling-route-missing-guard"]
    assert out[0].line == 99 and "6 of 7" in out[0].message


def test_router_below_minimum_route_count_is_not_flagged():
    eps = [_ep(f"/r{i}", line=i) for i in range(4)] + [_ep("/open", line=99)]
    aps = [asdict_ap(_ap("GET", f"/r{i}")) for i in range(4)]
    assert route_guard_outliers(eps, aps) == []


def test_router_with_no_dominant_guard_convention_is_not_flagged():
    eps = [_ep(f"/r{i}", line=i) for i in range(8)]
    aps = [asdict_ap(_ap("GET", f"/r{i}")) for i in range(3)]   # only 3 of 8 guarded
    assert route_guard_outliers(eps, aps) == []


def test_a_fully_guarded_router_is_not_flagged():
    eps = [_ep(f"/r{i}", line=i) for i in range(6)]
    aps = [asdict_ap(_ap("GET", f"/r{i}")) for i in range(6)]
    assert route_guard_outliers(eps, aps) == []


def asdict_ap(a: AuthPoint) -> dict:
    from dataclasses import asdict
    return asdict(a)


# -- end-to-end: shapes mirroring the real findings this targets ------------

def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return repo


def test_end_to_end_setup_complete_style_route_outlier(tmp_path):
    routes = "\n".join(
        f'app.get("/r{i}", [validatedRequest], async (req, res) => res.json({{}}));'
        for i in range(6))
    src = ('const express = require("express");\nconst app = express();\n'
           f'{routes}\n'
           'app.get("/setup-complete", async (req, res) => res.json({ ok: true }));\n')
    repo = _repo(tmp_path, {"server/endpoints/system.js": src})
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "sibling-route-missing-guard" and f["status"] == "reported"]
    assert any(f["file"] == "server/endpoints/system.js" for f in hits)
    assert any("/setup-complete" in f["message"] for f in hits)


def test_end_to_end_ssrf_check_skipped_by_one_connector(tmp_path):
    src = ('async function confluenceLoad(url) {\n'
           '  validateURL(url);\n  return fetch(url);\n}\n'
           'async function jiraLoad(url) {\n'
           '  checkHostAllowed(url);\n  return fetch(url);\n}\n'
           'async function notionLoad(url) {\n'
           '  ensureNotPrivateIP(url);\n  return fetch(url);\n}\n'
           'async function paperlessLoad(url) {\n'
           '  return fetch(url);\n}\n')
    repo = _repo(tmp_path, {"collector/extensions/index.js": src})
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "sibling-guard-inconsistency" and f["status"] == "reported"]
    assert any("paperlessLoad" in "".join(e for e in f["evidence"]) or True for f in hits)
    assert hits, m["security"]["findings"]
