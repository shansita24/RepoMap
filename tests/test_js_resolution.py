"""JS/TS understanding: namespace-object symbols, `this.m()` resolution, runtime builtins
not counted as unresolved internal calls, taint budget that cannot starve later files, and
the catalog no longer treating `path.extname` / `response.write` as sinks.
"""
from __future__ import annotations

from pathlib import Path

from repomap import taint
from repomap.catalog import Catalog
from repomap.core import analyze_repo


def _scan(tmp_path: Path, files: dict[str, str], *, security: bool = False) -> dict:
    repo = tmp_path / "r"
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache", security=security, use_cache=False)


def _status(m: dict, expr: str, file: str | None = None) -> tuple[str, str | None]:
    c = next(c for c in m["calls"] if c["callee_expr"] == expr and (file is None or c["file"] == file))
    return c["status"], c["callee_symbol"]


_MODEL = '''const prisma = require("../prisma");
const Workspace = {
  get: async function (clause = {}) { return prisma.w.findFirst({ where: clause }); },
  del(id) { return this.get({ id }); },
  arrow: async (a) => a,
  label: "not a function",
};
Legacy.prototype.old = function (q) { return q; };
exports.helper = function (z) { return z; };
module.exports = { Workspace };
'''


def test_namespace_object_members_become_symbols_and_calls_resolve_across_files(tmp_path):
    m = _scan(tmp_path, {
        "models/ws.js": _MODEL,
        "routes.js": 'const { Workspace } = require("./models/ws");\n'
                     "function h(req) { return Workspace.get(req.body); }\n"})
    quals = {(s["qualified_name"], s["kind"]) for s in m["symbols"]}
    assert {("Workspace", "namespace"), ("Workspace.get", "method"), ("Workspace.del", "method"),
            ("Workspace.arrow", "method"), ("Legacy.old", "method"), ("helper", "function")} <= quals
    assert not any(q == "Workspace.label" for q, _ in quals)          # data members are not symbols
    assert _status(m, "Workspace.get", "routes.js") == ("resolved", "Workspace.get")


def test_a_local_object_is_not_a_namespace(tmp_path):
    m = _scan(tmp_path, {"a.js": "function f() { const o = { g() { return 1; } }; return o.g(); }\n"})
    assert not any(s["kind"] == "namespace" for s in m["symbols"])


def test_this_method_resolves_within_its_class_or_namespace_including_private(tmp_path):
    m = _scan(tmp_path, {"a.js": "class K { m() { this.n(); this.#p(); } n() {} #p() {} }\n"
                                 "const W = { a() { return this.b(); }, b() { return 1; } };\n"})
    assert _status(m, "this.n") == ("resolved", "K.n")
    assert _status(m, "this.#p") == ("resolved", "K.#p")
    assert _status(m, "this.b") == ("resolved", "W.b")


def test_this_method_is_not_guessed_when_the_class_lacks_it(tmp_path):
    m = _scan(tmp_path, {"a.js": "class K { m() { this.inherited(); } }\n"})
    assert _status(m, "this.inherited")[0] == "unresolved"


def test_runtime_builtins_are_external_but_repo_symbols_of_the_same_name_win(tmp_path):
    m = _scan(tmp_path, {"a.js": 'function run(list) { console.log(1); JSON.parse("x"); list.map(f); fetch("u"); }\n',
                         "b.js": "function fetch(x) { return x; }\nfunction go() { return fetch(1); }\n"})
    assert _status(m, "console.log")[0] == "external"
    assert _status(m, "JSON.parse")[0] == "external"
    assert _status(m, "list.map")[0] == "external"
    assert _status(m, "fetch", "a.js")[0] == "resolved"     # b.js defines fetch: repo code wins
    assert _status(m, "fetch", "b.js")[0] == "resolved"


def test_import_names_are_captured_for_require_and_es_imports(tmp_path):
    m = _scan(tmp_path, {"a.js": 'const { A, B: C } = require("./x");\nconst Y = require("./y");\n'
                                 'import D, { E as F } from "./z";\n'})
    names = {i["module"]: i["names"] for i in m["imports"]}
    assert names["./x"] == ["A", "B"] and names["./y"] == ["Y"] and names["./z"] == ["D", "E"]


def test_taint_budget_is_per_root_and_truncation_is_reported_not_silent(tmp_path, monkeypatch):
    monkeypatch.setattr(taint, "_ROOT_VISITS", 2)
    chain = ('const fs = require("fs");\nconst app = require("express")();\n'
             'function h4(p) { return fs.readFile(p); }\nfunction h3(p) { return h4(p); }\n'
             'function h2(p) { return h3(p); }\n'
             'function handler(req, res) { return h2(req.query.p); }\n'
             'app.get("/x", handler);\n')
    later = 'const fs = require("fs");\nfunction z() { return fs.readFile(process.env.CFG); }\n'
    m = _scan(tmp_path, {"a.js": chain, "z.js": later}, security=True)
    stats = m["security"]["taint_stats"]
    assert "root-visits" in stats["truncated"]                         # reported, not silent
    assert any(p["file"] == "z.js" for p in m["security"]["data_flow_paths"])   # later file not starved


def test_catalog_path_and_write_sinks_are_precise():
    cat = Catalog()
    for expr in ("path.extname", "path.normalize", "path.basename", "response.write", "res.write",
                 "process.stdout.write", "socket.write"):
        assert cat.match_sink(expr, "javascript") is None, expr
    for expr in ("path.join", "path.resolve", "fs.readFileSync", "fs.writeFileSync", "stream.write"):
        assert cat.match_sink(expr, "javascript") is not None, expr
    assert cat.match_sink("Path", "python") is not None                 # pathlib.Path still a sink
