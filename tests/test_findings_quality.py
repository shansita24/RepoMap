"""Precision fixes found comparing repomap's output on a real Express repo
(anything-llm) against a manual review: middleware-as-auth, route detection,
static SQL interpolations, operator-controlled sources, and non-production
paths. Each test pins one behaviour and its counter-case, so a fix can't be
a blanket suppression.
"""
from __future__ import annotations

from pathlib import Path

from repomap.core import analyze_repo


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)["security"]


_ROUTES = """
const express = require("express");
const app = express();
app.post("/admin/x", [validatedRequest, flexUserRoleValid([ROLES.admin])], async (req, res) => {
  res.json({});
});
app.get("/open", async (req, res) => { res.json({}); });
const page = cfg.get("page");
app.get("settings");
"""


def test_only_slash_paths_are_routes_and_middleware_counts_as_auth(tmp_path):
    s = _scan(tmp_path, {"server.js": _ROUTES})
    paths = sorted(e["path"] for e in s["endpoints"])
    assert paths == ["/admin/x", "/open"]      # cfg.get("page") / app.get("settings") are not routes
    guarded = {a["endpoint"] for a in s["auth_points"] if a["mechanism"] == "middleware"}
    assert guarded == {"POST /admin/x"}          # /open has no guard, so it stays unguarded
    kinds = {a["kind"] for a in s["auth_points"] if a["mechanism"] == "middleware"}
    assert kinds == {"authorization"}            # flexUserRoleValid names a role check


def test_python_bare_handler_names_are_never_read_as_middleware(tmp_path):
    # Endpoint.handler is the middleware-ARRAY text for JS (`[validatedRequest, ...]`,
    # treesitter.py's _second_arg_text) but just the bare function NAME for Python
    # (python_ast.py's Endpoint(handler=node.name, ...)) -- a handler merely named
    # `login`/`create_session` must not be credited with a guard it doesn't have.
    src = (
        'from fastapi import APIRouter\nrouter = APIRouter()\n\n'
        '@router.post("/login")\n'
        'async def login(): return {}\n\n'
        '@router.post("/session/new")\n'
        'async def create_session(): return {}\n\n'
        '@router.get("/session/{session_id}/history")\n'
        'async def get_session_history(): return {}\n')
    s = _scan(tmp_path, {"routers/auth.py": src})
    guarded = {a["endpoint"] for a in s["auth_points"] if a["mechanism"] == "middleware"}
    assert guarded == set()          # none of these have a real guard, none should be credited


def test_routes_in_test_files_are_not_attack_surface(tmp_path):
    s = _scan(tmp_path, {"server.js": _ROUTES, "__tests__/api.test.js": _ROUTES})
    assert {e["file"] for e in s["endpoints"]} == {"server.js"}


def test_static_template_interpolation_is_not_sqli_but_request_data_is(tmp_path):
    src = """
async function a(connection) {
  return connection.query(`SELECT COUNT(id) FROM "${PGVector.tableName()}"`);
}
async function b(connection, req) {
  return connection.query(`SELECT * FROM t WHERE id = ${req.query.id}`);
}
"""
    s = _scan(tmp_path, {"db.js": src})
    lines = {f["line"] for f in s["findings"] if f["rule_id"] == "sqli"}
    assert 6 in lines            # ${req.query.id} still fires
    assert 3 not in lines        # a no-arg static call spliced in does not


def test_environment_sourced_flow_is_demoted_not_dropped(tmp_path):
    src = """
const fs = require("fs");
const path = require("path");
function load() {
  const dir = process.env.STORAGE_DIR;
  return fs.readFileSync(path.resolve(dir, "x.json"));
}
"""
    s = _scan(tmp_path, {"lib.js": src})
    hits = [f for f in s["findings"] if f["rule_id"] == "path-traversal"]
    assert hits, "the flow must still be recorded"
    assert all(f["severity"] == "low" for f in hits)
    assert any("set by whoever operates" in f["reasoning"] for f in hits)


_SECRET = 'const apiKey = "sk_live_51H8xVkJ2eZvKYlo2C0abcdefghij";\n'


def test_secret_in_test_or_docs_path_is_demoted_but_production_secret_is_not(tmp_path):
    s = _scan(tmp_path, {
        "src/config.js": _SECRET,
        "__tests__/config.test.js": _SECRET,
        "docs/SETUP.md": 'password = "hunter2hunter2xx"\n',
    })
    sev = {f["file"]: f["severity"] for f in s["findings"] if f["rule_id"] == "hardcoded-secret"}
    assert sev["src/config.js"] == "high"
    assert sev["__tests__/config.test.js"] == "low"
    assert sev.get("docs/SETUP.md", "low") == "low"


def test_secret_placeholders_names_and_templated_urls_are_not_secrets():
    from repomap.secrets import scan_file
    not_secrets = [
        "AUTH_TOKEN = 'anythingllm_authToken'",                    # a storage key's name
        'apiKey: "ENTER_ANYTHINGLLM_API_KEY_HERE",',               # fill-me-in
        "<code>postgresql://username:password@host:port/db</code>",  # help text
        "return `postgres://${username}:${password}@${host}`;",    # built from variables
        '"password": "hunter2",',                                  # the canonical doc example
        'apiKey = "not-used"',
        'apiKey: "anythingllm",',                                  # a bare dummy word an
        'secret: "qwertyuiop"',                                    # SDK required non-empty
    ]
    for line in not_secrets:
        assert scan_file("src/x.js", line.encode()) == [], line


def test_real_looking_credentials_are_still_secrets():
    from repomap.secrets import scan_file
    for line in ('db = "postgresql://admin:Zx9!qL2mPw8@10.0.0.5/prod"',
                 'password = "Zx9!qL2mPw8vB"'):
        assert len(scan_file("src/x.js", line.encode())) == 1, line


def test_basename_with_a_test_or_example_word_counts_as_non_production():
    from repomap.securityscan import _is_non_prod
    assert _is_non_prod("server/api/compatibility-test-script.cjs")
    assert _is_non_prod("lib/demo.js") and _is_non_prod("a/config.example.js")
    assert not _is_non_prod("server/latest.js") and not _is_non_prod("src/contest.js")


def test_filename_sanitizer_helpers_suppress_path_traversal(tmp_path):
    src = """
const path = require("path");
const fs = require("fs");
const app = require("express")();
app.get("/f/:filename", async (req, res) => {
  const name = safeFilename(req.params.filename);
  res.send(fs.readFileSync(path.join("/data", name)));
});
app.get("/g/:filename", async (req, res) => {
  const raw = req.params.filename;
  res.send(fs.readFileSync(path.join("/data", raw)));
});
"""
    s = _scan(tmp_path, {"srv.js": src})
    by_line = {f["line"]: f for f in s["findings"] if f["rule_id"] == "path-traversal"}
    safe = [f for l, f in by_line.items() if l == 7]
    unsafe = [f for l, f in by_line.items() if l == 11]
    assert all(f["status"] == "suppressed" for f in safe)
    assert unsafe and all(f["status"] == "reported" and f["severity"] in ("high", "medium")
                          for f in unsafe)


def test_json_parse_source_is_capped_at_medium(tmp_path):
    src = """
const fs = require("fs");
function load(dir) {
  const m = JSON.parse(fs.readFileSync(dir + "/manifest.json", "utf8"));
  fs.writeFileSync(m.out, "x");
}
"""
    s = _scan(tmp_path, {"m.js": src})
    hits = [f for f in s["findings"] if f["source"] == "deserialized-input"
            and f["status"] == "reported"]
    assert hits and all(f["severity"] in ("medium", "low") for f in hits)


def test_env_template_with_uncommented_literal_secret_is_flagged_without_echoing_it(tmp_path):
    (tmp_path / "repo").mkdir()
    tmpl = ('JWT_SECRET="my-random-string-for-seeding" # generate one\n'
            "SIG_KEY='passphrase'\n"
            "#COMMENTED_SECRET=abc\n"
            "EMPTY_TOKEN=\n"
            "API_KEY=${API_KEY}\n"
            "LLM_PROVIDER='openai'\n")
    s = _scan(tmp_path, {".env.example": tmpl, "app.js": "module.exports = 1;\n"})
    hits = [f for f in s["findings"] if f["rule_id"] == "secret-default-in-env-template"]
    assert len(hits) == 1
    f = hits[0]
    assert f["severity"] == "medium"     # not demoted just because the file is named .example
    assert "JWT_SECRET" in f["message"] and "SIG_KEY" in f["message"]
    for leaked in ("my-random-string-for-seeding", "passphrase"):
        assert leaked not in f["message"] + " ".join(f["evidence"]) + f["reasoning"]
    for not_flagged in ("COMMENTED_SECRET", "EMPTY_TOKEN", "API_KEY", "LLM_PROVIDER"):
        assert not_flagged not in f["message"]


def test_env_template_that_comments_its_secrets_out_is_clean(tmp_path):
    s = _scan(tmp_path, {".env.example": "# JWT_SECRET=\n# SIG_KEY=\nSTORAGE_DIR=/x\n",
                         "a.js": "x=1\n"})
    assert not [f for f in s["findings"] if f["rule_id"] == "secret-default-in-env-template"]


# -- containment-guard demotion (a boundary check the taint engine can't see) --

def test_a_nearby_containment_guard_demotes_the_finding(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "upload.js").write_text(
        'const path = require("path");\n'
        'function save(req, res) {\n'
        '  const dest = path.join(BASE, req.body.name);\n'
        '  if (!isWithin(path.resolve(BASE), path.resolve(dest)))\n'
        '    throw new Error("bad path");\n'
        '  fs.writeFileSync(dest, req.body.data);\n'
        '}\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "path-traversal" and f["file"] == "app/upload.js"]
    assert hits and all(f["severity"] == "low" for f in hits)
    assert "isWithin" in hits[0]["reasoning"] or "containment-guard" in hits[0]["reasoning"]


def test_no_nearby_guard_leaves_severity_alone(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "upload.js").write_text(
        'const path = require("path");\n'
        'function save(req, res) {\n'
        '  const dest = path.join(BASE, req.body.name);\n'
        '  fs.writeFileSync(dest, req.body.data);\n'
        '}\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "path-traversal" and f["file"] == "app/upload.js"
           and f["status"] == "reported"]
    assert hits and any(f["severity"] in ("medium", "high", "critical") for f in hits)


def test_js_path_basename_is_recognised_as_a_sanitizer_even_when_prettier_wrapped():
    from repomap.catalog import Catalog
    cat = Catalog()
    for expr in ("path.basename(x)",
                 'path\n  .basename(msg.filename || "file")\n  .replace(/[^\\w.-]/g, "_")'):
        assert cat.match_sanitizer(expr, "javascript") is not None, expr
    # os.path.basename (Python) must still match, unaffected
    assert cat.match_sanitizer("os.path.basename(x)", "python") is not None


def test_basename_sanitizer_clears_a_real_upload_path_traversal_flow(tmp_path):
    # the file-content arg is deliberately NOT derived from the same tainted
    # object as the filename, to isolate this test to the one thing being
    # fixed here (the basename-sanitized PATH) — msg.data alongside msg.filename
    # would separately trip a different, pre-existing taint-engine imprecision
    # (the arg scan matches on the bare "msg" identifier, not per-argument
    # relevance) that this fix does not touch.
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "upload.js").write_text(
        'const path = require("path");\n'
        'function handle(req, res, fileBuffer) {\n'
        '  const msg = JSON.parse(req.body);\n'
        '  const safeName = path\n'
        '    .basename(msg.filename || "file")\n'
        '    .replace(/[^a-zA-Z0-9_.-]/g, "_");\n'
        '  const dest = path.join(UPLOADS_DIR, safeName);\n'
        '  fs.writeFileSync(dest, fileBuffer);\n'
        '}\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "path-traversal" and f["file"] == "app/upload.js"
           and f["status"] == "reported" and f["severity"] in ("medium", "high", "critical")]
    assert hits == []


# -- subprocess without shell=True demotion ----------------------------------

def test_subprocess_run_without_shell_true_is_demoted(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "svc.py").write_text(
        'import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n'
        '@app.route("/query", methods=["POST"])\n'
        'def query():\n'
        '    prompt = request.json.get("message", "")\n'
        '    result = subprocess.run(\n'
        '        ["ollama", "run", "model"],\n'
        '        input=prompt.encode(),\n'
        '        stdout=subprocess.PIPE,\n'
        '    )\n'
        '    return str(result)\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "command-injection" and f["file"] == "app/svc.py"
           and f["status"] == "reported"]
    assert hits and all(f["severity"] == "low" and f["confidence"] <= 0.3 for f in hits)
    assert "no shell" in hits[0]["reasoning"]


def test_subprocess_run_with_shell_true_is_not_demoted(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "svc.py").write_text(
        'import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n'
        '@app.route("/query", methods=["POST"])\n'
        'def query():\n'
        '    name = request.args.get("name", "")\n'
        '    subprocess.run("echo " + name, shell=True)\n'
        '    return "ok"\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "command-injection" and f["file"] == "app/svc.py"
           and f["status"] == "reported"]
    assert hits and any(f["severity"] in ("high", "critical") for f in hits)


def test_os_system_is_never_demoted_it_always_uses_a_shell(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "svc.py").write_text(
        'import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n'
        '@app.route("/query", methods=["POST"])\n'
        'def query():\n'
        '    name = request.args.get("name", "")\n'
        '    os.system("echo " + name)\n'
        '    return "ok"\n', encoding="utf-8")
    m = analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)
    hits = [f for f in m["security"]["findings"]
           if f["rule_id"] == "command-injection" and f["file"] == "app/svc.py"
           and f["status"] == "reported"]
    assert hits and any(f["severity"] in ("high", "critical") for f in hits)
