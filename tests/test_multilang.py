"""Multi-language extraction against the mixed-language `poly` fixture."""
from pathlib import Path

import pytest

from repomap.core import analyze_repo

FIXTURE = Path(__file__).parent / "fixtures" / "poly"


@pytest.fixture(scope="module")
def model(tmp_path_factory):
    cache = tmp_path_factory.mktemp("cache")
    return analyze_repo(FIXTURE, cache)


def _syms(model, language):
    return {s["qualified_name"]: s for s in model["symbols"] if s["language"] == language}


def test_all_tier1_languages_analyzed(model):
    cov = {c["language"]: c for c in model["coverage"]}
    for lang in ("python", "javascript", "typescript", "java", "go",
                 "rust", "c", "cpp", "csharp", "php"):
        assert cov[lang]["status"] == "working", f"{lang} not working: {cov[lang]}"
        assert cov[lang]["analyzed"] >= 1


def test_language_detection_and_parser_selection(model):
    by_lang = {}
    for f in model["files"]:
        by_lang.setdefault(f["language"], set()).add(f["analyzer"])
    assert by_lang["python"] == {"python-ast"}
    assert by_lang["go"] == {"tree-sitter"}
    assert by_lang["typescript"] == {"tree-sitter"}


def test_python(model):
    s = _syms(model, "python")
    assert s["get_user"]["kind"] == "function"
    assert s["Service.load"]["kind"] == "method"
    assert s["Service.load"]["parent"] == "Service"


def test_typescript(model):
    s = _syms(model, "typescript")
    assert s["UserService"]["kind"] == "class"
    assert s["UserService.getUser"]["kind"] == "method"
    assert "User" in s and s["User"]["kind"] == "interface"


def test_java(model):
    s = _syms(model, "java")
    assert "com.acme.backend.Svc" in s
    assert s["com.acme.backend.Svc.getUser"]["kind"] == "method"
    assert s["com.acme.backend.Repo"]["kind"] == "interface"
    assert s["com.acme.backend.Role"]["kind"] == "enum"


def test_go(model):
    s = _syms(model, "go")
    assert s["main.User"]["kind"] == "struct"
    assert s["main.User.Greet"]["kind"] == "method"       # receiver -> parent
    assert s["main.main"]["kind"] == "function"


def test_rust(model):
    s = _syms(model, "rust")
    assert s["Cache"]["kind"] == "struct"
    assert s["Store"]["kind"] == "trait"
    assert s["Cache.new"]["parent"] == "Cache"            # impl block nesting


def test_c_and_cpp(model):
    c = _syms(model, "c")
    assert c["add"]["kind"] == "function"
    assert c["Buffer"]["kind"] == "struct"
    cpp = _syms(model, "cpp")
    assert cpp["engine"]["kind"] == "namespace"
    assert cpp["engine.Runner"]["kind"] == "class"


def test_csharp(model):
    s = _syms(model, "csharp")
    assert s["Acme.Svc.UserController"]["kind"] == "class"
    assert s["Acme.Svc.IRepo"]["kind"] == "interface"
    assert s["Acme.Svc.User"]["kind"] == "record"


def test_php(model):
    s = _syms(model, "php")
    assert s["UserController"]["kind"] == "class"
    assert s["UserController.getUser"]["kind"] == "method"


def test_imports_classified(model):
    kinds = {(i["file"], i["module"]): i["kind"] for i in model["imports"]}
    assert kinds[("backend/app.py", ".db")] == "internal"
    assert kinds[("backend/db.py", "sqlite3")] == "stdlib"
    assert kinds[("svc/main.go", "net/http")] == "stdlib"
    assert kinds[("frontend/user.service.ts", "express")] == "external"


def test_endpoints_multiframework(model):
    got = {(e["framework"], e["method"], e["path"]) for e in model["endpoints"]}
    assert ("flask", "GET", "/users/<int:uid>") in got
    assert ("spring", "GET", "/api/users/{id}") in got
    assert ("express", "POST", "/login") in got
    assert ("laravel", "GET", "/users/{id}") in got
    assert any(fw == "net/http" for fw, _, _ in got)
    assert any(fw == "aspnet" for fw, _, _ in got)


def test_calls_not_fabricated(model):
    # every resolved edge points at a real symbol in the SAME language
    sym_by_lang = {}
    for s in model["symbols"]:
        sym_by_lang.setdefault(s["language"], set()).add(s["qualified_name"])
    for e in model["call_edges"]:
        assert e["callee"] in sym_by_lang[e["language"]]
    # unresolved calls are kept, not dropped
    assert model["statistics"]["calls_by_status"].get("unresolved", 0) > 0


def test_security_relevant_locations(model):
    subs = {s["subcategory"] for s in model["security_locations"]}
    assert "sql-execution" in subs        # db.py f-string execute, Api.cs SqlCommand
    assert "command-execution" in subs    # Runtime.exec, exec.Command, system(), shell_exec
    assert "http-request" in subs         # endpoint handlers
    for s in model["security_locations"]:
        assert s["category"] in ("source", "sink")


def test_mixed_repo_stats(model):
    st = model["statistics"]
    assert st["files_analyzed"] >= 11
    # Kotlin has no exact analyzer; it's unsupported unless the ctags breadth
    # tier is available on this machine, in which case it becomes analyzed.
    from repomap.analyzers.ctags import _ctags_bin
    assert st["files_unsupported"] == (0 if _ctags_bin() else 1)
    assert len(st["languages_detected"]) >= 10
