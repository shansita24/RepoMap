"""Source patterns: framework gating, case sensitivity, string literals."""
import textwrap
from pathlib import Path

from repomap.catalog import Catalog, SourceScope, blank_string_literals
from repomap.core import analyze_repo

CAT = Catalog()
NONE = SourceScope(frozenset(), {}, frozenset())


def _scope(repo=(), **file):
    return SourceScope(frozenset(repo), {fw: frozenset(n) for fw, n in file.items()}, frozenset())


def test_fastapi_params_need_the_file_to_import_them():
    fastapi = _scope({"fastapi"}, fastapi={"Query", "Path"})
    assert CAT.match_source("Query(None)", "python", fastapi).id == "src.http.fastapi"
    assert CAT.match_source("Path(...)", "python", fastapi).id == "src.http.fastapi"
    assert CAT.match_source("Body(...)", "python", fastapi) is None          # not imported from fastapi
    assert CAT.match_source("Path(p)", "python", _scope({"fastapi"})) is None  # another file imports fastapi
    assert CAT.match_source("path(p)", "python", fastapi) is None             # case-sensitive
    assert CAT.match_source("query(q)", "python") is None


def test_fastapi_path_shadowed_by_pathlib_is_not_a_source():
    both = SourceScope(frozenset({"fastapi"}), {"fastapi": frozenset({"Query", "Path"})}, frozenset({"Path"}))
    assert CAT.match_source("Path(p)", "python", both) is None
    assert CAT.match_source("Query(None)", "python", both).id == "src.http.fastapi"


def test_fastapi_module_import_matches_qualified_calls_only():
    mod = _scope({"fastapi"}, fastapi={""})
    assert CAT.match_source("fastapi.Query(None)", "python", mod).id == "src.http.fastapi"
    assert CAT.match_source("pathlib.Path(p)", "python", mod) is None


def test_repo_scoped_frameworks_yield_to_a_competing_framework_only():
    assert CAT.match_source("request.args.get('q')", "python", _scope({"flask"})).id == "src.http.flask"
    assert CAT.match_source("request.path", "python", _scope({"django"})).id == "src.http.django.metadata"
    assert CAT.match_source("request.args.get('q')", "python", _scope({"django"})) is None
    # no framework detected (a serverless handler, a helper given `request`): not evidence against it
    assert CAT.match_source("request.args.get('q')", "python", NONE).id == "src.http.flask"
    assert CAT.match_source("req.query.id", "javascript", NONE).id == "src.http.express"
    assert CAT.match_source("request.args", "python").id == "src.http.flask"    # no scope: ungated


def test_file_upload_needs_the_request():
    assert CAT.match_source("fn.file", "python") is None
    assert CAT.match_source("req.file", "javascript").id == "src.file-upload"
    assert CAT.match_source("self.request.files['f']", "python", _scope({"fastapi"})).id == "src.file-upload"


def test_sources_inside_plain_string_literals_do_not_count():
    assert CAT.match_source("write_text('x = request.args.get(1)')", "python") is None
    assert CAT.match_source('f"{request.args[0]}"', "python").id == "src.http.flask"
    assert CAT.match_source("`${req.query.id}`", "javascript").id == "src.http.express"
    assert CAT.match_source("'req.query.id'", "javascript") is None


def test_blank_string_literals():
    assert blank_string_literals('a("b", \'c\') + d', "python") == "a(\"\", '') + d"
    assert blank_string_literals('"""x"y""" + z', "python") == '"""""" + z'
    assert blank_string_literals("'abc", "python") == "'"
    assert blank_string_literals('"$_GET[x]"', "php") == '"$_GET[x]"'


def test_unresolved_tainted_calls_come_from_framework_code_only(tmp_path: Path):
    files = {
        "tool.py": """
            from pathlib import Path

            def load(fn):
                p = Path(fn.file)
                helper(p)
        """,
        "api.py": """
            from fastapi import FastAPI, Query

            def search(q=None):
                term = Query(None)
                helper(term)
        """,
    }
    for name, src in files.items():
        (tmp_path / name).write_text(textwrap.dedent(src), "utf-8")
    model = analyze_repo(tmp_path, tmp_path / ".cache", security=True)
    rules = {(d["file"], d["source_rule"]) for d in model["security"]["unresolved_tainted_calls"]}
    assert ("api.py", "src.http.fastapi") in rules
    assert not any(f == "tool.py" for f, _ in rules)
