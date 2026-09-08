import textwrap
from pathlib import Path

from repomap.core import analyze_repo


def _w(root: Path, rel: str, body: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body), encoding="utf-8")


def test_incremental_cache(tmp_path: Path):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "pkg/__init__.py", "")
    _w(repo, "pkg/a.py", "from pkg import b\n\ndef fa():\n    return b.fb()\n")
    _w(repo, "pkg/b.py", "def fb():\n    return 1\n")

    m1 = analyze_repo(repo, cache)
    assert m1["analysis"]["cache"]["parsed"] == 3
    assert m1["analysis"]["cache"]["cached"] == 0

    m2 = analyze_repo(repo, cache)
    assert m2["analysis"]["cache"]["parsed"] == 0
    assert m2["analysis"]["cache"]["cached"] == 3

    _w(repo, "pkg/b.py", "def fb():\n    return 2  # changed\n")
    m3 = analyze_repo(repo, cache)
    assert m3["analysis"]["cache"]["parsed"] == 1
    assert m3["analysis"]["cache"]["cached"] == 2

    (repo / "pkg" / "a.py").unlink()
    m4 = analyze_repo(repo, cache)
    assert m4["analysis"]["cache"]["pruned"] == 1


def test_analyzer_version_invalidates(tmp_path: Path, monkeypatch):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "m.py", "def f():\n    return 1\n")
    analyze_repo(repo, cache)

    from repomap.analyzers.python_ast import PythonAstAnalyzer
    monkeypatch.setattr(PythonAstAnalyzer, "version", PythonAstAnalyzer.version + 1)
    # registry caches instances — rebuild it
    from repomap.analyzers import registry
    registry._analyzers.cache_clear()
    registry._index.cache_clear()

    m = analyze_repo(repo, cache)
    assert m["analysis"]["cache"]["parsed"] == 1  # re-parsed despite unchanged content


def test_import_graph_and_cycle(tmp_path: Path):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "app/__init__.py", "")
    _w(repo, "app/main.py", "from app import db\nimport app.util\n")
    _w(repo, "app/db.py", "from app import util\n")
    _w(repo, "app/util.py", "x = 1\n")
    m = analyze_repo(repo, cache)
    edges = m["import_graph"]["edges"]
    assert "app/db.py" in edges["app/main.py"]
    assert "app/util.py" in edges["app/main.py"]

    _w(repo, "c/__init__.py", "")
    _w(repo, "c/x.py", "from c import y\n")
    _w(repo, "c/y.py", "from c import x\n")
    m2 = analyze_repo(repo, cache)
    assert m2["cycles"], "expected an import cycle"


def test_unsupported_language_does_not_crash(tmp_path: Path):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "ok.py", "def f():\n    pass\n")
    _w(repo, "mobile/App.kt", "fun main() { println(1) }\n")
    _w(repo, "notes.md", "# hi\n")
    m = analyze_repo(repo, cache)
    langs = {c["language"]: c["status"] for c in m["coverage"]}
    assert langs.get("kotlin") == "metadata-only"
    assert m["statistics"]["files_analyzed"] == 1
    assert any(f["status"] == "unsupported" and f["language"] == "kotlin"
               for f in m["files"])
