"""Up-front triage: which files are read, which are skipped, and why."""
import textwrap
from pathlib import Path

from repomap.core import analyze_repo, plan_repo


def _w(root: Path, rel: str, body: str = "x = 1\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body), encoding="utf-8")


def _wb(root: Path, rel: str, data: bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def test_triage_excludes_the_right_files(tmp_path: Path):
    repo = tmp_path / "repo"
    _w(repo, "app.py", "def f():\n    return 1\n")
    _w(repo, "src/util.js", "export const a = 1;\n")
    _w(repo, "vendor/big/lib.py", "def vendored():\n    return 1\n")
    _w(repo, "static/app.min.js", "var a=1;var b=2;")
    _w(repo, "api_pb2.py", "# generated\nX = 1\n")
    _w(repo, "package-lock.json", '{"lockfileVersion": 3}\n')
    _w(repo, "notes.md", "# hi\n")
    _w(repo, "config.yaml", "a: 1\n")
    _wb(repo, "logo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    _w(repo, "huge.py", "x = 1\n" * 50_000)          # ~300 KB

    p = plan_repo(repo, max_file_kb=100)
    reasons = {s["path"]: s["reason"] for s in p["skipped"]}
    analysed = {f["path"] for f in p["analyze"]}

    assert analysed == {"app.py", "src/util.js"}
    assert reasons["vendor/big/lib.py"] == "vendored-dir"
    assert reasons["static/app.min.js"] == "generated"
    assert reasons["api_pb2.py"] == "generated"
    assert reasons["package-lock.json"] == "lockfile"
    assert reasons["logo.png"] == "binary-ext"
    assert reasons["huge.py"] == "too-large"
    # data / markup are kept as stubs (security layer still reads them)
    assert reasons["notes.md"] == "not-code"
    assert reasons["config.yaml"] == "not-code"


def test_include_vendored_opt_in(tmp_path: Path):
    repo = tmp_path / "repo"
    _w(repo, "app.py")
    _w(repo, "vendor/x.py")
    assert len(plan_repo(repo)["analyze"]) == 1
    assert len(plan_repo(repo, include_vendored=True)["analyze"]) == 2


def test_plan_matches_analyze_and_stubs_are_recorded(tmp_path: Path):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "app.py", "def f():\n    return 1\n")
    _w(repo, "vendor/x.py")
    _w(repo, "a.min.js", "var a=1;")
    _w(repo, "readme.md", "# hi\n")

    m = analyze_repo(repo, cache)
    st = m["statistics"]
    assert st["files_analyzed"] == 1
    assert st["files_skipped"] == 2                     # vendored + minified
    assert st["skip_reasons"]["vendored-dir"] == 1
    assert st["skip_reasons"]["generated"] == 1
    paths = {f["path"]: f["status"] for f in m["files"]}
    assert paths["vendor/x.py"] == "skipped"
    assert paths["a.min.js"] == "skipped"
    assert paths["readme.md"] == "ignored"


def test_warm_rerun_uses_stat_fast_path_no_reparse(tmp_path: Path):
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _w(repo, "a.py", "def a():\n    return 1\n")
    _w(repo, "b.py", "def b():\n    return 2\n")

    assert analyze_repo(repo, cache)["analysis"]["cache"]["parsed"] == 2
    m2 = analyze_repo(repo, cache)
    assert m2["analysis"]["cache"]["parsed"] == 0
    assert m2["analysis"]["cache"]["cached"] == 2

    _w(repo, "b.py", "def b():\n    return 3  # changed\n")
    m3 = analyze_repo(repo, cache)
    assert m3["analysis"]["cache"]["parsed"] == 1
    assert m3["analysis"]["cache"]["cached"] == 1


def test_serial_and_parallel_agree(tmp_path: Path):
    repo = tmp_path / "repo"
    for i in range(12):
        _w(repo, f"m{i}.py", f"def f{i}():\n    return {i}\n")
    a = analyze_repo(repo, tmp_path / "c1", jobs=1)
    b = analyze_repo(repo, tmp_path / "c2", jobs=4)   # below threshold -> still serial
    assert a["statistics"]["symbols"] == b["statistics"]["symbols"]
    assert a["statistics"]["files_analyzed"] == b["statistics"]["files_analyzed"] == 12
