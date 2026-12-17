"""`repomap ci --scope new`: findings are classified against a scan of the merge base (repomap/prscope.py).

Each test builds a small git repository with a base commit and a pull-request commit, runs the real `ci`
command, and checks which tier each finding lands in."""
import json
import subprocess
import textwrap
from pathlib import Path

from repomap import prscope
from repomap.cli import main


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _w(repo: Path, rel: str, body: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")


def _repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "test")
    for rel, body in files.items():
        _w(repo, rel, body)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit(repo: Path, files: dict[str, str | None]) -> None:
    for rel, body in files.items():
        if body is None:
            (repo / rel).unlink()
        else:
            _w(repo, rel, body)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "pull request")


def _ci(tmp_path: Path, repo: Path, base: str, *extra: str) -> tuple[int, dict, str]:
    cache = tmp_path / "cache"
    summary = tmp_path / "summary.md"
    if summary.exists():
        summary.unlink()
    # --no-external keeps these diff/fixed/new assertions deterministic: external
    # scanners are on by default now, and these tests check the diff logic over
    # the native findings, not scanner integration (which has its own tests).
    rc = main(["ci", str(repo), "--cache-dir", str(cache), "--base", base, "--step-summary", str(summary), "-q", "--no-external", *extra])
    return rc, json.loads((cache / "ci.json").read_text(encoding="utf-8")), summary.read_text(encoding="utf-8")


def _by_id(model: dict) -> dict[str, dict]:
    return {f["id"]: f for f in model["security"]["findings"]}


def _new(model: dict) -> list[tuple[str, str]]:
    found = _by_id(model)
    return sorted((found[i]["rule_id"], found[i]["file"]) for i in model["ci"]["new"])


VULN = """
from flask import request
import subprocess


def handler():
    cmd = request.args.get("cmd")
    subprocess.run(cmd, shell=True)


def unrelated():
    return 1
"""

HELPER = """
import subprocess


def run_tool(arg):
    subprocess.run("tool " + arg, shell=True)
"""


def test_finding_in_new_code_is_new_and_gates(tmp_path):
    repo, base = _repo(tmp_path, {"safe.py": "def f():\n    return 1\n"})
    _commit(repo, {"danger.py": VULN})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 1
    assert model["ci"]["scope"] == "new"
    assert ("command-injection", "danger.py") in _new(model)
    assert "new finding" in summary


def test_old_finding_in_an_edited_file_is_backlog_not_a_blocker(tmp_path):
    """The case that motivated this: the PR edits a file that already had an issue, far from it."""
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": VULN.replace("return 1", "return 2")})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 0
    assert model["ci"]["new"] == [] and model["ci"]["touched"] == [] and model["ci"]["backlog"] >= 1
    assert "No new or worsened findings." in summary

    rc_files, _, _ = _ci(tmp_path, repo, base, "--fail-on", "low", "--scope", "files")
    assert rc_files == 1                                     # the older behaviour still blocks on it


def test_lines_shifting_above_an_old_finding_do_not_make_it_new(tmp_path):
    """`Finding.id` includes the line number; matching must not."""
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": '"""Module docstring."""\n\nimport os\nimport sys\n\n' + textwrap.dedent(VULN).lstrip()})
    _, model, _ = _ci(tmp_path, repo, base)
    assert model["ci"]["new"] == []


def test_editing_the_function_around_an_old_finding_makes_it_touched(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": VULN.replace('    cmd = request.args.get("cmd")',
                                          '    audit = True\n    cmd = request.args.get("cmd")')})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 0                                           # touched is FYI, never a blocker
    assert model["ci"]["new"] == []
    assert len(model["ci"]["touched"]) == 1
    assert "pre-existing finding(s) in code this pull request edits" in summary


def test_new_caller_of_an_unchanged_sink_is_new_even_though_its_file_did_not_change(tmp_path):
    repo, base = _repo(tmp_path, {"helper.py": HELPER, "api.py": "def ping():\n    return 'ok'\n"})
    _commit(repo, {"api.py": """
        from flask import request
        from helper import run_tool


        def ping():
            return 'ok'


        def handler():
            run_tool(request.args.get("x"))
    """})
    rc, model, _ = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert ("command-injection", "helper.py") in _new(model)  # anchored in a file the PR never touched
    assert rc == 1

    _, legacy, _ = _ci(tmp_path, repo, base, "--scope", "files")
    assert legacy["ci"]["scope"] == "files"                 # and the older scope would not have shown it


def test_removing_a_sanitizer_is_worsened_and_gates(tmp_path):
    quoted = VULN.replace("import subprocess", "import shlex\nimport subprocess").replace(
        "subprocess.run(cmd, shell=True)", 'subprocess.run("tool " + shlex.quote(cmd), shell=True)')
    repo, base = _repo(tmp_path, {"app.py": quoted})
    _commit(repo, {"app.py": VULN.replace("subprocess.run(cmd, shell=True)", 'subprocess.run("tool " + cmd, shell=True)')})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert model["ci"]["new"] == []
    assert [w["reason"].split(" (")[0] for w in model["ci"]["worsened"]] == ["at the merge base this was suppressed"]
    assert rc == 1 and "Why this is attributed to this pull request" in summary


def test_severity_rise_is_worsened_and_a_confidence_change_alone_is_not():
    base = {"rule_id": "sqli", "severity": "medium", "status": "reported", "confidence": 0.5}
    assert prscope.worsened_reason({**base, "severity": "high"}, base) == "severity rose from medium at the merge base to high"
    assert prscope.worsened_reason({**base, "confidence": 0.9}, base) is None
    assert prscope.worsened_reason({**base, "severity": "low"}, base) is None
    assert "suppressed" in prscope.worsened_reason(base, {**base, "status": "suppressed"})


def test_classify_prefers_a_reported_twin_over_a_suppressed_one():
    """Two base findings with the same key, one reported and one suppressed: a single head finding pairs with the
    reported one, so it is not called worsened just because a suppressed look-alike exists."""
    f = {"rule_id": "sqli", "file": "a.py", "line": 3, "source": "s", "sink": "k", "severity": "high",
         "status": "reported", "confidence": 0.8, "evidence": [], "line_text": "q(x)"}
    head = {"security": {"findings": [{**f, "id": "h1"}], "taint_stats": {}}, "symbols": [], "files": []}
    base = {"security": {"findings": [{**f, "id": "b1", "status": "suppressed"}, {**f, "id": "b2"}], "taint_stats": {}}}
    root = Path(__file__).parent        # line text is read from here; neither side's text matches, so pass 2 decides
    tiers = prscope.classify(head, root, base, prscope.Diff(hunks={"a.py": [(3, 3)]}))
    assert tiers["worsened"] == [] and [t["id"] for t in tiers["touched"]] == ["h1"] and tiers["fixed"] == []


def test_a_changed_file_too_large_to_parse_is_inconclusive_not_clean(tmp_path):
    repo, base = _repo(tmp_path, {"safe.py": "def f():\n    return 1\n"})
    _commit(repo, {"big.py": "def g():\n    return 2\n" + "# padding\n" * 400})
    rc, model, summary = _ci(tmp_path, repo, base, "--max-file-kb", "1", "--fail-on", "low")
    assert rc == 0                                           # advisory: incomplete is reported, never a blocker
    assert [(g["kind"], g["where"]) for g in model["ci"]["inconclusive"]] == [("not-analysed", "big.py")]
    assert "This is not a clean result." in summary and "No new or worsened findings." not in summary


def test_request_data_into_an_unresolvable_call_is_inconclusive(tmp_path):
    repo, base = _repo(tmp_path, {"safe.py": "def f():\n    return 1\n"})
    _commit(repo, {"api.py": """
        from flask import request
        import vendor_sdk


        def handler():
            payload = request.args.get("q")
            client = make_client()
            client.dispatch(payload)
    """})
    _, model, summary = _ci(tmp_path, repo, base)
    gaps = [g for g in model["ci"]["inconclusive"] if g["kind"] == "unresolved-call"]
    assert [g["where"] for g in gaps] == ["api.py:8"] and "client.dispatch" in gaps[0]["detail"]
    assert "Inconclusive" in summary


def test_passthrough_helpers_and_local_sources_are_not_gaps():
    d = prscope.Diff(hunks={"a.py": [(1, 50)]})
    model = {"files": [], "security": {"taint_stats": {}, "unresolved_tainted_calls": [
        {"file": "a.py", "line": 3, "callee": "parts.append", "source": "http-parameter", "sanitized": False, "status": "unresolved"},
        {"file": "a.py", "line": 4, "callee": "runner.go", "source": "cli-argument", "sanitized": False, "status": "unresolved"},
        {"file": "a.py", "line": 5, "callee": "runner.go", "source": "http-parameter", "sanitized": True, "status": "unresolved"},
        {"file": "a.py", "line": 6, "callee": "runner.go", "source": "http-parameter", "sanitized": False, "status": "unresolved"},
        {"file": "b.py", "line": 6, "callee": "runner.go", "source": "http-parameter", "sanitized": False, "status": "unresolved"},
        {"file": "tests/test_a.py", "line": 8, "callee": "runner.go", "source": "http-parameter", "sanitized": False,
         "status": "unresolved"},
    ]}}
    d.hunks["tests/test_a.py"] = [(1, 50)]
    assert [g["where"] for g in prscope.coverage_gaps(model, None, d)] == ["a.py:6"]


def test_a_regex_allow_list_check_is_not_an_unresolved_dependency():
    d = prscope.Diff(hunks={"a.py": [(1, 50)]})
    model = {"files": [], "security": {"taint_stats": {}, "unresolved_tainted_calls": [
        {"file": "a.py", "line": 11, "callee": "_JOB.match", "source": "http-parameter", "sanitized": False, "status": "unresolved"},
        {"file": "a.py", "line": 12, "callee": "client.dispatch", "source": "http-parameter", "sanitized": False, "status": "unresolved"}]}}
    assert [g["where"] for g in prscope.coverage_gaps(model, None, d)] == ["a.py:12"]


def test_taint_budget_exhaustion_is_inconclusive():
    d = prscope.Diff()
    head = {"files": [], "security": {"taint_stats": {"truncated": ["root-visits"], "skipped_large_functions": 2}}}
    base = {"files": [], "security": {"taint_stats": {"truncated": [], "skipped_large_functions": 1}}}
    kinds = [(g["kind"], g["where"]) for g in prscope.coverage_gaps(head, base, d)]
    assert kinds == [("budget", "head"), ("budget", "head")]


def test_an_empty_diff_is_clean_and_says_so(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 0
    assert model["ci"]["new"] == model["ci"]["worsened"] == model["ci"]["inconclusive"] == model["ci"]["touched"] == []
    assert "No new or worsened findings." in summary and "0 file(s) changed" in summary


def test_a_clean_pull_request_is_clean(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"util.py": "def add(a, b):\n    return a + b\n"})
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 0 and model["ci"]["new"] == [] and model["ci"]["inconclusive"] == []
    assert "No new or worsened findings." in summary


def test_fixing_an_issue_is_reported_as_fixed(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": "def unrelated():\n    return 1\n"})
    _, model, summary = _ci(tmp_path, repo, base)
    assert [f["rule_id"] for f in model["ci"]["fixed"]] == ["command-injection"]
    assert "are gone after this change" in summary


def test_a_third_identical_finding_counts_once(tmp_path):
    two = VULN + '\n\ndef handler_b():\n    cmd = request.args.get("cmd")\n    subprocess.run(cmd, shell=True)\n'
    repo, base = _repo(tmp_path, {"app.py": two})
    _commit(repo, {"app.py": two + '\n\ndef handler_c():\n    cmd = request.args.get("cmd")\n    subprocess.run(cmd, shell=True)\n'})
    _, model, _ = _ci(tmp_path, repo, base)
    assert _new(model) == [("command-injection", "app.py")]


def test_renamed_file_is_not_new(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    (repo / "handlers").mkdir()
    _git(repo, "mv", "app.py", "handlers/app.py")
    _git(repo, "commit", "-q", "-m", "move")
    _, model, _ = _ci(tmp_path, repo, base)
    assert model["ci"]["new"] == []


def test_a_service_level_finding_whose_anchor_moves_is_not_new(tmp_path):
    """Found on this repository's own history: `service-without-authentication` is anchored at the first route,
    so adding a route in a file that sorts first moved it and it showed up as one new plus one fixed."""
    routes = "from flask import Flask\napp = Flask(__name__)\n" + "".join(
        f"\n\n@app.get('/r{i}')\ndef r{i}():\n    return 'ok'\n" for i in range(5))
    repo, base = _repo(tmp_path, {"app.py": routes})
    _commit(repo, {"a_first.py": "from app import app\n\n\n@app.get('/first')\ndef first():\n    return 'ok'\n"})
    _, model, _ = _ci(tmp_path, repo, base)
    svc = [f for f in _by_id(model).values() if f["rule_id"] == "service-without-authentication"]
    assert [f["file"] for f in svc] == ["a_first.py"]        # the anchor did move...
    assert model["ci"]["new"] == [] and model["ci"]["fixed"] == []   # ...and it is still the same finding
    assert [t["reason"] for t in model["ci"]["touched"]] == ["this pull request adds to what it covers (now anchored at a_first.py:5)"]


def test_uncommitted_edits_count_like_committed_ones(tmp_path):
    repo, base = _repo(tmp_path, {"safe.py": "def f():\n    return 1\n"})
    _w(repo, "danger.py", VULN)                              # untracked, never committed
    _, model, _ = _ci(tmp_path, repo, base)
    assert ("command-injection", "danger.py") in _new(model)


def test_baseline_failure_falls_back_to_changed_files(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path, {"safe.py": "def f():\n    return 1\n"})
    _commit(repo, {"danger.py": VULN})

    def boom(*_a, **_k):
        raise RuntimeError("worktree unavailable")

    monkeypatch.setattr(prscope, "scan_base", boom)
    rc, model, summary = _ci(tmp_path, repo, base, "--fail-on", "low")
    assert rc == 1                                           # still gates, on the changed-file findings
    assert model["ci"]["scope"] == "files" and "worktree unavailable" in model["ci"]["note"]
    assert summary.startswith("> **Baseline comparison unavailable** (worktree unavailable)")
    assert "falling back to --scope files" in capsys.readouterr().err


def test_baseline_reuses_the_heads_parse_cache_and_leaves_no_rows_behind(tmp_path):
    files = {f"mod{i}.py": f"def f{i}():\n    return {i}\n" for i in range(6)}
    repo, base = _repo(tmp_path, {**files, "app.py": VULN})
    _commit(repo, {"app.py": VULN.replace("return 1", "return 2")})
    _, model, _ = _ci(tmp_path, repo, base)
    cache = model["ci"]["baseline"]["cache"]
    assert cache["cached_by_content"] == 6 and cache["parsed"] == 1   # only the changed file is parsed again

    import sqlite3
    db = sqlite3.connect(tmp_path / "cache" / "repomap.db")
    roots = [r[0] for r in db.execute("SELECT root FROM repositories")]
    leftover = db.execute("SELECT COUNT(*) FROM files WHERE repo_id NOT IN (SELECT id FROM repositories)").fetchone()[0]
    db.close()
    assert roots == [str(repo.resolve())] and leftover == 0


def test_a_cached_parse_is_never_reused_for_different_content(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": "def ok():\n    return 1\n"})
    _commit(repo, {"app.py": VULN})                          # same path, new content
    _, model, _ = _ci(tmp_path, repo, base)
    assert model["ci"]["baseline"]["cache"]["cached_by_content"] == 0
    assert ("command-injection", "app.py") in _new(model)


def test_base_worktree_is_always_removed(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": VULN.replace("return 1", "return 2")})
    _ci(tmp_path, repo, base)
    assert _git(repo, "worktree", "list").count("\n") == 0   # only the main checkout is left


def test_sarif_with_scope_new_carries_only_the_new_findings(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": VULN})
    _commit(repo, {"app.py": VULN.replace("return 1", "return 2"), "danger.py": VULN})
    sarif = tmp_path / "out.sarif"
    _, model, _ = _ci(tmp_path, repo, base, "--sarif", str(sarif))
    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert {r["partialFingerprints"]["repomapFinding/v1"] for r in results} == set(model["ci"]["new"])
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {"danger.py"}


def test_read_diff_ranges_renames_and_additions(tmp_path):
    lines = [f"x{i} = {i}" for i in range(1, 13)]
    repo, base = _repo(tmp_path, {"a.py": "\n".join(lines) + "\n", "old.py": "\n".join(lines) + "\n"})
    edited = lines[:3] + ["new_a = 1", "new_b = 2"] + lines[3:6] + ["x7 = 70"] + lines[7:8] + lines[10:]
    _commit(repo, {"a.py": "\n".join(edited) + "\n", "added.py": "y = 1\n"})
    _git(repo, "mv", "old.py", "renamed.py")
    _git(repo, "commit", "-q", "-m", "rename")
    d = prscope.read_diff(repo, base)
    assert d.hunks["a.py"] == [(4, 5), (9, 9), (10, 10)]    # two added, one replaced, two deleted (anchored at 10)
    assert d.renamed_from == {"renamed.py": "old.py"}
    assert d.added == {"added.py"}
    assert d.touches("a.py", 4) and not d.touches("a.py", 3) and d.touches("added.py", 1)
    assert d.touches_range("a.py", 1, 4) and not d.touches_range("a.py", 6, 8)
