"""Gap G2 — the general declared-vs-actual side-effect engine (repomap/generic_rules.py).

`readonly-tool-writes` (a tool declared read-only that writes) and the new `declared-read-mutates`
(a GET/HEAD/OPTIONS HTTP route whose handler writes) are two cases of one comparator over one shared
write-detection fixpoint. The route case is opt-in; the tool case always runs, unchanged.

Fixtures are built in tmp_path so nothing new is committed and the generic_rules fixture harness
(which scans with the route case off) is untouched."""
from __future__ import annotations

from pathlib import Path

from repomap import generic_rules as G

# One module exercising every branch of the comparator.
ROUTES = '''\
from .helpers import record_view, db


@app.get("/reports/<rid>")
def get_report(rid):
    db.execute("UPDATE reports SET viewed = 1 WHERE id = %s", (rid,))   # write on a GET -> flagged
    return db.query("SELECT * FROM reports WHERE id = %s", (rid,))


@app.get("/reports")
def list_reports():
    return db.query("SELECT * FROM reports")                           # read only -> not flagged


@app.post("/reports")
def create_report(body):
    db.execute("INSERT INTO reports (title) VALUES (%s)", (body,))     # declared write -> no mismatch
    return "ok"


@app.route("/audit/<rid>", methods=["GET"])
def audit(rid):
    record_view(rid)                                                   # transitive write via helper -> flagged
    return "viewed"


@app.get("/ping")
def ping(svc):
    svc.delete(1)                                                      # .delete() on an unknown receiver: unresolved -> not flagged
    return "pong"
'''

HELPERS = '''\
db = object()


def record_view(rid):
    db.execute("INSERT INTO audit_log (rid) VALUES (%s)", (rid,))
'''

TOOLS = '''\
@tool(readOnlyHint=True)
def purge_cache():
    db.execute("DELETE FROM cache WHERE stale = 1")                    # read-only tool that writes -> flagged
    return 0
'''


def _repo(tmp_path: Path) -> tuple[Path, list[str]]:
    (tmp_path / "helpers.py").write_text(HELPERS, encoding="utf-8")
    (tmp_path / "routes.py").write_text(ROUTES, encoding="utf-8")
    (tmp_path / "tools.py").write_text(TOOLS, encoding="utf-8")
    files = ["helpers.py", "routes.py", "tools.py"]
    return tmp_path, files


def _by_rule(findings, rule_id):
    return {(f.file, f.line): f for f in findings if f.rule_id == rule_id}


def test_route_case_is_off_by_default(tmp_path):
    repo, files = _repo(tmp_path)
    found = G.scan(repo, files)                                        # default: route case off
    assert _by_rule(found, "declared-read-mutates") == {}             # no new output until opted in


def test_get_route_that_writes_is_flagged(tmp_path):
    repo, files = _repo(tmp_path)
    hits = _by_rule(G.scan(repo, files, declared_read_routes=True), "declared-read-mutates")
    flagged = {file for file, _ in hits}
    assert ("routes.py", 6) in hits                                    # get_report's UPDATE line
    msg = hits[("routes.py", 6)].message
    assert "get_report" in msg and "GET" in msg and "UPDATE" in msg


def test_a_get_that_only_reads_is_not_flagged(tmp_path):
    repo, files = _repo(tmp_path)
    hits = _by_rule(G.scan(repo, files, declared_read_routes=True), "declared-read-mutates")
    # list_reports (SELECT only) carries no finding
    assert not any(hits[(f, ln)].message.startswith("`list_reports`") for f, ln in hits)


def test_a_post_that_writes_is_not_flagged(tmp_path):
    repo, files = _repo(tmp_path)
    hits = _by_rule(G.scan(repo, files, declared_read_routes=True), "declared-read-mutates")
    assert not any("create_report" in hits[(f, ln)].message for f, ln in hits)


def test_a_transitive_write_through_a_helper_is_flagged(tmp_path):
    repo, files = _repo(tmp_path)
    hits = _by_rule(G.scan(repo, files, declared_read_routes=True), "declared-read-mutates")
    assert any("audit" in hits[(f, ln)].message for f, ln in hits), sorted(hits)


def test_an_unresolved_write_is_a_gap_not_a_finding(tmp_path):
    repo, files = _repo(tmp_path)
    hits = _by_rule(G.scan(repo, files, declared_read_routes=True), "declared-read-mutates")
    assert not any("ping" in hits[(f, ln)].message for f, ln in hits)


def test_readonly_tool_that_writes_still_flagged_via_the_generalized_path(tmp_path):
    repo, files = _repo(tmp_path)
    # the tool case fires both with the route case off and on (its behavior is unchanged)
    off = _by_rule(G.scan(repo, files), "readonly-tool-writes")
    on = _by_rule(G.scan(repo, files, declared_read_routes=True), "readonly-tool-writes")
    assert off == on and off
    assert any("purge_cache" in f.message for f in off.values())


def test_an_ordinary_repo_produces_no_new_noise(tmp_path):
    # a repo with only a plain GET reader and a POST writer: nothing to flag, route case on or off
    (tmp_path / "app.py").write_text(
        '@app.get("/items")\n'
        'def items():\n'
        '    return db.query("SELECT * FROM items")\n\n'
        '@app.post("/items")\n'
        'def add(body):\n'
        '    db.execute("INSERT INTO items (x) VALUES (%s)", (body,))\n'
        '    return "ok"\n',
        encoding="utf-8")
    on = G.scan(tmp_path, ["app.py"], declared_read_routes=True)
    assert _by_rule(on, "declared-read-mutates") == {}
