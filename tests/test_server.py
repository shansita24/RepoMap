"""The `repomap serve` dashboard API (stdlib http server, no browser)."""
import json
import sqlite3
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from repomap.server import _State, _handler

FX = Path(__file__).parent / "fixtures" / "poly"


@pytest.fixture()
def srv(tmp_path):
    state = _State(FX.resolve(), (tmp_path / "cache").resolve())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base
    httpd.shutdown()
    httpd.server_close()


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return r.status, json.loads(r.read())


def _post(base, path, body):
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, json.loads(r.read())


def test_index_and_status(srv):
    with urllib.request.urlopen(srv + "/", timeout=10) as r:
        assert r.status == 200
        assert b"<title>RepoMap</title>" in r.read()
    code, st = _get(srv, "/api/status")
    assert code == 200 and st["has_report"] is False and st["busy"] is False


def test_plan_endpoint_reads_no_bodies(srv):
    code, p = _get(srv, "/api/plan")
    assert code == 200
    assert p["summary"]["to_analyze"] >= 11
    assert any(s["reason"] == "no-analyzer" for s in p["skipped"])  # Main.kt


def test_report_404_then_scan_then_report(srv):
    with pytest.raises(urllib.error.HTTPError) as ei:
        _get(srv, "/api/report")
    assert ei.value.code == 404

    code, m = _post(srv, "/api/scan", {"security": True, "jobs": 1})
    assert code == 200
    assert m["_source"] == "security.json"
    assert m["statistics"]["files_analyzed"] >= 11
    assert "findings" in m["security"]

    code, m2 = _get(srv, "/api/report")
    assert code == 200 and m2["statistics"] == m["statistics"]


def test_report_md_endpoint_404_then_serves_review_markdown(srv):
    with pytest.raises(urllib.error.HTTPError) as ei:
        urllib.request.urlopen(srv + "/api/report.md", timeout=10)
    assert ei.value.code == 404

    _post(srv, "/api/scan", {"security": True, "jobs": 1})

    with urllib.request.urlopen(srv + "/api/report.md", timeout=30) as r:
        assert r.status == 200
        assert r.headers["Content-Type"].startswith("text/markdown")
        assert "Content-Disposition" not in r.headers
        text = r.read().decode("utf-8")
    assert text.startswith("# Security Review")
    assert "## Executive summary" in text and "## Findings" in text

    with urllib.request.urlopen(srv + "/api/report.md?download=1", timeout=30) as r:
        assert "attachment" in r.headers["Content-Disposition"]
        assert ".md" in r.headers["Content-Disposition"]


def test_investigations_survive_a_concurrent_db_write_lock(srv, tmp_path):
    # regression: /api/investigations used to construct a fresh Store per
    # request, which used to unconditionally write a schema-version UPSERT
    # even when nothing needed migrating -- colliding with a concurrent
    # scan's real write transaction on the same repomap.db and surfacing as
    # an uncaught sqlite3.OperationalError ("database is locked") crashing
    # the request. Reproduce the collision directly against the live server.
    code, _ = _post(srv, "/api/scan", {"security": True, "jobs": 1})
    assert code == 200

    db = next((tmp_path / "cache").glob("**/repomap.db"))
    blocker = sqlite3.connect(db, timeout=1)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        code, history = _get(srv, "/api/investigations")
        assert code == 200
        assert history == []   # degrades gracefully rather than 500ing
    finally:
        blocker.rollback()
        blocker.close()

    # once the lock is released, the endpoint works normally again
    code, history = _get(srv, "/api/investigations")
    assert code == 200


def test_snippet_range(srv):
    code, s = _get(srv, "/api/snippet?path=backend/app.py&line=3&context=2")
    assert code == 200 and s["focus"] == 3
    assert s["lines"][0]["n"] == s["start"] <= 3 <= s["end"]
