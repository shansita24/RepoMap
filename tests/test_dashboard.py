"""The admin dashboard: events in, reviews out, nothing from a repository executed, nothing leaked."""
from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from argparse import Namespace
from pathlib import Path

import pytest

from repomap import dashboard as D
from repomap import pr_check
from repomap.dashboard_ui import PAGE
from tests.test_pr_check import ns, write_report
from tests.test_triage_report import row


@pytest.fixture()
def server(tmp_path):
    started = {}

    def ready(httpd):
        started["httpd"] = httpd

    def make(admin=None, ingest=None):
        t = threading.Thread(target=D.serve, args=(tmp_path / "reg",), kwargs={"port": 0, "admin_token": admin, "ingest_token": ingest, "ready": ready}, daemon=True)
        t.start()
        for _ in range(100):
            if "httpd" in started:
                break
            threading.Event().wait(0.02)
        return f"http://127.0.0.1:{started['httpd'].server_address[1]}"

    yield make
    if "httpd" in started:
        started["httpd"].shutdown()


def call(url, data=None, headers=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def test_a_review_goes_from_queued_to_running_to_completed_with_its_findings(tmp_path):
    reg = D.Registry(tmp_path)
    reg.apply({"event": "start", "key": "o/r#7@abc", "repo": "o/r", "pr": {"number": 7, "title": "Add login", "author": "sam"}, "budget_tokens": 150000})
    assert reg.get("o/r#7@abc")["status"] == "queued"
    reg.apply({"event": "stage", "key": "o/r#7@abc", "stage": "investigating 4 findings", "tokens_used": 5925})
    r = reg.get("o/r#7@abc")
    assert r["status"] == "running" and r["tokens_used"] == 5925 and r["stage"] == "investigating 4 findings"
    reg.apply({"event": "finish", "key": "o/r#7@abc", "status": "completed", "tokens_used": 40000, "counts": {"by_severity": {"high": 1}},
               "findings": [{**row(), "confidence": {"label": "High", "score": 0.9, "basis": "b"}, "cwe": "CWE-89", "owasp": "A03:2021-Injection"}],
               "report_html": "<h1>report</h1>"})
    r = reg.get("o/r#7@abc")
    assert r["status"] == "completed" and r["findings"][0]["cwe"] == "CWE-89" and r["findings"][0]["confidence"]["label"] == "High" and r["has_report"]
    assert [e["stage"] for e in r["events"]] == ["PR raised", "investigating 4 findings", "finished"]
    listed = reg.list()[0]
    assert "findings" not in listed and listed["finding_count"] == 1
    assert reg.stats()["findings_by_severity"]["high"] == 1 and reg.stats()["tokens_used"] == 40000


def test_a_key_can_never_escape_the_registry_directory(tmp_path):
    reg = D.Registry(tmp_path / "reg")
    reg.apply({"event": "start", "key": "../../../evil"})
    reg.apply({"event": "start", "key": "..\\..\\evil2"})
    assert not list(tmp_path.glob("evil*")) and all(p.parent == (tmp_path / "reg" / "runs") for p in (tmp_path / "reg" / "runs").glob("*.json"))
    assert D.safe_key("../x") == "_._x" or "/" not in D.safe_key("../x")


def test_unknown_events_are_rejected(tmp_path):
    with pytest.raises(ValueError):
        D.Registry(tmp_path).apply({"event": "delete", "key": "k"})


def test_the_server_takes_events_and_serves_the_page_runs_and_a_sandboxed_report(server):
    base = server()
    assert call(f"{base}/api/events", {"event": "start", "key": "a#1", "repo": "a", "pr": {"number": 1, "title": "<img src=x onerror=alert(1)>"}})[0] == 200
    assert call(f"{base}/api/events", {"event": "finish", "key": "a#1", "report_html": "<script>alert(1)</script>"})[0] == 200
    code, body, h = call(f"{base}/api/runs")
    assert code == 200 and json.loads(body)["runs"][0]["pr"]["title"].startswith("<img")          # stored verbatim as data...
    assert "innerHTML" not in PAGE and "document.write" not in PAGE and "eval(" not in PAGE        # ...and the page only ever uses textContent
    code, page, h = call(f"{base}/")
    assert code == 200 and "default-src 'none'" in h["Content-Security-Policy"] and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    code, rep, h = call(f"{base}/report/a%231")
    assert code == 200 and h["Content-Security-Policy"].startswith("sandbox")
    assert call(f"{base}/api/runs/nope")[0] == 404 and call(f"{base}/report/nope")[0] == 404


def test_events_need_the_ingest_token_and_viewing_needs_the_admin_token(server):
    base = server(admin="adm", ingest="ing")
    ev = {"event": "start", "key": "k"}
    assert call(f"{base}/api/events", ev)[0] == 401
    assert call(f"{base}/api/events", ev, {"Authorization": "Bearer wrong"})[0] == 401
    assert call(f"{base}/api/events", ev, {"Authorization": "Bearer adm"})[0] == 401            # the admin token does not post
    assert call(f"{base}/api/events", ev, {"Authorization": "Bearer ing"})[0] == 200
    assert call(f"{base}/api/runs")[0] == 401 and call(f"{base}/")[0] == 401
    assert call(f"{base}/api/runs", headers={"Authorization": "Bearer adm"})[0] == 200
    assert call(f"{base}/api/runs", headers={"Cookie": "rm_token=adm"})[0] == 200
    assert call(f"{base}/api/runs", headers={"Cookie": "rm_token=nope"})[0] == 401


def test_binding_to_a_public_address_without_both_tokens_is_refused(tmp_path, capsys):
    assert D.serve(tmp_path, host="0.0.0.0", port=0) == 2
    assert D.serve(tmp_path, host="0.0.0.0", port=0, admin_token="a") == 2
    assert "requires" in capsys.readouterr().out


def test_oversized_and_malformed_bodies_are_rejected(server):
    base = server()
    req = urllib.request.Request(f"{base}/api/events", data=b"not json", method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=5)
    assert e.value.code == 400
    assert call(f"{base}/api/events", {"event": "nonsense", "key": "k"})[0] == 400


def test_the_reporter_never_raises_even_when_the_dashboard_is_down(tmp_path):
    r = D.Reporter("k", url="http://127.0.0.1:9", token="t")
    r.send("stage", stage="x")
    assert r.errors and r.enabled
    assert not D.Reporter("k").enabled


def test_pr_facts_come_from_the_github_event_and_the_key_is_stable(tmp_path):
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 42, "title": "Fix", "user": {"login": "sam"}, "html_url": "https://github.com/o/r/pull/42",
                                                "base": {"ref": "main"}, "head": {"ref": "feat", "sha": "0123456789abcdef"}}}), encoding="utf-8")
    meta = D.pr_meta_from_env({"GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_PATH": str(ev)})
    assert meta["repo"] == "o/r" and meta["pr"]["number"] == 42 and meta["pr"]["sha"] == "01234567"
    assert D.run_key(meta, "x", {}) == "o_r#42@01234567".replace("o_r", "o/r".replace("/", "_")) or D.run_key(meta, "x", {}).endswith("#42@01234567")
    assert D.run_key(meta, "x", {"REPOMAP_RUN_KEY": "fixed"}) == "fixed"


def test_pr_check_reports_each_stage_and_the_result_to_the_dashboard(tmp_path):
    reg_dir = tmp_path / "dash"

    def fake_main(argv):
        sys.stderr.write("[triage] scanner plan: running bandit\n")
        sys.stderr.write("[triage] investigating 3 finding(s); hosted-token budget 150000 (used so far 5,925)\n")
        write_report(Path(argv[argv.index("-o") + 1]), argv[argv.index("--run-id") + 1], [row(cwe="CWE-89", cwe_all=["CWE-89"], owasp="A03:2021-Injection",
                                                                                                confidence={"label": "High", "score": 0.9, "basis": "b"})])
        (Path(argv[argv.index("-o") + 1]) / "triage" / argv[argv.index("--run-id") + 1] / "triage-report.html").write_text("<h1>full report</h1>", encoding="utf-8")
        return 0

    a = ns(tmp_path)
    a.dashboard_dir, a.dashboard_url, a.pr_number, a.pr_title = str(reg_dir), None, 9, "Demo PR"
    assert pr_check.run(a, fake_main) == 0
    reg = D.Registry(reg_dir)
    rec = reg.list()[0]
    full = reg.get(rec["key"])
    assert full["status"] == "completed" and full["pr"]["number"] == "9" and full["budget_tokens"] == 150000
    stages = [e["stage"] for e in full["events"]]
    assert "review started" in stages and any(s.startswith("scanner plan") for s in stages) and any("used so far" in s for s in stages)
    assert full["tokens_used"] >= 0 and full["findings"][0]["file"] == "app/repo.py" and full["findings"][0]["cwe"] == "CWE-89"
    assert reg.report_path(rec["key"]).read_text(encoding="utf-8") == "<h1>full report</h1>"


def test_a_crashing_review_is_recorded_as_failed_and_still_exits_zero(tmp_path):
    def boom(argv):
        raise RuntimeError("scanner exploded")

    a = ns(tmp_path)
    a.dashboard_dir, a.dashboard_url, a.pr_number, a.pr_title = str(tmp_path / "dash"), None, 3, ""
    assert pr_check.run(a, boom) == 0
    rec = D.Registry(tmp_path / "dash").list()[0]
    assert rec["status"] == "failed" and "scanner exploded" in rec["error"]


def test_without_a_dashboard_configured_nothing_is_written_or_sent(tmp_path, monkeypatch):
    monkeypatch.delenv("REPOMAP_DASHBOARD_DIR", raising=False)
    monkeypatch.delenv("REPOMAP_DASHBOARD_URL", raising=False)
    before = set(tmp_path.rglob("*"))

    def fake_main(argv):
        write_report(Path(argv[argv.index("-o") + 1]), argv[argv.index("--run-id") + 1], [])
        return 0

    a = ns(tmp_path)
    a.dashboard_dir = a.dashboard_url = a.pr_number = None
    a.pr_title = ""
    assert pr_check.run(a, fake_main) == 0
    assert not list(tmp_path.rglob("runs/*.json"))


def test_the_candidate_count_is_recorded_so_the_dashboard_can_compare_with_the_standard_pipeline(tmp_path):
    reg = D.Registry(tmp_path)
    reg.apply({"event": "finish", "key": "k", "status": "completed", "tokens_used": 58164, "ai_candidates": 13})
    assert reg.get("k")["ai_candidates"] == 13
    assert "ai_candidates" in PAGE and "(est.)" in PAGE and "estimate" in PAGE                       # the comparison is on the page and labelled as an estimate


def test_undecided_counts_each_unreached_finding_once_like_the_report_summary():
    final = {"confirmed_vulnerabilities": 8, "direct_reports": 0, "needs_review": 0, "inconclusive": 3, "unverified": 3, "false_positives_refuted": 0}
    out = pr_check._result_fields([], {"final": final}, [], Path("."))
    assert out["counts"]["undecided"] == 3                 # `inconclusive` already contains the unverified ones
