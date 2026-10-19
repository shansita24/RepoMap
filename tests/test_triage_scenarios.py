"""The eight integration scenarios from the design: each is a tiny repository with a scanner finding, run through the full
pipeline with scripted models that play a competent analyst.

What this proves: for each shape of finding the pipeline routes it correctly, every quote the agents cite is checked against the
real files, and the final status is the one a correct analysis would give. What it does NOT prove: that a real model behaves
this way. That is measured in the live evaluation (docs/triage.md), on the same scenarios."""
import json

import pytest

from repomap.triage import pipeline as PL
from repomap.triage.redact import secret_shape
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import Finding, State
from test_triage_pipeline import (ClefStub, Model, cfg, clients, hyp, run, tool, verdict)

AWS = "AKIAIOSFODNN7EXAMPLE"

SCENARIOS = {
    "obvious_secret": dict(
        files={"app/settings.py": "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\nDEBUG = False\n"},
        finding=Finding("gitleaks", "aws-access-token", "AWS key", "secret", "high", "high", "app/settings.py", 1, 1, "Possible secret",
                        metadata={"secret_shape": secret_shape(AWS), "secret_type": "aws-access-token"}),
        clef=(0.97, 0.05), expect=State.DIRECT_REPORT, luna_calls=0, sol_calls=0),
    "obvious_sqli": dict(
        files={"app/views.py": "def user(db, request):\n    uid = request.args['id']\n    return db.execute('SELECT * FROM u WHERE id = ' + uid)\n"},
        finding=Finding("semgrep", "sqli", "sqli", "sql-injection", "high", "high", "app/views.py", 3, 3, "tainted SQL"),
        clef=(0.9, 0.2), expect=State.CONFIRMED,
        luna=[tool(("read_file", {"path": "app/views.py"})), "final:app/views.py:3:db.execute"], sol=[tool(("grep_repo", {"pattern": "request.args"})), "confirm:app/views.py:3:db.execute"]),
    "false_positive_sql": dict(
        files={"app/views.py": "TABLE = 'users'\n\n\ndef count(db):\n    return db.execute(f'SELECT COUNT(*) FROM {TABLE}')\n"},
        finding=Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app/views.py", 5, 5, "possible SQL injection"),
        clef=(0.5, 0.2), expect=State.REFUTED,
        luna=[tool(("read_file", {"path": "app/views.py"})), "refute:app/views.py:1:TABLE = 'users'"],
        sol=[tool(("grep_repo", {"pattern": "TABLE"})), "refuted:app/views.py:1:TABLE = 'users'"]),
    "cross_file_injection": dict(
        files={"app/routes.py": "from app import service\n\n\ndef handler(request):\n    return service.run(request.args['host'])\n",
               "app/service.py": "from app import shell\n\n\ndef run(host):\n    return shell.ping(host)\n",
               "app/shell.py": "import os\n\n\ndef ping(host):\n    return os.system('ping -c1 ' + host)\n"},
        finding=Finding("bandit", "B605", "os.system", "command-injection", "high", "high", "app/shell.py", 5, 5, "starts a process with a shell"),
        clef=(0.7, 0.8), expect=State.CONFIRMED,
        luna=[tool(("find_callers", {"symbol": "ping"}), ("find_callers", {"symbol": "run"})), "final:app/shell.py:5:os.system"],
        sol=[tool(("find_callers", {"symbol": "handler"})), "confirm:app/routes.py:5:request.args['host']"]),
    "authorization_flaw": dict(
        files={"app/orders.py": "def update_order(db, user, order_id, payload):\n    order = db.get(order_id)\n    order.update(payload)\n    return order\n"},
        finding=Finding("semgrep", "missing-ownership-check", "idor", "authorization", "high", "medium", "app/orders.py", 3, 3, "update by id without owner check"),
        clef=(0.8, 0.6), expect=State.CONFIRMED,
        luna=[tool(("read_file", {"path": "app/orders.py"})), "final:app/orders.py:3:order.update(payload)"],
        sol=[tool(("grep_repo", {"pattern": "owner"})), "confirm:app/orders.py:2:order = db.get(order_id)"]),
    "unreachable_code": dict(
        files={"app/legacy.py": "def old_exec(cmd):\n    import os\n    return os.system(cmd)\n"},
        finding=Finding("bandit", "B605", "os.system", "command-injection", "high", "high", "app/legacy.py", 3, 3, "starts a process with a shell"),
        clef=(0.6, 0.7), expect=State.REFUTED,
        luna=[tool(("find_callers", {"symbol": "old_exec"})), "refute:app/legacy.py:1:def old_exec(cmd):"],
        sol=[tool(("find_callers", {"symbol": "old_exec"}), ("grep_repo", {"pattern": "old_exec"})), "refuted:app/legacy.py:1:def old_exec(cmd):"]),
    "fixed_by_sanitizer": dict(
        files={"app/run.py": "import shlex\nimport subprocess\n\n\ndef ping(host):\n    return subprocess.call('ping ' + shlex.quote(host), shell=True)\n"},
        finding=Finding("bandit", "B602", "shell=True", "command-injection", "high", "high", "app/run.py", 6, 6, "subprocess with shell=True"),
        clef=(0.55, 0.3), expect=State.REFUTED,
        luna=[tool(("read_file", {"path": "app/run.py"})), "refute:app/run.py:6:shlex.quote(host)"],
        sol=[tool(("grep_repo", {"pattern": "shlex.quote"})), "refuted:app/run.py:6:shlex.quote(host)"]),
    "ambiguous": dict(
        files={"app/q.py": "def lookup(db, name):\n    return db.execute(build(name))\n"},
        finding=Finding("semgrep", "sqli", "sqli", "sql-injection", "medium", "low", "app/q.py", 2, 2, "query built by a helper"),
        clef=(0.5, 0.9), expect=State.INCONCLUSIVE, rounds=2,
        luna=[tool(("read_file", {"path": "app/q.py"})), "final:app/q.py:2:db.execute(build(name))"] * 2,
        sol=[tool(("grep_repo", {"pattern": "def build"})), "inconclusive"] * 2),
}


def script(items, quote_default="app/x.py"):
    out = []
    for it in items:
        if isinstance(it, dict):
            out.append(it)
        elif it == "inconclusive":
            out.append(verdict("inconclusive"))
        else:
            kind, file, line, quote = (it.split(":", 3) + ["", "", ""])[:4]
            ev = [{"file": file, "start_line": int(line), "end_line": int(line), "quote": quote, "reason": "shown in the file: the guard that controls the flaw"}]
            if kind == "final":
                h = hyp()
                h["hypothesis"]["evidence"] = ev
                out.append(h)
            elif kind == "refute":
                h = hyp()
                h["hypothesis"].update(verdict="refuted_by_agent", vulnerability_type="none", evidence=[], counter_evidence=ev)
                out.append(h)
            elif kind == "confirm":
                out.append(verdict("confirmed", evidence=ev))
            elif kind == "refuted":
                out.append(verdict("refuted", counter_evidence=ev))
    return out


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario(name, tmp_path):
    sc = SCENARIOS[name]
    repo = tmp_path / "proj"
    for rel, body in sc["files"].items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    f = sc["finding"]
    f.repository = "proj"
    luna, sol = Model(script(sc.get("luna", [])), name="luna"), Model(script(sc.get("sol", [])), name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({f.category: sc["clef"]}))
    scan = ScanReport(findings=[f], raw_counts={f.scanner: 1}, unique={f.scanner: 1})
    res = run(repo, tmp_path, cl, scan=scan, run_id=name)
    got = State(res.findings[0].state)
    assert got == sc["expect"], (name, got, res.analyses[f.id].failure, res.analyses[f.id].history)
    a = res.analyses[f.id]
    if sc["expect"] == State.DIRECT_REPORT:
        assert not luna.calls and not sol.calls and a.direct_report
        assert AWS not in json.dumps(res.verified) and "remediation" in res.verified[0] and res.verified[0]["remediation"]
        return
    assert a.rounds == sc.get("rounds", 1) and a.routing.hypothesis_model == "luna" and a.routing.verification_model == "sol"
    if sc["expect"] == State.CONFIRMED:
        assert a.evidence and all(e["verified"] for e in a.evidence) and a.verification_status == "confirmed"
        assert any(r["id"] == f.id for r in res.verified)
    elif sc["expect"] == State.REFUTED:
        assert a.counter_evidence and a.verification_status == "refuted" and not res.verified
    else:
        assert a.missing_information and res.verified[0]["status"] == "INCONCLUSIVE"


def test_the_scenarios_cover_every_shape_the_design_calls_for():
    assert set(SCENARIOS) == {"obvious_secret", "obvious_sqli", "false_positive_sql", "cross_file_injection", "authorization_flaw",
                              "unreachable_code", "fixed_by_sanitizer", "ambiguous"}
    assert {s["expect"] for s in SCENARIOS.values()} == {State.DIRECT_REPORT, State.CONFIRMED, State.REFUTED, State.INCONCLUSIVE}
