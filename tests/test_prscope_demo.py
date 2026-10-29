"""The PR-scope demo (branches demo/pr-scope-base -> demo/pr-scope-test) as a test: one pull request with six planted
changes, each with a known verdict, in both `--scope new` and `--scope slice`. Three of them failed before fixes made
while building the demo: a call through an imported module was unresolved (so the new SQL injection was missed), a
dormant sink made reachable came out pre-existing, and an edit inside a function on an old flow did not count as
touching it."""
import pytest

from test_prscope import _by_id, _ci, _commit, _repo

BASE = {
    "svc/__init__.py": "",
    "svc/app.py": '''import shlex
import subprocess

from flask import Flask, request
from flask_login import login_required

from svc import store

app = Flask(__name__)


@app.post("/users/<int:uid>/delete")
@login_required
def delete_user(uid):
    store.delete_user(uid)
    return "deleted"


@app.get("/report")
def report():
    # monthly report
    name = request.args.get("name")
    return store.report(name)


@app.get("/ping")
def ping():
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    return "ok"
''',
    "svc/store.py": '''import sqlite3


def _conn():
    return sqlite3.connect("demo.db")


def delete_user(uid):
    _conn().execute("DELETE FROM users WHERE id = ?", (uid,))


def report(name):
    return _conn().execute(f"SELECT * FROM orders WHERE customer = '{name}'").fetchall()


def export_rows(table):
    return _conn().execute(f"SELECT * FROM {table}").fetchall()
''',
    "svc/legacy.py": '''import subprocess

from flask import request


def run_job(request):
    job = request.args.get("job")
    subprocess.run("runjob " + job, shell=True)
''',
}

HEAD_APP = '''import subprocess

from flask import Flask, request

from svc import store

app = Flask(__name__)


@app.post("/users/<int:uid>/delete")
def delete_user(uid):
    store.delete_user(uid)
    return "deleted"


@app.get("/report")
def report():
    # monthly report, now also for the finance dashboard
    name = request.args.get("name")
    return store.report(name)


@app.get("/ping")
def ping():
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + host, shell=True)
    return "ok"


@app.get("/export")
def export():
    table = request.args.get("table")
    return {"rows": store.export_rows(table)}
'''
FETCH = '''import requests
from flask import request

from svc.app import app


@app.get("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text
'''


@pytest.mark.parametrize("scope", ["new", "slice"])
def test_every_planted_change_gets_its_verdict(tmp_path, scope):
    repo, base = _repo(tmp_path, BASE)
    _commit(repo, {"svc/app.py": HEAD_APP, "svc/fetch.py": FETCH})
    rc, model, _ = _ci(tmp_path, repo, base, "--scope", scope, "--fail-on", "high")
    f = _by_id(model)
    ci = model["ci"]
    tier = {}
    for i in ci["new"]:
        tier[(f[i]["rule_id"], f[i]["file"], f[i]["line"])] = "new"
    for w in ci["worsened"]:
        tier[(f[w["id"]]["rule_id"], f[w["id"]]["file"], f[w["id"]]["line"])] = "worsened"
    for t in ci["touched"]:
        tier[(f[t["id"]]["rule_id"], f[t["id"]]["file"], f[t["id"]]["line"])] = "touched"

    assert tier[("security-control-removed", "svc/app.py", 11)] == "worsened"      # @login_required removed
    assert tier[("command-injection", "svc/app.py", 26)] == "worsened"             # shlex.quote removed
    assert tier[("sqli", "svc/store.py", 17)] == "worsened"                        # /export reaches an old unsafe helper
    assert tier[("ssrf", "svc/fetch.py", 10)] == "new"                             # new file
    assert tier[("sqli", "svc/store.py", 13)] == "touched"                         # comment edited inside report()
    assert not any(k[1] == "svc/legacy.py" for k in tier)                          # untouched old issue: backlog
    assert rc == 1 and ci["inconclusive"] == []
    # the ownership finding on the delete route did not go away because it was fixed: a worse one replaced it
    assert ci["fixed"] == []
    assert [(x["rule_id"], x["superseded_by"]) for x in ci["superseded"]] == [("idor-missing-ownership-check", "missing-authorization")]
