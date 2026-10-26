"""Demo service for the PR-scope review test (planted issues, not production code)."""
import subprocess

from flask import Flask, request

from demo_pr_scope import store

app = Flask(__name__)


@app.post("/users/<int:uid>/delete")
def delete_user(uid):
    store.delete_user(uid)
    return "deleted"


@app.get("/report")
def report():
    # monthly report by customer name (now also used by the finance dashboard)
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
