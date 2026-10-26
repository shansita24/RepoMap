"""Demo service for the PR-scope review test (planted issues, not production code)."""
import shlex
import subprocess

from flask import Flask, request
from flask_login import login_required

from demo_pr_scope import store

app = Flask(__name__)


@app.post("/users/<int:uid>/delete")
@login_required
def delete_user(uid):
    store.delete_user(uid)
    return "deleted"


@app.get("/report")
def report():
    # monthly report by customer name
    name = request.args.get("name")
    return store.report(name)


@app.get("/ping")
def ping():
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    return "ok"


@app.get("/orders/<int:order_id>")
@login_required
def get_order(order_id):
    return {"order": store.order(order_id)}
