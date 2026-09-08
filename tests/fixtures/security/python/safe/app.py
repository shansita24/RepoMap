import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)
db = __import__("sqlite3").connect(":memory:")

_ALLOWED = {"ping", "pong"}


@app.route("/users/<uid>")
def get_user(uid):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (int(uid),))   # parameterised + cast
    return cur.fetchone()


@app.route("/run")
def run_cmd():
    name = request.args["name"]
    if name not in _ALLOWED:                                       # allowlist
        return "no", 400
    subprocess.run(["echo", shlex.quote(name)])                    # arg vector + quote
    return "ok"
