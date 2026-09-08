import subprocess
from flask import Flask, request, redirect

app = Flask(__name__)
db = __import__("sqlite3").connect(":memory:")


@app.route("/users/<uid>")
def get_user(uid):
    cur = db.cursor()
    query = "SELECT * FROM users WHERE id = " + uid          # SQLi
    cur.execute(query)
    return cur.fetchone()


@app.route("/run")
def run_cmd():
    name = request.args["name"]
    cmd = "echo " + name
    subprocess.run(cmd, shell=True)                          # command injection
    return "ok"


@app.route("/fwd")
def fwd():
    return redirect(request.args.get("url"))                 # open redirect


SECRET_KEY = "sk_live_51H8xVkJ2eZvKYlo2C0abcdefghij"         # hardcoded secret
