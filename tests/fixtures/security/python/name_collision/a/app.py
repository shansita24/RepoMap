import subprocess

from flask import Flask

app = Flask(__name__)


@app.route("/run/<name>")
def handle(name):
    cmd = "echo " + name
    subprocess.run(cmd, shell=True)          # real command injection
    return "ok"
