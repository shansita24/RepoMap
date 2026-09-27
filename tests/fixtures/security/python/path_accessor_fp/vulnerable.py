from pathlib import Path

from flask import Flask, request

app2 = Flask(__name__)


@app2.route("/read")
def read_file():
    name = request.args.get("name")
    return Path(name).open().read()
