from pathlib import Path

from flask import Flask, request

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    file_name = request.args.get("file_name")
    requested_name = Path(file_name).name.casefold()
    return requested_name
