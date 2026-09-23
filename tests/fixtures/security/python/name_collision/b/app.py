from flask import Flask

app = Flask(__name__)


@app.route("/b")
def handle():
    return "safe, no user input reaches anything here"
