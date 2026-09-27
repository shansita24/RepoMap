from flask import Flask, render_template

app2 = Flask(__name__)


@app2.route("/")
def index():
    banner = "<b>Welcome</b>"
    return render_template("index.html", banner=banner)
