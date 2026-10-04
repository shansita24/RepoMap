from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/api/v1/security/guest_token/", methods=["POST"])
def guest_token():
    return jsonify({"token": "x"})


@app.route("/api/v1/chart/<int:chart_id>", methods=["GET"])
def chart(chart_id):
    return jsonify({"id": chart_id})


@app.route("/health")
def health():
    return "ok"
