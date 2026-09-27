import requests
from flask import Flask, redirect, request

app = Flask(__name__)


def wait_until_responsive(url):
    try:
        r = requests.get(url)
        return r.status_code == 200
    except Exception:
        return False


@app.route("/start/<int:challenge_id>")
def start_challenge_route(challenge_id):
    client_host = request.host.split(":")[0]
    port = 5001
    target_url = f"http://{client_host}:{port}/"
    if wait_until_responsive(target_url):
        return redirect(f"http://{client_host}:{port}/")
    return "failed", 500
