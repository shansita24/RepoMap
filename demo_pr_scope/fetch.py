import requests
from flask import request

from demo_pr_scope.app import app


@app.get("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text
