from flask import Flask
from .db import find_user

app = Flask(__name__)


@app.route("/users/<int:uid>", methods=["GET", "DELETE"])
def get_user(uid):
    return find_user(uid)


class Service:
    def __init__(self, repo):
        self.repo = repo

    def load(self, uid):
        return find_user(uid)
