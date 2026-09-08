"""Tiny Flask app used to demonstrate endpoint detection."""
from flask import Blueprint, Flask

from .db import get_user, list_users

app = Flask(__name__)
admin = Blueprint("admin", __name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/users", methods=["GET"])
def users():
    return list_users()


@app.route("/users/<int:uid>", methods=["GET", "DELETE"])
def user(uid):
    return get_user(uid)


@admin.route("/admin/stats", methods=["GET"])
def stats():
    return {"count": len(list_users())}
