"""Business-logic fixtures: each pair is one vulnerable handler and one
sibling that carries the specific guard the vulnerable one lacks. All
endpoints already have SOME authorization (a decorator or call matching
the authz patterns) — the point is that authz alone isn't the gap.
"""
import sqlite3
from flask import Flask, request, abort

app = Flask(__name__)
db = sqlite3.connect(":memory:")
cur = db.cursor()


def permission_required(perm):
    def deco(fn):
        return fn
    return deco


def current_uid():
    return 1


def get_order(order_id):
    return None


# -- 1: IDOR via parameter substitution (no ownership-check) -----------

@app.route("/orders/<order_id>")
@permission_required("view_order")
def get_order_route(order_id):
    cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cur.fetchone()


def ensure_owner(order_id):
    if get_order(order_id) is None or get_order(order_id).owner_id != current_uid():
        abort(403)


@app.route("/orders/<order_id>/mine")
@permission_required("view_order")
def get_order_owned_route(order_id):
    ensure_owner(order_id)
    cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cur.fetchone()


# -- 2: sequence/replay — sensitive mutation without idempotency guard --

@app.route("/orders/<order_id>/apply-coupon", methods=["POST"])
@permission_required("edit_order")
def apply_coupon(order_id):
    coupon = request.args.get("coupon")
    cur.execute("UPDATE orders SET discount = ? WHERE id = ?", (coupon, order_id))
    return "ok"


def already_applied(order_id):
    return False


@app.route("/orders/<order_id>/apply-coupon-safe", methods=["POST"])
@permission_required("edit_order")
def apply_coupon_safe(order_id):
    coupon = request.args.get("coupon")
    if already_applied(order_id):
        return "already applied", 400
    cur.execute("UPDATE orders SET discount = ? WHERE id = ?", (coupon, order_id))
    return "ok"


# -- 3: missing workflow-step verification ------------------------------

@app.route("/account/reset-password", methods=["POST"])
@permission_required("self")
def reset_password():
    new_pw = request.args.get("password")
    cur.execute("UPDATE users SET password = ? WHERE id = ?", (new_pw, current_uid()))
    return "ok"


def is_email_verified():
    return False


@app.route("/account/reset-password-safe", methods=["POST"])
@permission_required("self")
def reset_password_safe():
    if not is_email_verified():
        return "forbidden", 403
    new_pw = request.args.get("password")
    cur.execute("UPDATE users SET password = ? WHERE id = ?", (new_pw, current_uid()))
    return "ok"


# -- 4: no authorization at all (existing missing-authorization territory,
#       the generic gap should fire here instead of the specific checks) --

@app.route("/orders/<order_id>/delete", methods=["POST"])
def delete_order_no_authz(order_id):
    cur.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    return "ok"
