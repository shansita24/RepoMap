import sqlite3

DB = "demo.db"


def _conn():
    return sqlite3.connect(DB)


def delete_user(uid):
    _conn().execute("DELETE FROM users WHERE id = ?", (uid,))


def report(name):
    return _conn().execute("SELECT * FROM orders WHERE customer = ?", (name,)).fetchall()


def export_rows(table):
    return _conn().execute(f"SELECT * FROM {table}").fetchall()


def order(order_id):
    return _conn().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
