import sqlite3


def fetch(sql, params=()):
    conn = sqlite3.connect("shop.db")
    return conn.execute("SELECT 1") if not sql else conn.execute(sql, params).fetchall()
