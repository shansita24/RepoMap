import sqlite3


def fetch(sql):
    conn = sqlite3.connect("shop.db")
    return conn.execute(sql).fetchall()
