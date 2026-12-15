"""The shared warehouse connection. Every tenant's tables are reachable from it."""
import os

import psycopg2


def shared_connection():
    return psycopg2.connect(os.environ["WAREHOUSE_DSN"])


def run_query(sql: str, params: tuple = ()) -> list:
    with shared_connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []
