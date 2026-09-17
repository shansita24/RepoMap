"""Credential-shaped schema column detection (repomap/schema.py) — used to
correlate a SQLi sink with an unrelated table's password/token/secret column
(see rules.py's `sqli-credential-exposure`)."""
from repomap.schema import scan_file


def test_detects_password_column_in_multiline_create_table():
    src = b"""
import sqlite3
conn = sqlite3.connect("x.db")
cursor.execute('''
    CREATE TABLE IF NOT EXISTS Users (
        userId INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        password TEXT NOT NULL
    )
''')
"""
    cols = scan_file("db.py", src)
    assert len(cols) == 1
    assert cols[0].table == "Users"
    assert cols[0].column == "password"
    assert cols[0].line == 8          # the actual `password TEXT NOT NULL` line


def test_no_match_without_a_credential_shaped_column():
    src = b"""
cursor.execute('''
    CREATE TABLE Transactions (
        transactionId INTEGER PRIMARY KEY,
        amount REAL
    )
''')
"""
    assert scan_file("db.py", src) == []


def test_detects_several_credential_synonyms():
    src = b"""
cursor.execute('''
    CREATE TABLE Accounts (
        id INTEGER PRIMARY KEY,
        api_key TEXT,
        access_token TEXT,
        secret TEXT
    )
''')
"""
    cols = {c.column for c in scan_file("db.py", src)}
    assert cols == {"api_key", "access_token", "secret"}


def test_ignores_non_credential_columns_containing_substring():
    # "valid", "paid" etc. must not false-positive the same way _looks_like_id_param avoids it
    src = b"""
cursor.execute('''
    CREATE TABLE Orders (
        id INTEGER PRIMARY KEY,
        paid BOOLEAN,
        valid_until TEXT
    )
''')
"""
    assert scan_file("db.py", src) == []
