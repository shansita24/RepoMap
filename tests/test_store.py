"""repomap/store.py — Store construction, migration, and lock behavior.

The dashboard (server.py) opens a fresh Store per read-only API call while a
long scan can be mid-write-transaction against the same repomap.db on
another thread. Store._migrate() used to unconditionally re-run a
schema-version UPSERT on every construction, even when nothing needed
migrating -- that write collided with the scan's write lock and surfaced as
"sqlite3.OperationalError: database is locked" on plain GET requests like
/api/investigations. These tests reproduce the collision directly.
"""
from __future__ import annotations

import sqlite3
import time

from repomap.store import SCHEMA_VERSION, Store


def test_repeat_construction_does_not_write_when_schema_current(tmp_path):
    db = tmp_path / "repomap.db"
    Store(db).close()   # first construction: real migration, sets schema_version

    # hold a write lock on a SEPARATE connection to the same file, forever
    # (until we release it below) -- this simulates a concurrent scan's
    # long-running write transaction.
    blocker = sqlite3.connect(db, timeout=1)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        start = time.time()
        st2 = Store(db)   # must NOT try to write, so must NOT block on `blocker`
        elapsed = time.time() - start
        st2.close()
        assert elapsed < 2, (
            f"Store() took {elapsed:.1f}s against an already-current schema -- "
            "it's waiting on a write lock it shouldn't need")
    finally:
        blocker.rollback()
        blocker.close()


def test_store_still_migrates_a_genuinely_new_database(tmp_path):
    db = tmp_path / "repomap.db"
    st = Store(db)
    row = st.conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    assert int(row["value"]) == SCHEMA_VERSION
    rid = st.repo_id("some/repo")
    assert isinstance(rid, int)
    st.close()


def test_store_migrates_forward_from_an_older_schema_version(tmp_path):
    db = tmp_path / "repomap.db"
    Store(db).close()
    # simulate an older on-disk schema version
    conn = sqlite3.connect(db)
    conn.execute("UPDATE meta SET value=? WHERE key='schema_version'",
                (str(SCHEMA_VERSION - 1),))
    conn.commit()
    conn.close()

    st = Store(db)   # must detect the mismatch and migrate, not silently skip
    row = st.conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    assert int(row["value"]) == SCHEMA_VERSION
    st.close()


def test_surrogate_escapes_in_source_do_not_break_the_index(tmp_path):
    # Python parses '\ud83d\udea8' (an emoji written as UTF-16 escapes) into two lone surrogates, which SQLite refuses as text
    from repomap.core import analyze_repo

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "alert.py").write_text("def alert(name):\n    title = f'\\ud83d\\udea8 *{name} Alert*'\n    lone = '\\ud83d'\n    return title, lone\n")
    analyze_repo(repo, tmp_path / "cache", security=True)
    st = Store(tmp_path / "cache" / "repomap.db")
    try:
        rhs = {r[0]: r[1] for r in st.conn.execute("SELECT target, rhs FROM assigns")}
    finally:
        st.close()
    assert "\U0001F6A8" in rhs["title"]
    assert rhs["lone"]
