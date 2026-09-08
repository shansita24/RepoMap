"""The Repository Knowledge Store.

A single SQLite database (``<cache-dir>/repomap.db``) that is both the
incremental cache and the normalised, queryable knowledge base. The schema is
language-neutral — no table or column is specific to one language.

Layers:
* ``files`` keeps one row per source file with its content hash and a JSON blob
  of the extracted IR. This drives the incremental cache: unchanged files are
  rehydrated from the blob without re-parsing.
* ``symbols`` / ``imports`` / ``calls`` / ``endpoints`` / ``security_locations``
  are rebuilt from the full IR each run so they are always consistent and can be
  indexed / queried by downstream tools (and, later, an AI memory layer).
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from .model import FileAnalysis

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS repositories (
    id         INTEGER PRIMARY KEY,
    root       TEXT UNIQUE NOT NULL,
    first_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id             INTEGER PRIMARY KEY,
    repo_id        INTEGER NOT NULL REFERENCES repositories(id),
    started_at     REAL NOT NULL,
    finished_at    REAL,
    commit_hash    TEXT,
    files_total    INTEGER,
    files_parsed   INTEGER,
    files_cached   INTEGER,
    files_pruned   INTEGER,
    duration_sec   REAL,
    pipeline_version INTEGER
);

CREATE TABLE IF NOT EXISTS files (
    repo_id          INTEGER NOT NULL REFERENCES repositories(id),
    path             TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    language         TEXT,
    analyzer         TEXT,
    analyzer_version INTEGER NOT NULL,
    status           TEXT NOT NULL,
    lines            INTEGER,
    size             INTEGER,
    facts_json       TEXT NOT NULL,
    updated_at       REAL NOT NULL,
    PRIMARY KEY (repo_id, path)
);

CREATE TABLE IF NOT EXISTS symbols (
    id             TEXT NOT NULL,
    repo_id        INTEGER NOT NULL,
    file           TEXT NOT NULL,
    name           TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    kind           TEXT NOT NULL,
    language       TEXT NOT NULL,
    line           INTEGER,
    end_line       INTEGER,
    parent         TEXT,
    visibility     TEXT,
    params         TEXT,
    return_type    TEXT,
    decorators     TEXT,
    signature      TEXT,
    doc            TEXT,
    PRIMARY KEY (repo_id, id)
);

CREATE TABLE IF NOT EXISTS imports (
    id            TEXT, repo_id INTEGER NOT NULL, file TEXT NOT NULL,
    language TEXT, raw TEXT, module TEXT, names TEXT, line INTEGER,
    kind TEXT, resolved_file TEXT
);

CREATE TABLE IF NOT EXISTS calls (
    id TEXT, repo_id INTEGER NOT NULL, file TEXT NOT NULL, language TEXT,
    caller TEXT, callee_expr TEXT, callee_name TEXT, line INTEGER,
    status TEXT, callee_symbol TEXT, callee_file TEXT
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT, repo_id INTEGER NOT NULL, method TEXT, path TEXT, framework TEXT,
    handler TEXT, file TEXT, line INTEGER, language TEXT
);

CREATE TABLE IF NOT EXISTS security_locations (
    id TEXT, repo_id INTEGER NOT NULL, file TEXT, language TEXT, line INTEGER,
    category TEXT, subcategory TEXT, evidence TEXT, symbol TEXT
);

CREATE INDEX IF NOT EXISTS ix_sym_repo_kind   ON symbols(repo_id, kind);
CREATE INDEX IF NOT EXISTS ix_sym_repo_qual   ON symbols(repo_id, qualified_name);
CREATE INDEX IF NOT EXISTS ix_sym_repo_file   ON symbols(repo_id, file);
CREATE INDEX IF NOT EXISTS ix_imp_repo_file   ON imports(repo_id, file);
CREATE INDEX IF NOT EXISTS ix_call_repo_caller ON calls(repo_id, caller);
CREATE INDEX IF NOT EXISTS ix_call_repo_name  ON calls(repo_id, callee_name);
CREATE INDEX IF NOT EXISTS ix_ep_repo         ON endpoints(repo_id);
CREATE INDEX IF NOT EXISTS ix_sec_repo        ON security_locations(repo_id);
"""

_INDEX_TABLES = ("symbols", "imports", "calls", "endpoints", "security_locations")


class Store:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self) -> None:
        cur = self.conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone() if self._has_table("meta") else None
        if cur is not None and int(cur["value"]) != SCHEMA_VERSION:
            # simplest safe migration: drop derived + cache tables, keep nothing
            for t in ("files", *_INDEX_TABLES, "analysis_runs"):
                self.conn.execute(f"DROP TABLE IF EXISTS {t}")
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO meta(key,value) VALUES('schema_version',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(SCHEMA_VERSION),),
        )
        self.conn.commit()

    def _has_table(self, name: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone() is not None

    # -- repositories --------------------------------------------------
    def repo_id(self, root: str) -> int:
        row = self.conn.execute(
            "SELECT id FROM repositories WHERE root=?", (root,)
        ).fetchone()
        if row:
            return row["id"]
        cur = self.conn.execute(
            "INSERT INTO repositories(root, first_seen) VALUES(?,?)", (root, time.time())
        )
        return cur.lastrowid

    # -- incremental cache ------------------------------------------
    def get_cached(self, repo_id: int, path: str, sha256: str,
                   analyzer: str | None, analyzer_version: int) -> FileAnalysis | None:
        row = self.conn.execute(
            "SELECT facts_json, analyzer, analyzer_version, sha256, status "
            "FROM files WHERE repo_id=? AND path=?", (repo_id, path),
        ).fetchone()
        if row is None:
            return None
        if row["sha256"] != sha256:
            return None
        if row["analyzer"] != analyzer or row["analyzer_version"] != analyzer_version:
            return None
        if row["status"] == "error":
            return None
        try:
            return FileAnalysis.from_dict(json.loads(row["facts_json"]))
        except Exception:
            return None

    def put_file(self, repo_id: int, fa: FileAnalysis) -> None:
        self.conn.execute(
            "INSERT INTO files(repo_id,path,sha256,language,analyzer,analyzer_version,"
            "status,lines,size,facts_json,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(repo_id,path) DO UPDATE SET sha256=excluded.sha256, "
            "language=excluded.language, analyzer=excluded.analyzer, "
            "analyzer_version=excluded.analyzer_version, status=excluded.status, "
            "lines=excluded.lines, size=excluded.size, facts_json=excluded.facts_json, "
            "updated_at=excluded.updated_at",
            (repo_id, fa.path, fa.sha256, fa.language, fa.analyzer, fa.analyzer_version,
             fa.status, fa.lines, fa.size, json.dumps(fa.to_dict()), time.time()),
        )

    def prune(self, repo_id: int, keep_paths: set[str]) -> int:
        have = {r["path"] for r in self.conn.execute(
            "SELECT path FROM files WHERE repo_id=?", (repo_id,))}
        stale = have - keep_paths
        self.conn.executemany(
            "DELETE FROM files WHERE repo_id=? AND path=?",
            [(repo_id, p) for p in stale],
        )
        return len(stale)

    # -- normalised index (rebuilt each run) ----------------------
    def rebuild_index(self, repo_id: int, files: list[FileAnalysis]) -> None:
        for t in _INDEX_TABLES:
            self.conn.execute(f"DELETE FROM {t} WHERE repo_id=?", (repo_id,))
        for fa in files:
            for s in fa.symbols:
                self.conn.execute(
                    "INSERT INTO symbols VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (s.id, repo_id, s.file, s.name, s.qualified_name, s.kind, s.language,
                     s.line, s.end_line, s.parent, s.visibility,
                     json.dumps(s.params) if s.params is not None else None,
                     s.return_type, json.dumps(s.decorators), s.signature, s.doc),
                )
            for i in fa.imports:
                self.conn.execute(
                    "INSERT INTO imports VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (i.id, repo_id, i.file, i.language, i.raw, i.module,
                     json.dumps(i.names), i.line, i.kind, i.resolved_file),
                )
            for c in fa.calls:
                self.conn.execute(
                    "INSERT INTO calls VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (c.id, repo_id, c.file, c.language, c.caller, c.callee_expr,
                     c.callee_name, c.line, c.status, c.callee_symbol, c.callee_file),
                )
            for e in fa.endpoints:
                self.conn.execute(
                    "INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?,?)",
                    (e.id, repo_id, e.method, e.path, e.framework, e.handler,
                     e.file, e.line, e.language),
                )
            for s in fa.security:
                self.conn.execute(
                    "INSERT INTO security_locations VALUES(?,?,?,?,?,?,?,?,?)",
                    (s.id, repo_id, s.file, s.language, s.line, s.category,
                     s.subcategory, s.evidence, s.symbol),
                )

    # -- runs -------------------------------------------------------
    def record_run(self, repo_id: int, info: dict[str, Any]) -> int:
        cur = self.conn.execute(
            "INSERT INTO analysis_runs(repo_id,started_at,finished_at,commit_hash,"
            "files_total,files_parsed,files_cached,files_pruned,duration_sec,"
            "pipeline_version) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (repo_id, info["started_at"], info["finished_at"], info.get("commit"),
             info["files_total"], info["files_parsed"], info["files_cached"],
             info["files_pruned"], info["duration_sec"], info["pipeline_version"]),
        )
        return cur.lastrowid

    def last_run(self, repo_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM analysis_runs WHERE repo_id=? ORDER BY id DESC LIMIT 1",
            (repo_id,),
        ).fetchone()

    def counts(self, repo_id: int) -> dict[str, int]:
        out = {}
        for t in ("files", *_INDEX_TABLES):
            out[t] = self.conn.execute(
                f"SELECT COUNT(*) c FROM {t} WHERE repo_id=?", (repo_id,)
            ).fetchone()["c"]
        return out

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()
