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


def _text_safe(rows: list[tuple]) -> list[tuple]:
    """SQLite text must be valid UTF-8. Source such as Python's '\\ud83d\\udea8' parses into lone surrogates:
    rejoin valid pairs into the real character and replace any surrogate left over."""
    def fix(v):
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                return v.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return v
    return [tuple(fix(v) for v in r) for r in rows]

SCHEMA_VERSION = 8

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
    mtime_ns         INTEGER NOT NULL DEFAULT 0,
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

CREATE TABLE IF NOT EXISTS assigns (
    id TEXT, repo_id INTEGER NOT NULL, file TEXT, language TEXT, func TEXT,
    target TEXT, rhs TEXT, line INTEGER, rhs_names TEXT, rhs_call TEXT
);

-- ------------------------------------------------------------------ security
CREATE TABLE IF NOT EXISTS data_flow_paths (
    id TEXT, repo_id INTEGER NOT NULL, source_category TEXT, sink_category TEXT,
    certainty TEXT, sanitized INTEGER, sanitizer TEXT, hops INTEGER,
    file TEXT, line INTEGER, steps_json TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT, repo_id INTEGER NOT NULL, rule_id TEXT, title TEXT, severity TEXT,
    confidence REAL, cwe TEXT, owasp TEXT, file TEXT, line INTEGER, language TEXT,
    message TEXT, reasoning TEXT, endpoint TEXT, source TEXT, sink TEXT,
    flow_id TEXT, remediation TEXT, impact TEXT, nist TEXT, mitre TEXT,
    validation TEXT, status TEXT, category TEXT, engines TEXT
);
CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id TEXT, repo_id INTEGER NOT NULL, ord INTEGER, evidence TEXT
);
CREATE TABLE IF NOT EXISTS dependencies (
    id TEXT, repo_id INTEGER NOT NULL, ecosystem TEXT, name TEXT, version TEXT,
    manifest TEXT, line INTEGER, direct INTEGER, scope TEXT
);
CREATE TABLE IF NOT EXISTS secret_locations (
    id TEXT, repo_id INTEGER NOT NULL, file TEXT, line INTEGER, kind TEXT,
    evidence TEXT, entropy REAL
);
CREATE TABLE IF NOT EXISTS auth_points (
    id TEXT, repo_id INTEGER NOT NULL, kind TEXT, mechanism TEXT, file TEXT,
    line INTEGER, language TEXT, symbol TEXT, endpoint TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS db_operations (
    id TEXT, repo_id INTEGER NOT NULL, kind TEXT, library TEXT, file TEXT,
    line INTEGER, language TEXT, symbol TEXT, raw_sql INTEGER, evidence TEXT
);
CREATE TABLE IF NOT EXISTS external_services (
    id TEXT, repo_id INTEGER NOT NULL, kind TEXT, file TEXT, line INTEGER,
    language TEXT, target TEXT, method TEXT, symbol TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS tests (
    id TEXT, repo_id INTEGER NOT NULL, kind TEXT, name TEXT, file TEXT,
    line INTEGER, language TEXT, covers TEXT
);
CREATE TABLE IF NOT EXISTS security_graph_nodes (
    id TEXT, repo_id INTEGER NOT NULL, kind TEXT, label TEXT, ref TEXT, attrs TEXT
);
CREATE TABLE IF NOT EXISTS security_graph_edges (
    repo_id INTEGER NOT NULL, src TEXT, dst TEXT, kind TEXT
);

-- ----------------------------------------------------- precise (SCIP) overlay
CREATE TABLE IF NOT EXISTS scip_runs (
    id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL, ran_at REAL,
    indexers TEXT, documents INTEGER, symbols INTEGER, resolved_calls INTEGER,
    resolved_imports INTEGER, scip_version INTEGER, errors TEXT
);
CREATE TABLE IF NOT EXISTS scip_symbols (
    repo_id INTEGER NOT NULL, symbol TEXT, qualified_name TEXT, kind TEXT,
    language TEXT, file TEXT, line INTEGER, doc TEXT
);
CREATE TABLE IF NOT EXISTS scip_calls (
    repo_id INTEGER NOT NULL, file TEXT, line INTEGER, caller TEXT, callee TEXT,
    callee_symbol TEXT, callee_file TEXT, language TEXT
);
CREATE TABLE IF NOT EXISTS scip_imports (
    repo_id INTEGER NOT NULL, file TEXT, line INTEGER, symbol TEXT, module TEXT,
    resolved_file TEXT, language TEXT
);

-- ------------------------------------------------------------------- agent
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY, repo_id INTEGER NOT NULL, objective TEXT, plan_json TEXT,
    started_at REAL, finished_at REAL, duration_sec REAL, budget INTEGER,
    llm TEXT, summary TEXT, token_usage INTEGER
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT, investigation_id TEXT, statement TEXT, target TEXT, status TEXT,
    confidence REAL, evidence_json TEXT
);
CREATE TABLE IF NOT EXISTS agent_actions (
    investigation_id TEXT, ord INTEGER, tool TEXT, args_json TEXT,
    result_summary TEXT, ts REAL, thought TEXT, observation_full TEXT
);
-- LLM response cache (summarise() only): re-running `investigate`/`ask` on
-- unchanged evidence costs zero tokens on a hit. Not in the schema-version
-- drop list — it deliberately survives a security-table rebuild.
CREATE TABLE IF NOT EXISTS llm_cache (
    key TEXT PRIMARY KEY, repo_id INTEGER NOT NULL, response TEXT NOT NULL,
    created_at REAL
);

CREATE INDEX IF NOT EXISTS ix_files_path_sha  ON files(path, sha256);
CREATE INDEX IF NOT EXISTS ix_sym_repo_kind   ON symbols(repo_id, kind);
CREATE INDEX IF NOT EXISTS ix_sym_repo_qual   ON symbols(repo_id, qualified_name);
CREATE INDEX IF NOT EXISTS ix_sym_repo_file   ON symbols(repo_id, file);
CREATE INDEX IF NOT EXISTS ix_imp_repo_file   ON imports(repo_id, file);
CREATE INDEX IF NOT EXISTS ix_call_repo_caller ON calls(repo_id, caller);
CREATE INDEX IF NOT EXISTS ix_call_repo_name  ON calls(repo_id, callee_name);
CREATE INDEX IF NOT EXISTS ix_ep_repo         ON endpoints(repo_id);
CREATE INDEX IF NOT EXISTS ix_sec_repo        ON security_locations(repo_id);
CREATE INDEX IF NOT EXISTS ix_asg_repo_func   ON assigns(repo_id, func);
CREATE INDEX IF NOT EXISTS ix_find_repo_rule  ON findings(repo_id, rule_id);
CREATE INDEX IF NOT EXISTS ix_find_repo_sev   ON findings(repo_id, severity);
CREATE INDEX IF NOT EXISTS ix_flow_repo       ON data_flow_paths(repo_id);
CREATE INDEX IF NOT EXISTS ix_dep_repo        ON dependencies(repo_id);
CREATE INDEX IF NOT EXISTS ix_auth_repo       ON auth_points(repo_id);
CREATE INDEX IF NOT EXISTS ix_dbop_repo       ON db_operations(repo_id);
CREATE INDEX IF NOT EXISTS ix_scipsym_repo    ON scip_symbols(repo_id, qualified_name);
CREATE INDEX IF NOT EXISTS ix_scipcall_repo   ON scip_calls(repo_id, caller);
CREATE INDEX IF NOT EXISTS ix_scipimp_repo    ON scip_imports(repo_id, file);
"""

_INDEX_TABLES = ("symbols", "imports", "calls", "endpoints",
                 "security_locations", "assigns")

_SCIP_TABLES = ("scip_runs", "scip_symbols", "scip_calls", "scip_imports")

_SECURITY_TABLES = ("data_flow_paths", "findings", "finding_evidence",
                    "dependencies", "secret_locations", "auth_points",
                    "db_operations", "external_services", "tests",
                    "security_graph_nodes", "security_graph_edges")


class Store:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        # a generous busy-timeout: the dashboard opens a fresh Store per
        # read-only API call (server.py::list_investigations etc.) while a
        # long scan may be mid-write-transaction against the same file on
        # another thread — wait for it rather than failing immediately on
        # the sqlite3 default (5s), which a large repo's scan can exceed.
        self.conn = sqlite3.connect(db_path, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self) -> None:
        cur = self.conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone() if self._has_table("meta") else None
        if cur is not None and int(cur["value"]) == SCHEMA_VERSION:
            return   # already current -- no write needed. Without this,
                     # every Store() construction (including the read-only
                     # ones above) unconditionally re-runs a schema-version
                     # UPSERT, taking a write lock it doesn't need and
                     # colliding with a concurrent scan's real write.
        if cur is not None:
            # a real version mismatch (we already returned above on a match)
            # -- simplest safe migration: drop derived + cache tables, keep nothing
            for t in ("files", *_INDEX_TABLES, *_SECURITY_TABLES, *_SCIP_TABLES,
                      "analysis_runs"):
                self.conn.execute(f"DROP TABLE IF EXISTS {t}")
        self.conn.executescript(SCHEMA)
        # `investigations` is deliberately not in the schema-version drop
        # list above (investigation history should survive an unrelated
        # security-table rebuild) — so a new column needs an explicit
        # additive migration rather than relying on CREATE TABLE.
        self._ensure_column("investigations", "token_usage", "INTEGER")
        # `agent_actions` (like `investigations`) is deliberately not in the
        # drop list above — a dynamic (ReAct) run's full transcript is the
        # audit value of that mode and should survive an unrelated rebuild.
        self._ensure_column("agent_actions", "thought", "TEXT")
        self._ensure_column("agent_actions", "observation_full", "TEXT")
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

    def _ensure_column(self, table: str, column: str, decl: str) -> None:
        cols = {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")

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
    def file_row(self, repo_id: int, path: str) -> sqlite3.Row | None:
        """The raw cache row for one path (for the stat / mtime fast-path)."""
        return self.conn.execute(
            "SELECT sha256, mtime_ns, size, analyzer, analyzer_version, status "
            "FROM files WHERE repo_id=? AND path=?", (repo_id, path),
        ).fetchone()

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

    def get_cached_by_content(self, path: str, sha256: str, analyzer: str | None,
                              analyzer_version: int) -> FileAnalysis | None:
        """The same lookup across every repository root in this store: parsing is a pure function of
        `(path, bytes)` (`core._parse_one`; import resolution happens later, in `graph.py`), so a file with this
        path and content parsed by this analyzer version in another checkout -- e.g. the merge-base worktree
        `repomap ci` scans next to the head -- has exactly these facts."""
        row = self.conn.execute(
            "SELECT facts_json FROM files WHERE path=? AND sha256=? AND analyzer IS ? "
            "AND analyzer_version=? AND status!='error' LIMIT 1",
            (path, sha256, analyzer, analyzer_version),
        ).fetchone()
        if row is None:
            return None
        try:
            return FileAnalysis.from_dict(json.loads(row["facts_json"]))
        except Exception:
            return None

    def forget_repo(self, root: str) -> None:
        """Drop every row for one repository root (a temporary checkout that will not exist again)."""
        row = self.conn.execute("SELECT id FROM repositories WHERE root=?", (root,)).fetchone()
        if row is None:
            return
        tables = [r[0] for r in self.conn.execute(
            "SELECT m.name FROM sqlite_master m WHERE m.type='table' AND EXISTS "
            "(SELECT 1 FROM pragma_table_info(m.name) p WHERE p.name='repo_id')")]
        for t in tables:
            # table names come from sqlite_master, not from input; quoted as identifiers anyway
            self.conn.execute('DELETE FROM "{}" WHERE repo_id=?'.format(t.replace('"', '""')), (row["id"],))
        self.conn.execute("DELETE FROM repositories WHERE id=?", (row["id"],))
        self.conn.commit()

    def touch_mtime(self, repo_id: int, path: str, mtime_ns: int) -> None:
        """Refresh the recorded mtime after a content-hash cache hit, so the
        next run takes the cheap stat path instead of re-hashing."""
        self.conn.execute(
            "UPDATE files SET mtime_ns=? WHERE repo_id=? AND path=?",
            (mtime_ns, repo_id, path))

    def put_file(self, repo_id: int, fa: FileAnalysis, *, mtime_ns: int = 0) -> None:
        self.conn.execute(
            "INSERT INTO files(repo_id,path,sha256,mtime_ns,language,analyzer,"
            "analyzer_version,status,lines,size,facts_json,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(repo_id,path) DO UPDATE SET sha256=excluded.sha256, "
            "mtime_ns=excluded.mtime_ns, language=excluded.language, "
            "analyzer=excluded.analyzer, analyzer_version=excluded.analyzer_version, "
            "status=excluded.status, lines=excluded.lines, size=excluded.size, "
            "facts_json=excluded.facts_json, updated_at=excluded.updated_at",
            (repo_id, fa.path, fa.sha256, mtime_ns, fa.language, fa.analyzer,
             fa.analyzer_version, fa.status, fa.lines, fa.size,
             json.dumps(fa.to_dict()), time.time()),
        )

    def put_stubs(self, repo_id: int, fas: list[FileAnalysis]) -> None:
        """Bulk-write not-analysed files (no facts to speak of) in one statement."""
        now = time.time()
        empty = json.dumps({})
        self.conn.executemany(
            "INSERT INTO files(repo_id,path,sha256,mtime_ns,language,analyzer,"
            "analyzer_version,status,lines,size,facts_json,updated_at) "
            "VALUES(?,?,?,0,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(repo_id,path) DO UPDATE SET sha256=excluded.sha256, "
            "mtime_ns=0, language=excluded.language, analyzer=excluded.analyzer, "
            "analyzer_version=excluded.analyzer_version, status=excluded.status, "
            "lines=excluded.lines, size=excluded.size, "
            "facts_json=excluded.facts_json, updated_at=excluded.updated_at",
            [(repo_id, fa.path, fa.sha256, fa.language, fa.analyzer,
              fa.analyzer_version, fa.status, fa.lines, fa.size,
              json.dumps(fa.to_dict()), now) for fa in fas],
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
        syms, imps, cls, eps, secs, asg = [], [], [], [], [], []
        for fa in files:
            for s in fa.symbols:
                syms.append(
                    (s.id, repo_id, s.file, s.name, s.qualified_name, s.kind, s.language,
                     s.line, s.end_line, s.parent, s.visibility,
                     json.dumps(s.params) if s.params is not None else None,
                     s.return_type, json.dumps(s.decorators), s.signature, s.doc))
            for i in fa.imports:
                imps.append(
                    (i.id, repo_id, i.file, i.language, i.raw, i.module,
                     json.dumps(i.names), i.line, i.kind, i.resolved_file))
            for c in fa.calls:
                cls.append(
                    (c.id, repo_id, c.file, c.language, c.caller, c.callee_expr,
                     c.callee_name, c.line, c.status, c.callee_symbol, c.callee_file))
            for e in fa.endpoints:
                eps.append(
                    (e.id, repo_id, e.method, e.path, e.framework, e.handler,
                     e.file, e.line, e.language))
            for s in fa.security:
                secs.append(
                    (s.id, repo_id, s.file, s.language, s.line, s.category,
                     s.subcategory, s.evidence, s.symbol))
            for a in fa.assigns:
                asg.append(
                    (a.id, repo_id, a.file, a.language, a.func, a.target, a.rhs,
                     a.line, json.dumps(a.rhs_names), a.rhs_call))
        self.conn.executemany(
            "INSERT INTO symbols VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", _text_safe(syms))
        self.conn.executemany(
            "INSERT INTO imports VALUES(?,?,?,?,?,?,?,?,?,?)", _text_safe(imps))
        self.conn.executemany(
            "INSERT INTO calls VALUES(?,?,?,?,?,?,?,?,?,?,?)", _text_safe(cls))
        self.conn.executemany(
            "INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?,?)", _text_safe(eps))
        self.conn.executemany(
            "INSERT INTO security_locations VALUES(?,?,?,?,?,?,?,?,?)", _text_safe(secs))
        self.conn.executemany(
            "INSERT INTO assigns VALUES(?,?,?,?,?,?,?,?,?,?)", _text_safe(asg))

    # -- security layer (written by `repomap security`) ----------
    def write_security(self, repo_id: int, sec: dict[str, Any]) -> None:
        for t in _SECURITY_TABLES:
            self.conn.execute(f"DELETE FROM {t} WHERE repo_id=?", (repo_id,))
        for p in sec.get("data_flow_paths", []):
            self.conn.execute(
                "INSERT INTO data_flow_paths VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (p["id"], repo_id, p["source_category"], p["sink_category"],
                 p["certainty"], int(p["sanitized"]), p.get("sanitizer"),
                 p["hops"], p["file"], p["line"], json.dumps(p["steps"])))
        for f in sec.get("findings", []):
            self.conn.execute(
                "INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f["id"], repo_id, f["rule_id"], f["title"], f["severity"],
                 f["confidence"], f.get("cwe"), f.get("owasp"), f["file"], f["line"],
                 f["language"], f["message"], f.get("reasoning", ""), f.get("endpoint"),
                 f.get("source"), f.get("sink"), f.get("flow_id"),
                 f.get("remediation", ""), f.get("impact", ""), f.get("nist"), f.get("mitre"),
                 f.get("validation", "not-run"),
                 f.get("status", "reported"), f.get("category"),
                 json.dumps(f.get("engines", ["repomap"]))))
            for i, ev in enumerate(f.get("evidence", [])):
                self.conn.execute("INSERT INTO finding_evidence VALUES(?,?,?,?)",
                                  (f["id"], repo_id, i, ev))
        for d in sec.get("dependencies", []):
            self.conn.execute(
                "INSERT INTO dependencies VALUES(?,?,?,?,?,?,?,?,?)",
                (d["id"], repo_id, d["ecosystem"], d["name"], d.get("version"),
                 d["manifest"], d.get("line", 0), int(d.get("direct", True)),
                 d.get("scope")))
        for s in sec.get("secrets", []):
            self.conn.execute("INSERT INTO secret_locations VALUES(?,?,?,?,?,?,?)",
                              (s["id"], repo_id, s["file"], s["line"], s["kind"],
                               s["evidence"], s.get("entropy", 0.0)))
        for a in sec.get("auth_points", []):
            self.conn.execute(
                "INSERT INTO auth_points VALUES(?,?,?,?,?,?,?,?,?,?)",
                (a["id"], repo_id, a["kind"], a["mechanism"], a["file"], a["line"],
                 a["language"], a.get("symbol"), a.get("endpoint"), a.get("evidence", "")))
        for o in sec.get("db_operations", []):
            self.conn.execute(
                "INSERT INTO db_operations VALUES(?,?,?,?,?,?,?,?,?,?)",
                (o["id"], repo_id, o["kind"], o["library"], o["file"], o["line"],
                 o["language"], o.get("symbol"), int(o.get("raw_sql", False)),
                 o.get("evidence", "")))
        for x in sec.get("external_services", []):
            self.conn.execute(
                "INSERT INTO external_services VALUES(?,?,?,?,?,?,?,?,?,?)",
                (x["id"], repo_id, x["kind"], x["file"], x["line"], x["language"],
                 x.get("target"), x.get("method"), x.get("symbol"), x.get("evidence", "")))
        for t in sec.get("tests", []):
            self.conn.execute(
                "INSERT INTO tests VALUES(?,?,?,?,?,?,?,?)",
                (t["id"], repo_id, t["kind"], t["name"], t["file"], t["line"],
                 t["language"], json.dumps(t.get("covers", []))))
        for n in sec.get("graph_nodes", []):
            self.conn.execute("INSERT INTO security_graph_nodes VALUES(?,?,?,?,?,?)",
                              (n["id"], repo_id, n["kind"], n["label"],
                               n.get("ref"), json.dumps(n.get("attrs", {}))))
        for e in sec.get("graph_edges", []):
            self.conn.execute("INSERT INTO security_graph_edges VALUES(?,?,?,?)",
                              (repo_id, e["src"], e["dst"], e["kind"]))

    # -- precise (SCIP) overlay (written by `analyze --scip`) ----------
    def write_scip(self, repo_id: int, scip: dict[str, Any]) -> None:
        for t in _SCIP_TABLES:
            self.conn.execute(f"DELETE FROM {t} WHERE repo_id=?", (repo_id,))
        s = scip.get("summary", {})
        self.conn.execute(
            "INSERT INTO scip_runs(repo_id,ran_at,indexers,documents,symbols,"
            "resolved_calls,resolved_imports,scip_version,errors) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (repo_id, time.time(), json.dumps(s.get("indexers", [])),
             s.get("documents", 0), s.get("symbols", 0), s.get("resolved_calls", 0),
             s.get("resolved_imports", 0), s.get("scip_version"),
             json.dumps(s.get("errors", []))))
        self.conn.executemany(
            "INSERT INTO scip_symbols VALUES(?,?,?,?,?,?,?,?)",
            [(repo_id, x["symbol"], x["qualified_name"], x["kind"], x["language"],
              x["file"], x["line"], x.get("doc", "")) for x in scip.get("symbols", [])])
        self.conn.executemany(
            "INSERT INTO scip_calls VALUES(?,?,?,?,?,?,?,?)",
            [(repo_id, x["file"], x["line"], x.get("caller"), x["callee"],
              x["callee_symbol"], x["callee_file"], x["language"])
             for x in scip.get("calls", [])])
        self.conn.executemany(
            "INSERT INTO scip_imports VALUES(?,?,?,?,?,?,?)",
            [(repo_id, x["file"], x["line"], x["symbol"], x.get("module", ""),
              x.get("resolved_file"), x["language"]) for x in scip.get("imports", [])])

    def rows(self, table: str, repo_id: int, where: str = "", params: tuple = ()) -> list:
        q = f"SELECT * FROM {table} WHERE repo_id=?"
        if where:
            q += " AND " + where
        return list(self.conn.execute(q, (repo_id, *params)))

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

    # -- LLM response cache (agent/llm.py's CachingLLM) -----------
    def get_llm_cache(self, key: str) -> str | None:
        r = self.conn.execute("SELECT response FROM llm_cache WHERE key=?", (key,)).fetchone()
        return r["response"] if r else None

    def put_llm_cache(self, repo_id: int, key: str, response: str) -> None:
        self.conn.execute(
            "INSERT INTO llm_cache VALUES(?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET response=excluded.response, "
            "created_at=excluded.created_at",
            (key, repo_id, response, time.time()))
        self.commit()

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()
