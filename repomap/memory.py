"""Semantic memory layer — hybrid retrieval over the knowledge store.

The deterministic tables answer *exact* questions ("callers of X", "endpoints
without authz"). This layer adds *approximate* recall: embed every symbol,
endpoint and finding once, and retrieve by meaning. It is the RepoMap-native
answer to the "open-source AI-memory tools" survey — a local, no-API vector
index living inside the same ``repomap.db``.

Design choices that match the rest of the codebase:

* **Optional.** Needs ``sqlite-vec`` + an embedder (``fastembed`` by default).
  If either is missing, :func:`available` is ``False`` and every entry point
  is a no-op — the parse/security/agent layers never depend on this.
* **Local, no API.** ``fastembed`` runs a small ONNX model on CPU. A
  dependency-free ``hash`` embedder is available for offline/CI use.
* **Hash-gated.** An item is re-embedded only when its text changes, so
  re-indexing an unchanged repo costs one hash per item and zero inference.
* **Isolated.** This module owns its two tables and opens its own connection
  (``sqlite-vec`` must be loaded on the connection). :class:`repomap.store.Store`
  is untouched and stays extension-free.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from pathlib import Path
from typing import Any, Iterable, Protocol

_DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"


# ---------------------------------------------------------------------------
# embedders
# ---------------------------------------------------------------------------


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class HashEmbedder:
    """Deterministic, dependency-free, no network. Hashed bag-of-tokens →
    unit vector. Quality is modest but it keeps the feature usable offline and
    makes the pipeline testable without downloading a model."""

    name = "hash-256"
    dim = 256

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = [0.0] * self.dim
            toks = _tokenize(t)
            for tok in toks:
                h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(),
                                   "little")
                v[h % self.dim] += 1.0
                v[(h >> 8) % self.dim] -= 1.0
            out.append(_l2(v))
        return out


class FastEmbedEmbedder:
    """Wraps :class:`fastembed.TextEmbedding` (ONNX, CPU, model cached on first
    use under the HF cache)."""

    def __init__(self, model_name: str = _DEFAULT_MODEL):
        from fastembed import TextEmbedding

        self._model = TextEmbedding(model_name=model_name)
        self.name = f"fastembed:{model_name}"
        probe = next(iter(self._model.embed(["dimension probe"])))
        self.dim = int(len(probe))

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(map(float, v)) for v in self._model.embed(list(texts))]


def _spec_from_tag(tag: str) -> str:
    """`"hash-256/256"` -> `"hash"`,  `"fastembed:M/384"` -> `"fastembed:M"`."""
    name = tag.rsplit("/", 1)[0]
    return "hash" if name.startswith("hash") else name


def get_embedder(spec: str | None) -> Embedder | None:
    """`spec` — None (auto: fastembed else None), ``"hash"``, ``"fastembed"``,
    ``"fastembed:<model-name>"``, or a stored ``memory_meta`` tag."""
    if spec and "/" in spec and (spec.startswith("hash") or spec.startswith("fastembed:")):
        spec = _spec_from_tag(spec)
    if spec and spec.startswith("hash"):
        return HashEmbedder()
    if spec in (None, "fastembed", "auto") or (spec and spec.startswith("fastembed:")):
        model = _DEFAULT_MODEL
        if spec and ":" in spec:
            model = spec.split(":", 1)[1]
        try:
            return FastEmbedEmbedder(model)
        except Exception:
            return None if spec in (None, "auto") else HashEmbedder()
    return None


def available(spec: str | None = None) -> bool:
    if not _vec_ok():
        return False
    return get_embedder(spec) is not None


# ---------------------------------------------------------------------------
# the store
# ---------------------------------------------------------------------------


def _vec_ok() -> bool:
    try:
        import sqlite_vec  # noqa: F401
    except Exception:
        return False
    return hasattr(sqlite3.Connection, "enable_load_extension")


class Memory:
    """Semantic index for one ``repomap.db``. Construct via :meth:`open`."""

    def __init__(self, conn: sqlite3.Connection, embedder: Embedder):
        self.conn = conn
        self.embedder = embedder
        self._ensure_schema()

    # -- lifecycle ------------------------------------------------------
    @classmethod
    def open(cls, cache_dir: Path, embedder: Embedder | None = None) -> "Memory | None":
        if not _vec_ok():
            return None
        db = Path(cache_dir) / "repomap.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        # same shared repomap.db a concurrent scan may be mid-write on --
        # see store.py's Store.__init__ for the full explanation.
        conn = sqlite3.connect(db, timeout=30)
        conn.row_factory = sqlite3.Row
        emb = embedder
        if emb is None:
            # reconstruct whatever built the existing index, so a read path
            # never triggers the embedder-mismatch reset in _ensure_schema
            try:
                tag = conn.execute(
                    "SELECT value FROM memory_meta WHERE key='embedder'").fetchone()
            except sqlite3.OperationalError:
                tag = None
            emb = get_embedder(tag["value"] if tag else None)
        if emb is None:
            conn.close()
            return None
        try:
            import sqlite_vec
            conn.enable_load_extension(True)
            sqlite_vec.load(conn)
            conn.enable_load_extension(False)
        except Exception:
            conn.close()
            return None
        return cls(conn, emb)

    @staticmethod
    def index_exists(cache_dir: Path, repo: Path) -> bool:
        """Cheap check — plain sqlite, no extension, no embedder/model load.
        ``True`` iff a prior ``analyze --memory`` populated this repo."""
        db = Path(cache_dir) / "repomap.db"
        if not db.exists():
            return False
        try:
            conn = sqlite3.connect(db, timeout=30)
            row = conn.execute(
                "SELECT 1 FROM memory_items WHERE repo_key=? LIMIT 1",
                (str(Path(repo).resolve()),)).fetchone()
            conn.close()
            return row is not None
        except sqlite3.OperationalError:
            return False

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # -- schema (+ embedder-compat reset) ----------------------------
    def _ensure_schema(self) -> None:
        c = self.conn
        c.execute("CREATE TABLE IF NOT EXISTS memory_meta "
                  "(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute(
            "CREATE TABLE IF NOT EXISTS memory_items ("
            " rowid INTEGER PRIMARY KEY,"
            " repo_key TEXT NOT NULL, kind TEXT NOT NULL, ref_id TEXT NOT NULL,"
            " text TEXT NOT NULL, content_hash TEXT NOT NULL,"
            " file TEXT, line INTEGER, meta TEXT,"
            " UNIQUE(repo_key, kind, ref_id))")
        row = c.execute("SELECT value FROM memory_meta WHERE key='embedder'").fetchone()
        tag = f"{self.embedder.name}/{self.embedder.dim}"
        if row is not None and row["value"] != tag:
            # embedder or dimension changed — the vectors are incomparable
            c.execute("DROP TABLE IF EXISTS memory_vec")
            c.execute("DELETE FROM memory_items")
        c.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS memory_vec USING "
                  f"vec0(embedding float[{self.embedder.dim}])")
        c.execute("INSERT INTO memory_meta(key,value) VALUES('embedder',?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (tag,))
        c.commit()

    # -- indexing --------------------------------------------------
    def index_model(self, repo: Path, model: dict[str, Any]) -> dict[str, int]:
        repo_key = str(Path(repo).resolve())
        items = list(_items_from_model(model))
        want = {(it["kind"], it["ref_id"]): it for it in items}

        have = {(r["kind"], r["ref_id"]): (r["rowid"], r["content_hash"])
                for r in self.conn.execute(
                    "SELECT rowid,kind,ref_id,content_hash FROM memory_items "
                    "WHERE repo_key=?", (repo_key,))}

        stale = [rowid for key, (rowid, _h) in have.items() if key not in want]
        changed = [it for key, it in want.items()
                   if key not in have or have[key][1] != it["content_hash"]]
        unchanged = len(want) - len(changed)

        for rowid in stale:
            self.conn.execute("DELETE FROM memory_items WHERE rowid=?", (rowid,))
            self.conn.execute("DELETE FROM memory_vec WHERE rowid=?", (rowid,))

        if changed:
            vecs = self.embedder.embed([it["text"] for it in changed])
            for it, vec in zip(changed, vecs):
                prev = have.get((it["kind"], it["ref_id"]))
                if prev:
                    rowid = prev[0]
                    self.conn.execute(
                        "UPDATE memory_items SET text=?,content_hash=?,file=?,line=?,"
                        "meta=? WHERE rowid=?",
                        (it["text"], it["content_hash"], it["file"], it["line"],
                         json.dumps(it["meta"]), rowid))
                    self.conn.execute("DELETE FROM memory_vec WHERE rowid=?", (rowid,))
                else:
                    cur = self.conn.execute(
                        "INSERT INTO memory_items(repo_key,kind,ref_id,text,"
                        "content_hash,file,line,meta) VALUES(?,?,?,?,?,?,?,?)",
                        (repo_key, it["kind"], it["ref_id"], it["text"],
                         it["content_hash"], it["file"], it["line"],
                         json.dumps(it["meta"])))
                    rowid = cur.lastrowid
                self.conn.execute("INSERT INTO memory_vec(rowid,embedding) VALUES(?,?)",
                                  (rowid, _serialize(vec)))
        self.conn.commit()
        return {"total": len(want), "embedded": len(changed),
                "unchanged": unchanged, "pruned": len(stale)}

    # -- retrieval -----------------------------------------------
    def search(self, repo: Path, query: str, *, kind: str | None = None,
               k: int = 10) -> list[dict]:
        repo_key = str(Path(repo).resolve())
        qv = _serialize(self.embedder.embed([query])[0])
        # over-fetch, then filter by repo/kind in Python (vec0 KNN predates
        # rich WHERE support across sqlite-vec versions)
        rows = self.conn.execute(
            "SELECT v.distance AS distance, i.repo_key, i.kind, i.ref_id, "
            "       i.text, i.file, i.line, i.meta "
            "FROM memory_vec v JOIN memory_items i ON i.rowid = v.rowid "
            "WHERE v.embedding MATCH ? AND k = ? "
            "ORDER BY v.distance", (qv, max(k * 10, 100))).fetchall()
        out = []
        for r in rows:
            if r["repo_key"] != repo_key:
                continue
            if kind and r["kind"] != kind:
                continue
            out.append({
                "kind": r["kind"], "ref_id": r["ref_id"], "text": r["text"],
                "file": r["file"], "line": r["line"],
                "score": round(1.0 - float(r["distance"]), 4),
                "meta": _loads(r["meta"]),
            })
            if len(out) >= k:
                break
        return out

    def stats(self, repo: Path) -> dict[str, Any]:
        repo_key = str(Path(repo).resolve())
        by_kind = {r["kind"]: r["n"] for r in self.conn.execute(
            "SELECT kind, COUNT(*) n FROM memory_items WHERE repo_key=? GROUP BY kind",
            (repo_key,))}
        return {"embedder": f"{self.embedder.name}/{self.embedder.dim}",
                "items": sum(by_kind.values()), "by_kind": by_kind}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _items_from_model(model: dict[str, Any]) -> Iterable[dict[str, Any]]:
    for s in model.get("symbols", []):
        if s.get("kind") == "__nest__":
            continue
        text = " ".join(filter(None, [
            s.get("kind"), s.get("qualified_name"),
            s.get("signature") or s.get("name"),
            f"returns {s['return_type']}" if s.get("return_type") else None,
            s.get("doc"),
            f"[{s.get('language')}]",
        ]))
        yield _item("symbol", s["id"], text, s.get("file"), s.get("line"),
                    {"language": s.get("language"), "kind": s.get("kind"),
                     "qualified_name": s.get("qualified_name")})
    for e in model.get("endpoints", []):
        text = (f"HTTP endpoint {e['method']} {e['path']} "
                f"handler {e['handler']} framework {e['framework']}")
        yield _item("endpoint", e["id"], text, e.get("file"), e.get("line"),
                    {"method": e["method"], "path": e["path"]})
    sec = model.get("security") or {}
    for f in sec.get("findings", []):
        text = (f"{f['severity']} security finding {f['rule_id']} {f.get('title','')}: "
                f"{f.get('message','')} {f.get('cwe') or ''}")
        yield _item("finding", f["id"], text, f.get("file"), f.get("line"),
                    {"rule_id": f["rule_id"], "severity": f["severity"],
                     "cwe": f.get("cwe")})


def _item(kind: str, ref_id: str, text: str, file, line, meta) -> dict[str, Any]:
    text = " ".join(text.split())
    return {"kind": kind, "ref_id": ref_id, "text": text,
            "content_hash": hashlib.sha1(text.encode("utf-8")).hexdigest(),
            "file": file, "line": line or 0, "meta": meta}


def _tokenize(t: str) -> list[str]:
    import re
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]+", t.lower())


def _l2(v: list[float]) -> list[float]:
    n = sum(x * x for x in v) ** 0.5 or 1.0
    return [x / n for x in v]


def _serialize(vec: list[float]) -> bytes:
    return struct.pack(f"{len(vec)}f", *vec)


def _loads(s):
    try:
        return json.loads(s) if s else {}
    except Exception:
        return {}
