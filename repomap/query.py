"""Repository Intelligence Query API — the stable tool interface.

Pure read-only functions over the SQLite knowledge store. The agent layer uses
**only** this module to reach RepoMap; it never touches tables directly. Results
are compact JSON-able structures; raw file content is returned only by
:meth:`Query.snippet` and only for an explicit range.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .store import Store


def _j(v):
    try:
        return json.loads(v) if v else []
    except Exception:
        return []


def _row(r) -> dict:
    return {k: r[k] for k in r.keys()}


class Query:
    def __init__(self, cache_dir: Path, repo: Path):
        self.repo = Path(repo).resolve()
        self.store = Store(Path(cache_dir) / "repomap.db")
        self.rid = self.store.repo_id(str(self.repo))

    def close(self):
        self.store.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # -- symbols --------------------------------------------------
    def search_symbols(self, term: str, kind: str | None = None,
                       language: str | None = None, limit: int = 50) -> list[dict]:
        q = ("SELECT name,qualified_name,kind,language,file,line,end_line,signature "
             "FROM symbols WHERE repo_id=? AND (qualified_name LIKE ? OR name LIKE ?)")
        p: list = [self.rid, f"%{term}%", f"%{term}%"]
        if kind:
            q += " AND kind=?"; p.append(kind)
        if language:
            q += " AND language=?"; p.append(language)
        q += " ORDER BY (name=?) DESC, length(qualified_name) LIMIT ?"
        p += [term, limit]
        return [_row(r) for r in self.store.conn.execute(q, p)]

    def get_symbol(self, qualified_name: str) -> dict | None:
        r = self.store.conn.execute(
            "SELECT * FROM symbols WHERE repo_id=? AND qualified_name=? LIMIT 1",
            (self.rid, qualified_name)).fetchone()
        if not r:
            return None
        d = _row(r)
        d["params"] = _j(d.get("params"))
        d["decorators"] = _j(d.get("decorators"))
        return d

    get_function = get_symbol

    def get_file(self, path: str) -> dict | None:
        r = self.store.conn.execute(
            "SELECT path,language,analyzer,status,lines,size FROM files "
            "WHERE repo_id=? AND path=?", (self.rid, path)).fetchone()
        if not r:
            return None
        d = _row(r)
        d["symbols"] = [_row(x) for x in self.store.conn.execute(
            "SELECT name,qualified_name,kind,line FROM symbols WHERE repo_id=? AND file=? "
            "ORDER BY line", (self.rid, path))]
        d["endpoints"] = [_row(x) for x in self.store.conn.execute(
            "SELECT method,path,handler,line FROM endpoints WHERE repo_id=? AND file=?",
            (self.rid, path))]
        return d

    # -- graph ---------------------------------------------------
    def get_callers(self, qualified_name: str) -> list[dict]:
        return [_row(r) for r in self.store.conn.execute(
            "SELECT DISTINCT caller,file,line FROM calls WHERE repo_id=? "
            "AND callee_symbol=? AND caller IS NOT NULL ORDER BY file,line",
            (self.rid, qualified_name))]

    def get_callees(self, qualified_name: str) -> list[dict]:
        return [_row(r) for r in self.store.conn.execute(
            "SELECT callee_expr,callee_name,callee_symbol,status,line FROM calls "
            "WHERE repo_id=? AND caller=? ORDER BY line", (self.rid, qualified_name))]

    def get_imports(self, path: str) -> list[dict]:
        return [_row(r) for r in self.store.conn.execute(
            "SELECT module,names,kind,resolved_file,line FROM imports "
            "WHERE repo_id=? AND file=? ORDER BY line", (self.rid, path))]

    def get_dependents(self, path: str) -> list[str]:
        return [r["file"] for r in self.store.conn.execute(
            "SELECT DISTINCT file FROM imports WHERE repo_id=? AND resolved_file=?",
            (self.rid, path))]

    # -- endpoints / security locations ------------------------
    def get_endpoints(self, method: str | None = None, path_like: str | None = None) -> list[dict]:
        q = "SELECT method,path,framework,handler,file,line,language FROM endpoints WHERE repo_id=?"
        p: list = [self.rid]
        if method:
            q += " AND method=?"; p.append(method.upper())
        if path_like:
            q += " AND path LIKE ?"; p.append(f"%{path_like}%")
        return [_row(r) for r in self.store.conn.execute(q + " ORDER BY path", p)]

    def get_security_locations(self, category: str | None = None,
                               subcategory: str | None = None) -> list[dict]:
        q = ("SELECT category,subcategory,file,line,evidence,symbol,language "
             "FROM security_locations WHERE repo_id=?")
        p: list = [self.rid]
        if category:
            q += " AND category=?"; p.append(category)
        if subcategory:
            q += " AND subcategory=?"; p.append(subcategory)
        return [_row(r) for r in self.store.conn.execute(q, p)]

    def get_sources(self) -> list[dict]:
        return self.get_security_locations(category="source")

    def get_sinks(self, subcategory: str | None = None) -> list[dict]:
        return self.get_security_locations(category="sink", subcategory=subcategory)

    # -- data flow --------------------------------------------
    def _flows(self, where: str = "", params: tuple = ()) -> list[dict]:
        rows = self.store.rows("data_flow_paths", self.rid, where, params)
        out = []
        for r in rows:
            d = _row(r)
            d["steps"] = _j(d.pop("steps_json"))
            d["sanitized"] = bool(d["sanitized"])
            out.append(d)
        return out

    def find_source_sink_paths(self, source_category: str | None = None,
                               sink_category: str | None = None,
                               include_sanitized: bool = False) -> list[dict]:
        conds, params = [], []
        if source_category:
            conds.append("source_category=?"); params.append(source_category)
        if sink_category:
            conds.append("sink_category=?"); params.append(sink_category)
        if not include_sanitized:
            conds.append("sanitized=0")
        flows = self._flows(" AND ".join(conds), tuple(params))
        return sorted(flows, key=lambda f: (f["hops"], f["certainty"] != "likely"))

    def trace_dataflow(self, source: str, sink: str) -> list[dict]:
        """Fuzzy: `source`/`sink` are matched loosely against the flow categories."""
        src_toks = set(re.findall(r"[a-z]+", source.lower()))
        want_sink = _sink_alias(sink)
        sink_toks = set(re.findall(r"[a-z]+", want_sink))
        _HTTP = {"http", "input", "user", "request", "param", "parameter", "web", "external"}
        out = []
        for f in self._flows(where="1=1"):
            sc, kc = f["source_category"].lower(), f["sink_category"].lower()
            src_ok = (not src_toks or src_toks & set(re.findall(r"[a-z]+", sc))
                      or (src_toks & _HTTP and ("http" in sc or "param" in sc)))
            sink_ok = (want_sink == kc or sink_toks & set(re.findall(r"[a-z]+", kc))
                       or sink.lower().replace(" ", "-") in kc)
            if src_ok and sink_ok:
                out.append(f)
        return sorted(out, key=lambda f: (f["hops"], f["certainty"] != "likely"))

    # -- security context ------------------------------------
    def get_authentication_points(self) -> list[dict]:
        return [_row(r) for r in self.store.rows(
            "auth_points", self.rid, "kind='authentication'")]

    def get_authorization_points(self) -> list[dict]:
        return [_row(r) for r in self.store.rows(
            "auth_points", self.rid,
            "kind IN ('authorization','role-check','ownership-check','guard')")]

    def get_database_operations(self) -> list[dict]:
        return [_row(r) for r in self.store.rows("db_operations", self.rid)]

    def get_external_services(self) -> list[dict]:
        return [_row(r) for r in self.store.rows("external_services", self.rid)]

    def get_dependencies(self, name: str | None = None) -> list[dict]:
        w = "name LIKE ?" if name else ""
        return [_row(r) for r in self.store.rows(
            "dependencies", self.rid, w, (f"%{name}%",) if name else ())]

    def get_secrets(self) -> list[dict]:
        return [_row(r) for r in self.store.rows("secret_locations", self.rid)]

    def get_tests(self, covers: str | None = None) -> list[dict]:
        rows = self.store.rows("tests", self.rid)
        out = []
        for r in rows:
            d = _row(r)
            d["covers"] = _j(d.get("covers"))
            if covers is None or any(covers in c or covers == c.split(".")[-1]
                                     for c in d["covers"]) or covers in d["name"]:
                out.append(d)
        return out

    # -- findings -------------------------------------------
    def get_findings(self, severity: str | None = None, rule: str | None = None,
                     min_confidence: float = 0.0, include_suppressed: bool = False) -> list[dict]:
        q = ("SELECT id,rule_id,title,severity,confidence,cwe,owasp,file,line,"
             "message,endpoint,source,sink,flow_id,impact,nist,mitre,validation,status,"
             "category,engines "
             "FROM findings WHERE repo_id=? AND confidence>=?")
        p: list = [self.rid, min_confidence]
        if severity:
            q += " AND severity=?"; p.append(severity)
        if rule:
            q += " AND rule_id=?"; p.append(rule)
        if not include_suppressed:
            q += " AND status='reported'"
        order = ("CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                 "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, confidence DESC")
        out = []
        for r in self.store.conn.execute(f"{q} ORDER BY {order}", p):
            d = _row(r)
            d["engines"] = _j(d.get("engines")) or ["repomap"]
            out.append(d)
        return out

    def explain_finding(self, finding_id: str) -> dict | None:
        r = self.store.conn.execute(
            "SELECT * FROM findings WHERE repo_id=? AND id=?",
            (self.rid, finding_id)).fetchone()
        if not r:
            return None
        d = _row(r)
        d["engines"] = _j(d.get("engines")) or ["repomap"]
        d["evidence"] = [x["evidence"] for x in self.store.conn.execute(
            "SELECT evidence FROM finding_evidence WHERE repo_id=? AND finding_id=? "
            "ORDER BY ord", (self.rid, finding_id))]
        if d.get("flow_id"):
            fl = self._flows("id=?", (d["flow_id"],))
            d["flow"] = fl[0] if fl else None
        return d

    # -- source snippets (explicit range only) ---------------
    def snippet(self, path: str, line: int, context: int = 3) -> dict:
        try:
            text = (self.repo / path).read_text("utf-8", "replace").splitlines()
        except OSError as e:
            return {"path": path, "error": str(e)}
        lo = max(1, line - context)
        hi = min(len(text), line + context)
        return {"path": path, "start": lo, "end": hi,
                "lines": [{"n": n, "text": text[n - 1]} for n in range(lo, hi + 1)]}

    # -- summary --------------------------------------------
    def overview(self) -> dict:
        c = self.store.counts(self.rid)
        run = self.store.last_run(self.rid)
        return {
            "repo": str(self.repo),
            "counts": c,
            "findings": len(self.get_findings(include_suppressed=True)),
            "last_run": _row(run) if run else None,
        }


def _sink_alias(s: str) -> str:
    s = s.lower().strip()
    return {
        "sql": "sql-execution", "sql execution": "sql-execution",
        "sql injection": "sql-execution", "database": "sql-execution",
        "command": "command-execution", "shell": "command-execution",
        "shell execution": "command-execution", "rce": "command-execution",
        "file": "path-traversal", "path": "path-traversal",
        "redirect": "open-redirect", "ssrf": "ssrf", "xss": "xss",
        "eval": "code-eval", "deserialization": "insecure-deserialization",
    }.get(s, s.replace(" ", "-"))
