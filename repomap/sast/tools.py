"""The agent's tool catalogue: structured, compact, read-only views over a :class:`SecurityContext`.

Every tool returns *facts* (where something is, who calls it, which lines mention an ownership check,
what a Dockerfile declares) and never a security verdict; the decision belongs to the agent. Results are
size-bounded, cached per (tool, arguments) for the run, and have secret values redacted before the model
sees them. No tool writes, executes or reaches the network.
"""
from __future__ import annotations

import json
import re
import threading
from collections import defaultdict
from typing import Any, Callable

from .context import CHECK_LEXICON, SecurityContext, redact
from .knowledge import STATIC_KNOWLEDGE

MAX_RESULT_CHARS = 6000
_REGISTRY: dict[str, dict] = {}


def tool(description: str, **params: str):
    def deco(fn: Callable) -> Callable:
        _REGISTRY[fn.__name__] = {"fn": fn, "description": description, "params": params}
        return fn
    return deco


_CONTROL_NAMES = {
    "authentication": r"auth(?:enticat)\w*|login|verify_?token|validated_?request|jwt|passport",
    "authorization": r"authori[sz]\w*|permission\w*|has_?role|is_?admin|role_?valid\w*|can_?\w+|ability|policy|guard",
    "validation": r"validat\w*|sanitiz\w*|schema|escape\w*",
    "rate-limit": r"rate_?limit\w*|throttle\w*|limiter",
    "csrf": r"csrf\w*|xsrf\w*",
    "cors": r"cors\w*",
    "security-headers": r"helmet|security_?headers|csp",
}


class ToolBox:
    def __init__(self, contexts: dict[str, SecurityContext] | SecurityContext, *, workspace: dict | None = None):
        if isinstance(contexts, SecurityContext):
            contexts = {contexts.name: contexts}
        self.contexts = contexts
        self.default = next(iter(contexts))
        self.workspace = workspace
        self.shared = None            # set by the lead agent: notes shared between investigators
        self._cache: dict[tuple, str] = {}
        self._lock = threading.Lock()
        self.calls = 0
        self.cache_hits = 0

    # -- plumbing ----------------------------------------------------------------------------
    @staticmethod
    def catalog() -> list[dict]:
        return [{"name": n, "description": t["description"], "params": t["params"]} for n, t in _REGISTRY.items()]

    def ctx(self, service: str | None = None) -> SecurityContext:
        if service and service in self.contexts:
            return self.contexts[service]
        return self.contexts[self.default]

    @property
    def files_examined(self) -> int:
        return len(set().union(*(c.examined_files for c in self.contexts.values())))

    @property
    def symbols_examined(self) -> int:
        return len(set().union(*(c.examined_symbols for c in self.contexts.values())))

    def call(self, name: str, args: dict | None = None) -> str:
        """Run a tool; always returns a string (JSON), never raises."""
        args = dict(args or {})
        entry = _REGISTRY.get(name)
        if entry is None:
            return json.dumps({"error": f"unknown tool {name!r}", "tools": sorted(_REGISTRY)})
        key = (name, json.dumps(args, sort_keys=True, default=str))
        with self._lock:
            if key in self._cache:
                self.cache_hits += 1
                return self._cache[key]
            self.calls += 1
        try:
            allowed = set(entry["params"]) | {"service"}
            bad = set(args) - allowed
            if bad:
                out: Any = {"error": f"unknown argument(s) {sorted(bad)} for {name}", "arguments": entry["params"]}
            else:
                out = entry["fn"](self, **args)
        except TypeError as e:
            out = {"error": f"bad arguments for {name}: {e}", "arguments": entry["params"]}
        except Exception as e:                                   # a tool bug must not end the investigation
            out = {"error": f"{name} failed: {type(e).__name__}: {e}"}
        text = json.dumps(out, separators=(",", ":"), default=str, ensure_ascii=False)
        if len(text) > MAX_RESULT_CHARS:
            text = text[:MAX_RESULT_CHARS] + '..."TRUNCATED: narrow the query (path_prefix, limit, a more specific name)"'
        with self._lock:
            self._cache[key] = text
        return text

    # -- repository tools --------------------------------------------------------------------
    @tool("Level-1 view of the repository: languages, size, frameworks, entry points, deployment files, "
          "security-relevant counts and the files that look most security-relevant.")
    def repo_overview(self, service: str | None = None):
        c = self.ctx(service)
        by_lang = [{"language": l["language"], "files": l["files"], "loc": l["loc"]} for l in c.model.get("languages", [])
                   if l.get("files")][:8]
        fw = defaultdict(int)
        for e in c.endpoints:
            fw[e.get("framework", "?")] += 1
        score: dict[str, int] = defaultdict(int)
        for e in c.endpoints:
            score[e["file"]] += 3
        for coll, w in ((c.security_locations, 1), (c.db_ops, 2), (c.auth_points, 2), (c.secrets, 3), (c.external, 2)):
            for x in coll:
                score[x["file"]] += w
        top = sorted(score.items(), key=lambda kv: -kv[1])[:15]
        dirs: dict[str, int] = defaultdict(int)
        for p in c.file_paths:
            dirs[p.split("/")[0] if "/" in p else "."] += 1
        return {"name": c.name, "files": len(c.file_paths), "languages": by_lang, "top_dirs": dict(sorted(dirs.items(), key=lambda kv: -kv[1])[:12]),
                "frameworks": dict(fw), "endpoints": len(c.endpoints), "auth_points": len(c.auth_points),
                "db_operations": len(c.db_ops), "external_services": len(c.external), "secrets": len(c.secrets),
                "dependencies": len(c.dependencies), "outbound_http_calls": len(c.http_calls),
                "deployment_files": c.deployment_files(), "most_security_relevant_files": [{"file": f, "score": s} for f, s in top],
                "services": list(self.contexts) if len(self.contexts) > 1 else None}

    @tool("List repository files (optionally by path prefix or language).", path_prefix="str, optional",
          language="str, optional", limit="int, default 60")
    def list_files(self, path_prefix: str = "", language: str = "", limit: int = 60, service: str | None = None):
        c = self.ctx(service)
        rows = [f for f in c.files if f["path"].startswith(path_prefix) and f.get("status") not in ("binary",)
                and (not language or f.get("language") == language)]
        return {"total": len(rows), "files": [{"path": f["path"], "language": f.get("language"), "lines": f.get("lines")}
                                              for f in rows[:int(limit)]]}

    @tool("Search file contents for a text or regex pattern. Returns file:line and the matching line.",
          pattern="str (text, or a regex when regex=true)", path_prefix="str, optional", regex="bool, default false",
          limit="int, default 25", ignore_case="bool, default true")
    def search_code(self, pattern: str, path_prefix: str = "", regex: bool = False, limit: int = 25,
                    ignore_case: bool = True, service: str | None = None):
        c = self.ctx(service)
        flags = re.I if ignore_case else 0
        try:
            rx = re.compile(pattern if regex else re.escape(pattern), flags)
        except re.error as e:
            return {"error": f"invalid regex: {e}"}
        hits, total = [], 0
        for rel, text in c.iter_text_files():
            if not rel.startswith(path_prefix):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    total += 1
                    if len(hits) < int(limit):
                        hits.append({"file": rel, "line": i, "text": redact(line.strip())[:200]})
        return {"total_matches": total, "shown": len(hits), "matches": hits}

    @tool("Find symbols (functions, classes, methods) by name fragment.", term="str", kind="str, optional "
          "(function|method|class|module)", limit="int, default 25")
    def search_symbols(self, term: str, kind: str = "", limit: int = 25, service: str | None = None):
        c = self.ctx(service)
        t = term.lower()
        rows = [s for s in c.symbols if t in s["qualified_name"].lower() and (not kind or s["kind"] == kind)]
        rows.sort(key=lambda s: (t != s["name"].lower(), len(s["qualified_name"])))
        return {"total": len(rows), "symbols": [{"qualified_name": s["qualified_name"], "kind": s["kind"],
                                                 "file": s["file"], "line": s["line"], "end_line": s.get("end_line")}
                                                for s in rows[:int(limit)]]}

    # -- symbol tools ------------------------------------------------------------------------
    @tool("Metadata for one symbol: location, signature, parameters, decorators, parent, callers/callees counts.",
          symbol="str (qualified name, simple name, or file:line)")
    def get_symbol(self, symbol: str, service: str | None = None):
        c = self.ctx(service)
        s = c.resolve_symbol(symbol)
        if s is None:
            return {"error": f"no unique symbol for {symbol!r}", "hint": "use search_symbols"}
        c.examined_symbols.add(s["qualified_name"])
        return {**{k: s.get(k) for k in ("qualified_name", "kind", "file", "line", "end_line", "parent", "params",
                                         "decorators", "signature", "doc")},
                "callers": len(c.callers_of(s["qualified_name"])), "callees": len(c.callees_of(s["qualified_name"]))}

    @tool("Source code of a symbol (numbered lines).", symbol="str", max_lines="int, default 120")
    def get_symbol_source(self, symbol: str, max_lines: int = 120, service: str | None = None):
        c = self.ctx(service)
        s = c.resolve_symbol(symbol)
        if s is None:
            return {"error": f"no unique symbol for {symbol!r}", "hint": "use search_symbols"}
        c.examined_symbols.add(s["qualified_name"])
        return {"symbol": s["qualified_name"], "file": s["file"], "start_line": s["line"],
                "source": c.source_block(s["file"], s["line"], s.get("end_line") or s["line"] + 60, int(max_lines))}

    @tool("Functions that call a symbol.", symbol="str")
    def get_callers(self, symbol: str, service: str | None = None):
        return {"callers": self.ctx(service).callers_of(symbol)[:40]}

    @tool("Functions a symbol calls.", symbol="str")
    def get_callees(self, symbol: str, service: str | None = None):
        return {"callees": self.ctx(service).callees_of(symbol)[:50]}

    @tool("Every textual reference to an identifier (word-boundary search).", name="str", limit="int, default 30")
    def get_references(self, name: str, limit: int = 30, service: str | None = None):
        return self.search_code(rf"\b{re.escape(name)}\b", regex=True, limit=limit, ignore_case=False, service=service)

    @tool("Walk the call graph from a symbol: direction 'down' (callees) or 'up' (callers), to a depth.",
          symbol="str", direction="'down'|'up', default down", depth="int, default 3")
    def trace_call(self, symbol: str, direction: str = "down", depth: int = 3, service: str | None = None):
        return {"walk": self.ctx(service).reach(symbol, direction, min(int(depth), 6))}

    # -- flow tools --------------------------------------------------------------------------
    @tool("Source-to-sink data-flow paths RepoMap computed (optionally filtered).", source_category="str, optional",
          sink_category="str, optional", file="str, optional", limit="int, default 15")
    def trace_source_to_sink(self, source_category: str = "", sink_category: str = "", file: str = "", limit: int = 15,
                             service: str | None = None):
        c = self.ctx(service)
        rows = [f for f in c.flows if (not source_category or source_category in str(f.get("source_category")))
                and (not sink_category or sink_category in str(f.get("sink_category")))
                and (not file or any(file in str(s.get("file")) for s in f.get("steps", [])))]
        return {"total": len(rows), "paths": [{"source": f.get("source_category"), "sink": f.get("sink_category"),
                                               "certainty": f.get("certainty"), "sanitized": f.get("sanitized"),
                                               "steps": [{"kind": s.get("kind"), "file": s.get("file"), "line": s.get("line"),
                                                          "expr": str(s.get("expr"))[:80]} for s in f.get("steps", [])][:12]}
                                              for f in rows[:int(limit)]]}

    @tool("Taint paths into sinks of a category (command-execution, sql-execution, ssrf, path-traversal, ...).",
          sink_category="str", limit="int, default 15")
    def trace_taint(self, sink_category: str = "", limit: int = 15, service: str | None = None):
        return self.trace_source_to_sink(sink_category=sink_category, limit=limit, service=service)

    @tool("Where a value flows: data-flow paths whose steps mention a symbol, variable or expression fragment.",
          fragment="str", limit="int, default 10")
    def trace_dataflow(self, fragment: str, limit: int = 10, service: str | None = None):
        c = self.ctx(service)
        rows = [f for f in c.flows if any(fragment in str(s.get("expr", "")) or fragment in str(s.get("symbol", ""))
                                          for s in f.get("steps", []))]
        return {"total": len(rows), "paths": [{"source": f.get("source_category"), "sink": f.get("sink_category"),
                                               "steps": [(s.get("file"), s.get("line"), str(s.get("expr"))[:60])
                                                         for s in f.get("steps", [])][:10]} for f in rows[:int(limit)]]}

    @tool("From a sink location (file:line) walk the call graph upward and report which endpoints reach it.",
          location="str, 'path/to/file.py:123'")
    def trace_sink(self, location: str, service: str | None = None):
        c = self.ctx(service)
        f, _, ln = location.rpartition(":")
        if not ln.isdigit():
            return {"error": "location must be file:line"}
        sym = c.symbol_at(f, int(ln))
        if sym is None:
            return {"error": "no function encloses that line", "file": f, "line": int(ln)}
        handlers = {(c.handler_symbol(e) or {}).get("qualified_name"): e for e in c.endpoints}
        chains, seen = [], set()
        frontier = [[sym["qualified_name"]]]
        for _ in range(6):
            nxt = []
            for chain in frontier:
                tail = chain[-1]
                if tail in handlers:
                    chains.append({"endpoint": c.endpoint_key(handlers[tail]), "chain": list(reversed(chain))})
                for e in c.callers_of(tail)[:12]:
                    s = c.resolve_symbol(e["caller"]) if e.get("caller") else None
                    if s and s["qualified_name"] not in seen:
                        seen.add(s["qualified_name"])
                        nxt.append(chain + [s["qualified_name"]])
            frontier = nxt[:30]
            if not frontier or len(chains) >= 6:
                break
        return {"sink_function": sym["qualified_name"], "reached_from": chains[:6]}

    # -- security tools ----------------------------------------------------------------------
    @tool("List HTTP / WebSocket / tool endpoints (method, path, handler, file:line).", method="str, optional",
          path_like="str, optional substring", limit="int, default 60")
    def list_endpoints(self, method: str = "", path_like: str = "", limit: int = 60, service: str | None = None):
        c = self.ctx(service)
        rows = [e for e in c.endpoints if (not method or e["method"].upper() == method.upper())
                and path_like in e["path"]]
        return {"total": len(rows), "endpoints": [{"endpoint": c.endpoint_key(e), "declared": e["path"],
                                                   "handler": e.get("handler", "")[:60], "file": e["file"],
                                                   "line": e["line"], "framework": e.get("framework")}
                                                  for e in rows[:int(limit)]],
                "note": "`endpoint` is the composed address (router/include prefixes applied); `declared` is as written"}

    def _authz(self, c: SecurityContext, ep: dict) -> dict:
        sym = c.handler_symbol(ep)
        f, s, e = c.span_of(sym, ep)
        texts = [(f, s, c.lines(f, s, e))]
        for callee in c.callees_of(sym["qualified_name"])[:8] if sym else []:
            cs = c.resolve_symbol(callee.get("resolved_symbol") or "")
            if cs and cs["qualified_name"] != (sym or {}).get("qualified_name"):
                texts.append((cs["file"], cs["line"], c.lines(cs["file"], cs["line"], cs.get("end_line") or cs["line"] + 40)))
        seen: dict[str, list] = {}
        for kind, rx in CHECK_LEXICON.items():
            hits = []
            for fl, _st, rows in texts:
                for n, line in rows:
                    if rx.search(line) and len(hits) < 3:
                        hits.append({"file": fl, "line": n, "text": redact(line.strip())[:110]})
            seen[kind] = hits
        mw = re.findall(r"[A-Za-z_]\w*", (ep.get("handler") or "")) if ep.get("framework", "").startswith(("express", "fastify")) \
            else []
        file_level = []
        for n, line in c.lines(ep["file"], 1, 4000, track=False):
            if re.search(r"\.use\(|before_request|dependencies\s*=|Depends\(|@(?:app|router)\.middleware|router\.(?:all|use)", line):
                file_level.append({"line": n, "text": redact(line.strip())[:110]})
                if len(file_level) >= 6:
                    break
        pts = [{"kind": a["kind"], "file": a["file"], "line": a["line"], "evidence": a.get("evidence"),
                "mechanism": a.get("mechanism")} for a in c.auth_points
               if a["file"] == ep["file"] and (a.get("endpoint") == c.endpoint_key(ep) or s <= a["line"] <= e)]
        return {"endpoint": c.endpoint_key(ep), "handler": (sym or {}).get("qualified_name") or ep.get("handler"),
                "file": ep["file"], "line": ep["line"], "path_parameters": _ENDPOINT_PARAM.findall(ep["path"]),
                "decorators": (sym or {}).get("decorators"), "middleware_in_route": mw,
                "file_level_middleware": file_level, "repomap_auth_points": pts, "checks_mentioned_in_code": seen}

    @tool("Authentication facts for the repository: RepoMap's auth points and the functions that look like "
          "authentication middleware, with how many routes reference each.")
    def get_authentication(self, service: str | None = None):
        c = self.ctx(service)
        return {"auth_points": [{"kind": a["kind"], "file": a["file"], "line": a["line"], "symbol": a.get("symbol"),
                                 "evidence": a.get("evidence")} for a in c.auth_points if a["kind"] == "authentication"][:30],
                "candidate_middleware": self.get_security_controls(service)["controls"].get("authentication", [])}

    @tool("Authorization facts. With an endpoint: the decorators, middleware, auth points and code lines that mention "
          "authentication / role / ownership / tenant / validation checks on its handler and what it calls. Without: "
          "RepoMap's authorization points.", method="str, optional", path="str, optional endpoint path")
    def get_authorization(self, method: str = "", path: str = "", service: str | None = None):
        c = self.ctx(service)
        if path:
            ep = c.find_endpoint(method or None, path)
            if ep is None:
                return {"error": f"no endpoint {method} {path}", "hint": "use list_endpoints"}
            return self._authz(c, ep)
        return {"authorization_points": [{"kind": a["kind"], "file": a["file"], "line": a["line"], "endpoint": a.get("endpoint"),
                                          "evidence": a.get("evidence")} for a in c.auth_points
                                         if a["kind"] != "authentication"][:40]}

    @tool("Compare an endpoint with its siblings (same file or same leading path segments): which of them show "
          "authentication / role / ownership / tenant / validation checks and which do not. Use it to spot an "
          "endpoint that lacks a control its family applies.", method="str, optional", path="str")
    def sibling_endpoints(self, path: str, method: str = "", service: str | None = None):
        c = self.ctx(service)
        ep = c.find_endpoint(method or None, path)
        if ep is None:
            return {"error": f"no endpoint {method} {path}"}
        segs = [s for s in ep["path"].split("/") if s][:2]
        fam = [e for e in c.endpoints if e["file"] == ep["file"]
               or (segs and [s for s in e["path"].split("/") if s][:len(segs)] == segs)][:20]
        rows = []
        for e in fam:
            a = self._authz(c, e)
            rows.append({"endpoint": a["endpoint"], "handler": a["handler"], "file": e["file"], "line": e["line"],
                         **{k: len(v) for k, v in a["checks_mentioned_in_code"].items()},
                         "auth_points": len(a["repomap_auth_points"]), "route_middleware": a["middleware_in_route"][:4]})
        return {"family_of": c.endpoint_key(ep), "members": rows,
                "note": "counts are lines mentioning that kind of check in the handler and what it calls (0 = none seen)"}

    @tool("Functions that look like security controls (authentication, authorization, validation, rate limiting, "
          "CSRF, CORS, headers) with their location and how many call sites reference them.")
    def get_security_controls(self, service: str | None = None):
        c = self.ctx(service)
        out: dict[str, list] = {}
        for kind, pat in _CONTROL_NAMES.items():
            rx = re.compile(pat, re.I)
            rows = [s for s in c.symbols if s["kind"] in ("function", "method", "class") and rx.fullmatch(s["name"].lower().strip("_"))
                    or s["kind"] in ("function", "method") and rx.search(s["name"])]
            out[kind] = [{"symbol": s["qualified_name"], "file": s["file"], "line": s["line"],
                          "references": len(c.callers.get(s["name"], []))} for s in rows[:8]]
        return {"controls": {k: v for k, v in out.items() if v}}

    @tool("Dangerous operations RepoMap located (command execution, SQL, file system, network requests, eval, ...).",
          subcategory="str, optional", limit="int, default 40")
    def get_sensitive_sinks(self, subcategory: str = "", limit: int = 40, service: str | None = None):
        c = self.ctx(service)
        rows = [l for l in c.security_locations if l["category"] == "sink" and (not subcategory or subcategory in l["subcategory"])]
        return {"total": len(rows), "sinks": [{"subcategory": l["subcategory"], "file": l["file"], "line": l["line"],
                                               "symbol": l.get("symbol"), "evidence": redact(str(l.get("evidence")))[:90]}
                                              for l in rows[:int(limit)]]}

    @tool("Where attacker-controlled data enters: request parameters, environment, files, CLI arguments, "
          "message payloads.", limit="int, default 40")
    def get_external_inputs(self, limit: int = 40, service: str | None = None):
        c = self.ctx(service)
        rows = [l for l in c.security_locations if l["category"] == "source"]
        return {"total": len(rows), "inputs": [{"subcategory": l["subcategory"], "file": l["file"], "line": l["line"],
                                                "symbol": l.get("symbol"), "evidence": redact(str(l.get("evidence")))[:90]}
                                               for l in rows[:int(limit)]]}

    @tool("Hard-coded secrets RepoMap found (values are never shown).")
    def get_secrets(self, service: str | None = None):
        c = self.ctx(service)
        return {"secrets": [{"file": s["file"], "line": s["line"], "kind": s["kind"]} for s in c.secrets][:40]}

    @tool("Declared dependencies (ecosystem, name, version, manifest).", name="str, optional fragment", limit="int")
    def get_dependencies(self, name: str = "", limit: int = 60, service: str | None = None):
        c = self.ctx(service)
        rows = [d for d in c.dependencies if name.lower() in d["name"].lower()]
        return {"total": len(rows), "dependencies": [{"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"],
                                                       "manifest": d["manifest"], "direct": d.get("direct")} for d in rows[:int(limit)]]}

    @tool("Database operations RepoMap located (queries, raw SQL, ORM writes).", limit="int, default 40")
    def get_database_operations(self, limit: int = 40, service: str | None = None):
        c = self.ctx(service)
        return {"operations": [{"kind": d["kind"], "library": d["library"], "file": d["file"], "line": d["line"],
                                "symbol": d.get("symbol"), "raw_sql": d.get("raw_sql")} for d in c.db_ops[:int(limit)]]}

    @tool("Full picture of one endpoint: handler source, authorization facts, what it calls (2 levels), sinks, "
          "database and external operations in its reach.", method="str, optional", path="str")
    def trace_endpoint(self, path: str, method: str = "", service: str | None = None):
        c = self.ctx(service)
        ep = c.find_endpoint(method or None, path)
        if ep is None:
            return {"error": f"no endpoint {method} {path}", "hint": "use list_endpoints"}
        sym = c.handler_symbol(ep)
        walk = c.reach(sym["qualified_name"], "down", 2, 24) if sym else []
        spans = [c.span_of(sym, ep)] + [(w["file"], w["line"], w["line"] + 40) for w in walk if w.get("file")]
        in_reach = lambda x: any(x["file"] == f and s <= x["line"] <= e for f, s, e in spans)       # noqa: E731
        f, s, e = c.span_of(sym, ep)
        if sym:
            c.examined_symbols.add(sym["qualified_name"])
        return {"endpoint": c.endpoint_key(ep), "handler_source": c.source_block(f, s, e, 70),
                "authorization": self._authz(c, ep), "calls": walk,
                "sinks_in_reach": [{"subcategory": l["subcategory"], "file": l["file"], "line": l["line"],
                                    "evidence": redact(str(l["evidence"]))[:70]} for l in c.security_locations
                                   if l["category"] == "sink" and in_reach(l)][:12],
                "db_in_reach": [{"file": d["file"], "line": d["line"], "kind": d["kind"], "raw_sql": d.get("raw_sql")}
                                for d in c.db_ops if in_reach(d)][:8],
                "external_in_reach": [{"file": x["file"], "line": x["line"], "target": x.get("target")}
                                      for x in c.external if in_reach(x)][:8]}

    # -- configuration tools -----------------------------------------------------------------
    @tool("Where environment variables are read (optionally one name).", name="str, optional", limit="int")
    def get_env_usage(self, name: str = "", limit: int = 40, service: str | None = None):
        c = self.ctx(service)
        rx = re.compile(r"(process\.env\.|os\.environ|os\.getenv|getenv\(|System\.getenv|import\.meta\.env\.|env\()\W*([A-Z][A-Z0-9_]+)")
        hits = []
        for rel, text in c.iter_text_files():
            if rel.endswith((".md", ".txt")):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                for m in rx.finditer(line):
                    if not name or name.lower() in m.group(2).lower():
                        hits.append({"var": m.group(2), "file": rel, "line": i})
        return {"total": len(hits), "uses": hits[:int(limit)]}

    @tool("Read a configuration file (env, yaml, json, ini, toml); secret-looking values are redacted.", path="str",
          max_lines="int, default 120")
    def get_config(self, path: str, max_lines: int = 120, service: str | None = None):
        c = self.ctx(service)
        t = c.text(path)
        if t is None:
            return {"error": f"cannot read {path!r} (missing, binary, too large or outside the repository)"}
        c.examined_files.add(path)
        return {"file": path, "content": "\n".join(f"{i}: {redact(l)}" for i, l in enumerate(t.splitlines()[:int(max_lines)], 1))}

    @tool("Dockerfile facts: base images, USER, EXPOSE, CMD/ENTRYPOINT, risky RUN lines.")
    def inspect_docker(self, service: str | None = None):
        c = self.ctx(service)
        out = []
        for p in c.deployment_files().get("docker", [])[:12]:
            t = c.text(p) or ""
            c.examined_files.add(p)
            ins = lambda pat: [(i, l.strip()[:120]) for i, l in enumerate(t.splitlines(), 1) if re.match(pat, l.strip(), re.I)]  # noqa: E731
            out.append({"file": p, "from": ins(r"FROM\b"), "user": ins(r"USER\b"), "expose": ins(r"EXPOSE\b"),
                        "cmd_entrypoint": ins(r"(CMD|ENTRYPOINT)\b"), "env_arg": ins(r"(ENV|ARG)\b")[:8],
                        "risky_run": [x for x in ins(r"RUN\b") if re.search(r"curl[^|]*\|\s*(sh|bash)|wget[^|]*\|\s*(sh|bash)|chmod\s+777|--no-check|sudo", x[1])],
                        "add_remote": [x for x in ins(r"ADD\b") if "http" in x[1]]})
        return {"dockerfiles": out}

    @tool("docker-compose facts per service: image, published ports, volumes, privileged, network mode, environment names.")
    def inspect_compose(self, service: str | None = None):
        c = self.ctx(service)
        res = []
        for p in c.deployment_files().get("compose", [])[:6]:
            t = c.text(p) or ""
            c.examined_files.add(p)
            blocks: list[tuple[str, int, list[str]]] = []
            in_services, indent = False, None
            for i, raw in enumerate(t.splitlines(), 1):
                if re.match(r"^services\s*:", raw):
                    in_services = True
                    continue
                if in_services and raw.strip() and not raw.startswith((" ", "\t")):
                    in_services = False
                if not in_services or not raw.strip() or raw.lstrip().startswith("#"):
                    continue
                ind = len(raw) - len(raw.lstrip())
                indent = ind if indent is None else indent
                if ind == indent and raw.strip().endswith(":"):
                    blocks.append((raw.strip()[:-1], i, []))
                elif blocks:
                    blocks[-1][2].append(raw)
            for name, ln, body in blocks:
                joined = "\n".join(body)
                res.append({"file": p, "service": name, "line": ln,
                            "image": (re.search(r"image\s*:\s*(\S+)", joined) or [None, None])[1],
                            "ports": re.findall(r"-\s*['\"]?([\d.:\[\]\w-]+:\d+(?:/\w+)?)['\"]?\s*$", joined, re.M)[:8],
                            "volumes": re.findall(r"-\s*['\"]?([^\s'\"]+:[^\s'\"]+(?::\w+)?)['\"]?\s*$", joined, re.M)[:8],
                            "privileged": bool(re.search(r"privileged\s*:\s*true", joined)),
                            "network_mode": (re.search(r"network_mode\s*:\s*(\S+)", joined) or [None, None])[1],
                            "command": redact((re.search(r"command\s*:\s*(.+)", joined) or [None, ""])[1])[:100],
                            "user": (re.search(r"\buser\s*:\s*(\S+)", joined) or [None, None])[1],
                            "environment": [m.split("=")[0].split(":")[0].strip("- ").strip() for m in
                                            re.findall(r"^\s*-?\s*([A-Z][A-Z0-9_]+\s*[:=].*)$", joined, re.M)][:15],
                            "literal_credentials": bool(re.search(r"(?i)(password|secret|token|key)\w*\s*[:=]\s*['\"]?[^\s$'\"{]{4,}", joined))})
        return {"services": res}

    @tool("Kubernetes manifest facts: kinds, images, securityContext, host namespaces, ports, service accounts.")
    def inspect_kubernetes(self, service: str | None = None):
        c = self.ctx(service)
        out = []
        for p in c.deployment_files().get("kubernetes", [])[:20]:
            t = c.text(p) or ""
            c.examined_files.add(p)
            for doc in re.split(r"(?m)^---\s*$", t):
                kind = re.search(r"(?m)^kind\s*:\s*(\w+)", doc)
                if not kind:
                    continue
                out.append({"file": p, "kind": kind.group(1), "name": (re.search(r"(?m)^\s+name\s*:\s*(\S+)", doc) or [None, None])[1],
                            "images": re.findall(r"image\s*:\s*(\S+)", doc)[:5],
                            "privileged": bool(re.search(r"privileged\s*:\s*true", doc)),
                            "run_as_non_root": re.findall(r"runAsNonRoot\s*:\s*(\w+)", doc),
                            "allow_privilege_escalation": re.findall(r"allowPrivilegeEscalation\s*:\s*(\w+)", doc),
                            "host_access": re.findall(r"(hostNetwork|hostPID|hostIPC)\s*:\s*true", doc),
                            "service_account": (re.search(r"serviceAccountName\s*:\s*(\S+)", doc) or [None, None])[1],
                            "limits_set": "limits:" in doc, "ports": re.findall(r"containerPort\s*:\s*(\d+)", doc)[:6]})
        return {"resources": out[:40], "network_policies": sum(1 for r in out if r["kind"] == "NetworkPolicy")}

    @tool("Helm chart facts: charts, dependency names, values keys (secret values redacted), template files.")
    def inspect_helm(self, service: str | None = None):
        c = self.ctx(service)
        files = c.deployment_files().get("helm", [])
        vals = [f for f in files if f.lower().rsplit("/", 1)[-1].startswith("values")]
        return {"files": files[:30], "values": [{"file": f, "content": "\n".join(redact(l) for l in (c.text(f) or "").splitlines()[:80])}
                                                for f in vals[:2]]}

    @tool("Terraform facts: resources and lines with exposure-relevant attributes (0.0.0.0/0, public, unencrypted).")
    def inspect_terraform(self, service: str | None = None):
        c = self.ctx(service)
        out = []
        for p in c.deployment_files().get("terraform", [])[:15]:
            t = c.text(p) or ""
            c.examined_files.add(p)
            res = re.findall(r'(?m)^resource\s+"([^"]+)"\s+"([^"]+)"', t)
            notable = [{"line": i, "text": redact(l.strip())[:120]} for i, l in enumerate(t.splitlines(), 1)
                       if re.search(r"0\.0\.0\.0/0|::/0|publicly_accessible\s*=\s*true|encrypted\s*=\s*false|acl\s*=\s*\"public|"
                                    r"skip_final_snapshot|enable_logging\s*=\s*false|ssl_enforcement\w*\s*=\s*\"?(false|Disabled)", l)]
            out.append({"file": p, "resources": res[:20], "notable": notable[:12]})
        return {"terraform": out}

    # -- multi-repository tools --------------------------------------------------------------
    @tool("The services in the workspace (multi-repo) with tier and size. Single repository: just itself.")
    def list_services(self):
        return {"services": [{"name": n, "endpoints": len(c.endpoints), "outbound_calls": len(c.http_calls),
                              "files": len(c.file_paths)} for n, c in self.contexts.items()],
                "workspace": bool(self.workspace)}

    @tool("Service-to-service edges the linker found (caller, callee, link count, resolved-by, confidence).",
          caller="str, optional", callee="str, optional")
    def get_service_edges(self, caller: str = "", callee: str = ""):
        if not self.workspace:
            return {"edges": [], "note": "single-repository scan: no workspace link model"}
        return {"edges": [e for e in self.workspace.get("edges", []) if (not caller or e["caller"] == caller)
                          and (not callee or e["callee"] == callee)][:40]}

    @tool("Outbound calls from a service (optionally one file) and the endpoint each resolved to in another service.",
          caller="str", file="str, optional")
    def trace_cross_repo_call(self, caller: str, file: str = ""):
        if not self.workspace:
            return {"links": [], "note": "single-repository scan"}
        links = [{k: l[k] for k in ("caller_file", "caller_line", "method", "call_path", "callee", "endpoint_method",
                                    "effective_path", "callee_file", "callee_line", "match", "confidence", "target_how")}
                 for l in self.workspace.get("links", []) if l["caller"] == caller and (not file or l["caller_file"] == file)]
        unl = [u for u in self.workspace.get("unlinked", []) if u["caller"] == caller and (not file or u["file"] == file)]
        return {"links": links[:40], "unlinked": unl[:15]}

    @tool("Find an endpoint by method and path in any other service of the workspace.", path="str", method="str, optional")
    def find_remote_endpoint(self, path: str, method: str = ""):
        out = []
        for n, c in self.contexts.items():
            ep = c.find_endpoint(method or None, path)
            if ep:
                out.append({"service": n, "endpoint": c.endpoint_key(ep), "file": ep["file"], "line": ep["line"]})
        return {"matches": out}

    # -- evidence tools ----------------------------------------------------------------------
    @tool("Findings RepoMap's own rule engine reported (hints, not conclusions). Empty in blind mode.",
          severity="str, optional", rule="str, optional", file="str, optional", limit="int, default 30")
    def get_existing_findings(self, severity: str = "", rule: str = "", file: str = "", limit: int = 30,
                              service: str | None = None):
        c = self.ctx(service)
        if c.blind:
            return {"findings": [], "note": "blind evaluation: rule-engine hints are disabled"}
        rows = [f for f in c.findings if (not severity or f["severity"] == severity) and (not rule or f["rule_id"] == rule)
                and (not file or file in f["file"])]
        return {"total": len(rows), "findings": [{"rule": f["rule_id"], "severity": f["severity"], "file": f["file"],
                                                  "line": f["line"], "title": f["title"]} for f in rows[:int(limit)]]}

    @tool("Rule-engine findings near a location (hints). Empty in blind mode.", file="str", line="int", window="int, default 40")
    def get_related_findings(self, file: str, line: int = 0, window: int = 40, service: str | None = None):
        c = self.ctx(service)
        if c.blind:
            return {"findings": [], "note": "blind evaluation: rule-engine hints are disabled"}
        return {"findings": [{"rule": f["rule_id"], "severity": f["severity"], "line": f["line"], "title": f["title"]}
                             for f in c.findings if f["file"] == file and abs(f["line"] - int(line)) <= int(window)][:20]}

    @tool("Lines of a file with numbers (use to cite exact evidence).", path="str", start_line="int, default 1",
          end_line="int, default start+80")
    def get_file_context(self, path: str, start_line: int = 1, end_line: int = 0, service: str | None = None):
        c = self.ctx(service)
        end = int(end_line) or int(start_line) + 80
        if c.text(path) is None:
            return {"error": f"cannot read {path!r} (missing, binary, too large or outside the repository)"}
        return {"file": path, "start_line": int(start_line), "source": c.source_block(path, int(start_line), end, 160)}


_ENDPOINT_PARAM = re.compile(r"\{\w*\}|:[A-Za-z_]\w*|<[^>]+>|\[[^\]]+\]")


def _knowledge_and_notes():
    @tool("Short notes on how a framework expresses authentication/authorization (express, fastapi, flask, django, "
          "spring, nextjs, jwt, llm-agents). Security knowledge only: nothing about this repository.", topic="str")
    def get_security_knowledge(self, topic: str = ""):
        t = topic.lower()
        hits = {k: v for k, v in STATIC_KNOWLEDGE.items() if not t or t in k or k in t}
        return {"notes": hits or {"available_topics": sorted(STATIC_KNOWLEDGE)}}

    @tool("Notes other investigators left for each other during this scan.")
    def recall_notes(self):
        return {"notes": self.shared.recent_notes(20) if self.shared else []}

    ToolBox.get_security_knowledge = get_security_knowledge
    ToolBox.recall_notes = recall_notes


_knowledge_and_notes()
