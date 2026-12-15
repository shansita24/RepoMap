"""The tools an investigating agent may use on one finding: read_file, grep_repo, find_definition, find_callers.

They are thin, read-only views over RepoMap's own analysis (the symbol table, the call graph, the text index), bounded
in size and redacted, so an agent can verify a scanner hit without ever being handed the whole repository.
A few of RepoMap's structural tools (authorization, taint, endpoints) are exposed by name alongside them.

Every call is validated: an unknown tool, a missing or mistyped argument, or a path outside the repository is counted
as an *invalid call* (tool-calling reliability is a measured property of a model, see docs/triage.md) and returns an
error message the model can recover from.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field

from ..sast.context import SecurityContext
from .redact import redact_obj, redact_text

MAX_RESULT_CHARS = 5000
STRUCTURAL = ("get_authorization", "get_authentication", "trace_taint", "list_endpoints", "get_security_controls",
              "sibling_endpoints")
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]")

CORE = {
    "read_file": {"description": "Numbered source lines of a file in the repository (use to read code and to cite evidence).",
                  "params": {"path": "str", "start_line": "int, default 1", "end_line": "int, default start_line+50 (a window of at most 100 lines)"}},
    "grep_repo": {"description": "Search the repository text for a literal string (or a regex with regex=true). Returns file:line: text.",
                  "params": {"pattern": "str", "path_prefix": "str, optional", "regex": "bool, default false",
                             "ignore_case": "bool, default false", "max_results": "int, default 15"}},
    "find_definition": {"description": "Where a function, method or class is defined (qualified or simple name), with its first lines.",
                        "params": {"name": "str"}},
    "find_callers": {"description": "The call sites of a function or method, from RepoMap's call graph: caller, file, line.",
                     "params": {"symbol": "str"}},
}


@dataclass
class ToolResult:
    text: str
    ok: bool = True
    invalid: bool = False             # the call itself was malformed (unknown tool/argument, bad type, path outside the repo)
    files: tuple = ()                 # repository files this answer showed the caller (used to check that cited evidence was actually inspected)
    evidence: bool = False            # a valid call that queried the repository. An empty result counts: "no match for `owner`" is
                                      # exactly the evidence that an ownership check is absent. Malformed calls never count.
    error: str = ""


@dataclass
class ToolStats:
    calls: int = 0                    # every call the agent made (what its tool budget counts)
    invalid: int = 0
    evidence_calls: int = 0
    by_tool: dict = field(default_factory=dict)
    cache_hits: int = 0               # answered from the run-wide cache: the analyzer was not asked again
    duplicates: int = 0               # the same call repeated within one investigation: answered with a short note, not the result again


class ToolCache:
    """Answers to read-only repository questions, shared by every investigation in a run.

    The repository does not change during a run, so the answer to `read_file(main.py, 90-130)`, `find_definition(foo)` or `find_callers(foo)`
    is the same for every finding and every agent that asks. The first asker pays for the lookup; the rest are served from here. Keys are the
    tool name plus its arguments in canonical form (a different spelling of the same window is the same key)."""

    def __init__(self) -> None:
        self._data: dict = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        with self._lock:
            if key in self._data:
                self.hits += 1
                return self._data[key]
            self.misses += 1
            return None

    def put(self, key, value) -> None:
        with self._lock:
            self._data[key] = value

    def as_dict(self) -> dict:
        return {"entries": len(self._data), "hits": self.hits, "misses": self.misses}


def _int(v, default: int, name: str) -> int:
    if v in (None, ""):
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float, str)) or (isinstance(v, str) and not v.strip().lstrip("-").isdigit()):
        raise ValueError(f"{name} must be an integer")
    return int(v)


class TriageTools:
    def __init__(self, ctx: SecurityContext, structural=None, *, shared: ToolCache | None = None, max_read_lines: int = 100,
                 max_result_chars: int = MAX_RESULT_CHARS):
        self.ctx = ctx
        self.structural = structural                 # a sast.tools.ToolBox, or None
        self.stats = ToolStats()
        self.shared = shared
        self.max_read_lines = max(10, int(max_read_lines))
        self.max_result_chars = max(500, int(max_result_chars))
        self._seen: dict = {}                        # calls already answered in THIS investigation: key -> the turn-order index
        self.touched: set = set()                    # files shown to the model by any call of this investigation

    # -- description for the prompt ----------------------------------------------------------------------------
    def catalog_text(self, compact: bool = False) -> str:
        """The tool list the prompt carries. `compact` keeps every tool name, parameter and the one thing it returns, and drops the prose: this text is part of the
        first message and so is re-sent on every later turn of an investigation (it was about a quarter of the first turn)."""
        if compact:
            lines = ['TOOLS (read-only; reply {"action":"tool","calls":[{"tool":NAME,"args":{...}}]}, up to 3 calls per turn):',
                     f"- read_file(path, start_line=1, end_line): numbered lines, at most {self.max_read_lines} per call",
                     "- grep_repo(pattern, path_prefix?, regex?, ignore_case?, max_results=15): file:line: text",
                     "- find_definition(name): where a symbol is defined, with its first lines",
                     "- find_callers(symbol): its call sites from the call graph"]
            if self.structural is not None:
                known = {c["name"]: c for c in self.structural.catalog()}
                for n in STRUCTURAL:
                    if n in known:
                        c = known[n]
                        lines.append(f"- {n}({', '.join(c['params'])}): {' '.join(str(c['description']).split()[:9])}")
            return "\n".join(lines)
        lines = ['TOOLS (read-only). Call with {"action":"tool","calls":[{"tool":NAME,"args":{...}}]} (up to 3 calls per turn):']
        for n, t in CORE.items():
            lines.append(f"- {n}({', '.join(f'{k}: {v}' for k, v in t['params'].items())}) - {t['description']}")
        if self.structural is not None:
            known = {c["name"]: c for c in self.structural.catalog()}
            for n in STRUCTURAL:
                if n in known:
                    c = known[n]
                    lines.append(f"- {n}({', '.join(f'{k}: {v}' for k, v in c['params'].items())}) - {c['description']}")
        return "\n".join(lines)

    @property
    def names(self) -> tuple[str, ...]:
        extra = tuple(n for n in STRUCTURAL if self.structural is not None and n in {c["name"] for c in self.structural.catalog()})
        return tuple(CORE) + extra

    # -- dispatch -------------------------------------------------------------------------------------------------
    def call(self, name: str, args) -> ToolResult:
        self.stats.calls += 1
        self.stats.by_tool[name] = self.stats.by_tool.get(name, 0) + 1
        if not isinstance(args, dict):
            return self._bad(f"args for {name} must be an object")
        if name not in self.names:
            return self._bad(f"unknown tool {name!r}; available: {', '.join(self.names)}")
        key = (name, self._canonical(name, args))
        if key in self._seen:
            # The model asked again for something it already holds. Sending the result a second time costs input tokens on every later
            # turn and teaches it nothing: point back at the first answer.
            self.stats.duplicates += 1
            return ToolResult(json.dumps({"note": f"identical to your earlier {name} call (call #{self._seen[key]}); the result is unchanged. "
                                                  "Use what you have, ask for something different, or give your answer."}))
        cached = self.shared.get(key) if self.shared is not None else None
        if cached is not None:
            self.touched.update(cached.files)
            self.stats.cache_hits += 1
            if cached.evidence:
                self.stats.evidence_calls += 1
            return cached
        try:
            if name in CORE:
                res = getattr(self, f"_{name}")(**args)
            else:
                res = self._structural_call(name, args)
        except TypeError as e:
            res = self._bad(f"bad arguments for {name}: {e}; expected {CORE.get(name, {}).get('params', 'see catalog')}")
        except ValueError as e:
            res = self._bad(str(e))
        self.touched.update(res.files)
        if not res.invalid:
            self._seen[key] = self.stats.calls
        if res.evidence:
            self.stats.evidence_calls += 1
        if self.shared is not None and not res.invalid:           # a malformed call is the caller's mistake, not a repository fact
            self.shared.put(key, res)
        return res

    def _canonical(self, name: str, args: dict) -> str:
        """The key of a call: arguments in a canonical form so two spellings of one question are one question."""
        a = dict(args)
        if name == "read_file":
            try:
                start = max(_int(a.get("start_line"), 1, "start_line"), 1)
                end = min(max(_int(a.get("end_line"), start + self.max_read_lines // 2, "end_line"), start), start + self.max_read_lines - 1)
                a = {"path": str(a.get("path", "")).replace("\\", "/"), "start_line": start, "end_line": end}
            except (ValueError, TypeError):
                pass
        elif name in ("find_definition", "find_callers"):
            k = "name" if name == "find_definition" else "symbol"
            if isinstance(a.get(k), str):
                a[k] = a[k].strip()
        return json.dumps(a, sort_keys=True, default=str)

    def _bad(self, msg: str) -> ToolResult:
        self.stats.invalid += 1
        return ToolResult(json.dumps({"error": msg}), ok=False, invalid=True, error=msg)

    def _done(self, obj, evidence: bool, files=()) -> ToolResult:
        text = json.dumps(redact_obj(obj), ensure_ascii=False, separators=(",", ":"))
        if len(text) > self.max_result_chars:
            text = text[:self.max_result_chars] + '..."TRUNCATED: narrow the query"'
        return ToolResult(text, evidence=evidence, files=tuple(sorted({str(x) for x in files if x})))

    # -- the four tools -------------------------------------------------------------------------------------------
    def _read_file(self, path: str, start_line=1, end_line=None) -> ToolResult:
        if not isinstance(path, str) or not path.strip():
            raise ValueError("path must be a non-empty string")
        if self.ctx.text(path) is None:
            return self._bad(f"cannot read {path!r}: missing, binary, too large or outside the repository")
        start = max(_int(start_line, 1, "start_line"), 1)
        end = _int(end_line, start + self.max_read_lines // 2, "end_line")
        end = min(max(end, start), start + self.max_read_lines - 1)           # a window, never a whole file
        body = self.ctx.source_block(path, start, end, self.max_read_lines)
        return self._done({"file": path, "start_line": start, "end_line": end, "source": body}, evidence=True, files=[path])

    def _grep_repo(self, pattern: str, path_prefix: str = "", regex=False, ignore_case=False, max_results=15) -> ToolResult:
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("pattern must be a non-empty string")
        if len(pattern) > 200:
            raise ValueError("pattern is longer than 200 characters")
        flags = re.I if ignore_case in (True, "true", "True") else 0
        if regex in (True, "true", "True"):
            if _NESTED_QUANTIFIER.search(pattern):
                raise ValueError("pattern has a nested quantifier (catastrophic backtracking risk); simplify it")
            try:
                rx = re.compile(pattern, flags)
            except re.error as e:
                raise ValueError(f"invalid regex: {e}") from e
        else:
            rx = re.compile(re.escape(pattern), flags)
        limit = min(max(_int(max_results, 15, "max_results"), 1), 40)
        prefix = (path_prefix or "").replace("\\", "/").lstrip("/")
        hits, total = [], 0
        for rel, text in self.ctx.iter_text_files():
            if prefix and not rel.startswith(prefix):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    total += 1
                    if len(hits) < limit:
                        hits.append(f"{rel}:{n}: {line.strip()[:160]}")
        return self._done({"pattern": pattern, "matches": hits, "total": total, "truncated": total > len(hits)}, evidence=True,
                          files=[h.split(":", 1)[0] for h in hits])

    def _symbols_named(self, name: str) -> list[dict]:
        """Symbols for a name written any common way: qualified, simple, or module-dotted (`app.repo.query`)."""
        exact = [s for s in self.ctx.symbols if s["qualified_name"] == name]
        if exact:
            return exact
        rows = [s for s in self.ctx.symbols if s["name"] == name or s["qualified_name"].endswith("." + name)]
        if not rows and "." in name:
            prefix, _, last = name.rpartition(".")
            as_path = prefix.replace(".", "/")
            rows = [s for s in self.ctx.symbols if (s["name"] == last or s["qualified_name"].endswith("." + last))
                    and (s["file"].rsplit(".", 1)[0].endswith(as_path) or s["qualified_name"].startswith(prefix + "."))]
        return rows

    def _find_definition(self, name: str) -> ToolResult:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        name = name.strip()
        rows = self._symbols_named(name)
        out = []
        for s in rows[:8]:
            end = min(s.get("end_line") or s["line"], s["line"] + 11)
            out.append({"symbol": s["qualified_name"], "kind": s["kind"], "file": s["file"], "line": s["line"],
                        "head": self.ctx.source_block(s["file"], s["line"], end, 12)})
        return self._done({"name": name, "definitions": out, "total": len(rows)}, evidence=True, files=[d["file"] for d in out])

    def _find_callers(self, symbol: str) -> ToolResult:
        if not isinstance(symbol, str) or not symbol.strip():
            raise ValueError("symbol must be a non-empty string")
        wanted = symbol.strip()
        found = self._symbols_named(wanted)
        s = self.ctx.resolve_symbol(wanted) or (found[0] if len(found) == 1 else None)
        callers = self.ctx.callers_of(s["qualified_name"] if s else wanted)
        note = "" if s else "symbol not found in RepoMap's symbol table: matches below are by name only"
        return self._done({"symbol": s["qualified_name"] if s else symbol, "callers": callers[:12], "total": len(callers),
                           "note": note}, evidence=True, files=[c["file"] for c in callers[:12]])

    # -- RepoMap's structural tools ---------------------------------------------------------------------------
    def _structural_call(self, name: str, args: dict) -> ToolResult:
        out = self.structural.call(name, args)
        try:
            bad = "error" in json.loads(out)
        except (ValueError, TypeError):
            bad = False
        if bad:
            return self._bad(out[:300])
        return ToolResult(redact_text(out), evidence=True)


def structural_context(f, ctx: SecurityContext, limit: int = 8) -> dict:
    """What RepoMap knows about the place a finding sits in: the function, who calls it, what it calls, whether it is a
    route handler. Facts, not judgments."""
    out: dict = {"function": f.function_name or None}
    sym = ctx.symbol_at(f.file, f.line_start)
    if sym:
        q = sym["qualified_name"]
        out["function"] = q
        out["span"] = [sym["line"], sym.get("end_line")]
        out["callers"] = [{"caller": c["caller"], "file": c["file"], "line": c["line"]} for c in ctx.callers_of(q)[:limit]]
        out["callees"] = [c["callee"] for c in ctx.callees_of(q)[:limit]]
    handlers = [ep for ep in ctx.endpoints if ep["file"] == f.file and sym and ep.get("handler", "").endswith((sym["name"], sym["qualified_name"]))]
    if handlers:
        out["endpoints"] = [ctx.endpoint_key(e) for e in handlers[:4]]
    near_auth = [a for a in ctx.auth_points if a["file"] == f.file][:4]
    if near_auth:
        out["auth_points_in_file"] = [{"line": a["line"], "kind": a["kind"]} for a in near_auth]
    return {k: v for k, v in out.items() if v not in (None, [], {})}
