"""The repository facts the agent's tools read: RepoMap's parse/IR/graph/endpoint/security output, indexed
for fast lookup, plus safe, bounded, redacted access to file text.

Nothing here makes a security decision. It answers structural questions — where is this symbol, who
calls it, which endpoint reaches this line, which configuration file mentions this variable.
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict, deque
from pathlib import Path
from typing import Iterable

from ..httpcalls import normalize_path
from ..linker import ServiceFacts, compose_endpoints
from .schema import safe_path

_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".next", "__pycache__", ".venv", "venv",
              "coverage", ".repomap", ".idea", ".vscode"}
_TEXT_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rs", ".rb", ".php", ".cs",
             ".c", ".h", ".cpp", ".hpp", ".swift", ".scala", ".sh", ".bash", ".sql", ".html", ".vue", ".svelte",
             ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".tf", ".tfvars", ".md", ".txt",
             ".xml", ".gradle", ".properties", ".graphql", ".proto", ".cshtml", ".razor", ""}
_MAX_FILE = 600_000
_SECRET_NAME = re.compile(r"(?i)secret|passw(or)?d|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|signing")
_SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|"
                           r"xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")

#: lexicons applied to *source text* to report facts ("line 42 mentions ownership"), never verdicts
CHECK_LEXICON = {
    "authentication": re.compile(r"(?i)\b(authenticate|authenticated|is_authenticated|login_required|jwt|bearer|"
                                 r"verify_?token|validate_?token|get_current_user|current_user|req\.user|session|"
                                 r"passport|requireAuth|auth_?required|@login|Depends\(\s*\w*(auth|user)\w*)"),
    "role": re.compile(r"(?i)\b(is_?admin|isAdmin|role\b|roles\b|has_?role|hasRole|permission|has_?perm|can\(|ability|"
                       r"require_?role|@roles|is_?staff|is_?superuser|scope\b|scopes\b)"),
    "ownership": re.compile(r"(?i)\b(owner|owns|belongs_?to|is_?owner|created_?by|user_?id\s*[=!]=|\.user_?id|"
                            r"author_?id|owner_?id|ensure_?owner|check_?owner)"),
    "tenant": re.compile(r"(?i)\b(tenant|organi[sz]ation|org_?id|workspace_?id|account_?id|team_?id|company_?id)"),
    "validation": re.compile(r"(?i)\b(validate|validator|schema|sanitize|escape|allow-?list|whitelist|max_?length|"
                             r"zod|joi|pydantic|isinstance|assert|check)"),
    "rate-limit": re.compile(r"(?i)\b(rate_?limit|throttle|limiter|slowDown)"),
}

_ENDPOINT_PARAM = re.compile(r"\{\}|\{[^}]+\}|:[A-Za-z_]\w*|<[^>]+>|\[[^\]]+\]")


def redact(text: str) -> str:
    """Hide secret *values* in text the model will see; names and structure stay."""
    text = _SECRET_VALUE.sub("<redacted-secret>", text)

    def line(m: re.Match) -> str:
        return m.group(1) + m.group(2) + "<redacted>" if _SECRET_NAME.search(m.group(1)) else m.group(0)
    return re.sub(r"""(?m)^(\s*[\w.-]*\w\s*[:=]\s*)(["']?)[^\s"'#]{6,}(?=["']?\s*(?:#.*)?$)""", line, text)


class SecurityContext:
    def __init__(self, repo: Path, model: dict, *, name: str = "", blind: bool = False):
        self.repo = repo.resolve()
        self.model = model
        self.name = name or self.repo.name
        self.blind = blind
        sec = model.get("security") or {}
        self.sec = sec
        self.symbols: list[dict] = model.get("symbols", [])
        self.endpoints: list[dict] = model.get("endpoints", []) or sec.get("endpoints", [])
        self.calls: list[dict] = model.get("calls", [])
        self.imports: list[dict] = model.get("imports", [])
        self.files: list[dict] = model.get("files", [])
        self.http_calls: list[dict] = model.get("http_calls", [])
        self.mounts: list[dict] = model.get("mounts", [])
        self.auth_points: list[dict] = sec.get("auth_points", [])
        self.flows: list[dict] = sec.get("data_flow_paths", [])
        self.security_locations: list[dict] = sec.get("security_locations", model.get("security_locations", []))
        self.db_ops: list[dict] = sec.get("db_operations", [])
        self.external: list[dict] = sec.get("external_services", [])
        self.secrets: list[dict] = sec.get("secrets", [])
        self.dependencies: list[dict] = sec.get("dependencies", [])
        self.findings: list[dict] = [f for f in sec.get("findings", []) if f.get("status") == "reported"]
        self._text: dict[str, str] = {}
        self.examined_files: set[str] = set()
        self._tl = threading.local()          # per-thread read log: which investigator opened what
        self.examined_symbols: set[str] = set()

        self.sym_by_q = {s["qualified_name"]: s for s in self.symbols}
        self.syms_by_file: dict[str, list[dict]] = defaultdict(list)
        self.syms_by_name: dict[str, list[dict]] = defaultdict(list)
        for s in self.symbols:
            self.syms_by_file[s["file"]].append(s)
            self.syms_by_name[s["name"]].append(s)
        self.callers: dict[str, list[dict]] = defaultdict(list)
        self.callees: dict[str, list[dict]] = defaultdict(list)
        for c in self.calls:
            if c.get("caller"):
                self.callees[c["caller"]].append(c)
            tgt = c.get("callee_symbol") or c.get("callee_name")
            if tgt:
                self.callers[tgt].append(c)
                self.callers[c.get("callee_name", tgt)].append(c) if c.get("callee_name") != tgt else None
        self.file_paths = [f["path"] for f in self.files if f.get("status") != "binary"]
        # the address a client actually uses: router prefixes, include prefixes, basePath, Django includes ...
        self.effective: dict[tuple, str] = {}
        self.eff_variants: dict[tuple, list[str]] = {}
        try:
            for e in compose_endpoints(ServiceFacts(self.name, endpoints=self.endpoints, imports=self.imports,
                                                    mounts=self.mounts)):
                key = (e.file, e.line, e.method, e.raw_path)
                self.effective[key] = e.paths[0][0]
                self.eff_variants[key] = [p for p, _k in e.paths]
        except Exception:                                    # composition is a convenience; never block analysis
            pass

    # -- file text ---------------------------------------------------------------------------
    def text(self, rel: str) -> str | None:
        if rel in self._text:
            return self._text[rel]
        p = safe_path(self.repo, rel)
        if p is None or p.stat().st_size > _MAX_FILE or p.suffix.lower() not in _TEXT_EXT and p.name not in (
                "Dockerfile", "Makefile", "Jenkinsfile"):
            return None
        try:
            t = p.read_text("utf-8", "replace")
        except OSError:
            return None
        self._text[rel] = t
        return t

    def lines(self, rel: str, start: int, end: int, *, track: bool = True) -> list[tuple[int, str]]:
        t = self.text(rel)
        if t is None:
            return []
        ls = t.splitlines()
        start = max(1, start)
        end = min(len(ls), end)
        if track:
            self.examined_files.add(rel)
            self.reads().append((rel, start, end))
        return [(i, ls[i - 1]) for i in range(start, end + 1)]

    def reads(self) -> list[tuple[str, int, int]]:
        """The (file, first line, last line) ranges the calling thread has read (one thread = one investigator)."""
        log = getattr(self._tl, "log", None)
        if log is None:
            log = self._tl.log = []
        return log

    def has_read(self, rel: str, line: int = 0, window: int = 25) -> bool:
        """Did the calling thread read `rel` (and, when `line` > 1, a range within `window` lines of it)?"""
        for f, a, b in self.reads():
            if f == rel and (line <= 1 or a - window <= line <= b + window):
                return True
        return False

    def source_block(self, rel: str, start: int, end: int, max_lines: int = 150) -> str:
        rows = self.lines(rel, start, min(end, start + max_lines - 1))
        return "\n".join(f"{n}: {redact(s)}" for n, s in rows)            # redact the content, then number it

    def iter_text_files(self) -> Iterable[tuple[str, str]]:
        seen = set(self.file_paths)
        for rel in sorted(seen):
            if any(part in _SKIP_DIRS for part in rel.split("/")):
                continue
            t = self.text(rel)
            if t is not None:
                yield rel, t

    # -- structure ---------------------------------------------------------------------------
    def symbol_at(self, rel: str, line: int) -> dict | None:
        best = None
        for s in self.syms_by_file.get(rel, []):
            if s["kind"] in ("function", "method", "constructor") and s["line"] <= line <= (s.get("end_line") or s["line"]):
                if best is None or s["line"] >= best["line"]:
                    best = s
        return best

    def resolve_symbol(self, ident: str) -> dict | None:
        """Qualified name, or a unique simple name, or `file:line`."""
        if ident in self.sym_by_q:
            return self.sym_by_q[ident]
        if ":" in ident and ident.rsplit(":", 1)[1].isdigit():
            f, l = ident.rsplit(":", 1)
            return self.symbol_at(f, int(l))
        cands = self.syms_by_name.get(ident) or [s for q, s in self.sym_by_q.items() if q.endswith("." + ident)]
        return cands[0] if len(cands) == 1 else (cands[0] if cands and all(
            c["file"] == cands[0]["file"] for c in cands) else None)

    def handler_symbol(self, ep: dict) -> dict | None:
        h = (ep.get("handler") or "").strip()
        for cand in (h, h.split(".")[-1]):
            for s in self.syms_by_file.get(ep["file"], []):
                if s["name"] == cand and s["kind"] in ("function", "method"):
                    return s
        return self.symbol_at(ep["file"], ep["line"])

    def callers_of(self, ident: str) -> list[dict]:
        s = self.resolve_symbol(ident)
        names = {ident}
        if s:
            names |= {s["qualified_name"], s["name"]}
        out, seen = [], set()
        for n in names:
            for c in self.callers.get(n, []):
                if s and c.get("callee_symbol") and c["callee_symbol"] != s["qualified_name"]:
                    continue
                if s and not c.get("callee_symbol") and c.get("callee_file") and c["callee_file"] != s["file"]:
                    continue
                k = (c["file"], c["line"], c.get("caller"))
                if k not in seen:
                    seen.add(k)
                    out.append({"caller": c.get("caller"), "file": c["file"], "line": c["line"],
                                "expr": c["callee_expr"][:80], "resolved": bool(c.get("callee_symbol"))})
        return out

    def callees_of(self, ident: str) -> list[dict]:
        s = self.resolve_symbol(ident)
        q = s["qualified_name"] if s else ident
        out, seen = [], set()
        for c in self.callees.get(q, []):
            k = (c["callee_expr"], c["line"])
            if k not in seen:
                seen.add(k)
                out.append({"callee": c["callee_expr"][:80], "file": c["file"], "line": c["line"],
                            "resolved_file": c.get("callee_file"), "resolved_symbol": c.get("callee_symbol")})
        return out

    def reach(self, ident: str, direction: str = "down", depth: int = 3, limit: int = 40) -> list[dict]:
        """Breadth-first call-graph walk: 'down' = callees, 'up' = callers."""
        start = self.resolve_symbol(ident)
        if start is None:
            return []
        out, seen = [], {start["qualified_name"]}
        q = deque([(start, 0)])
        while q and len(out) < limit:
            s, d = q.popleft()
            if d >= depth:
                continue
            nxt = (self.callees_of(s["qualified_name"]) if direction == "down"
                   else self.callers_of(s["qualified_name"]))
            for e in nxt:
                t = self.resolve_symbol(e.get("resolved_symbol") or e.get("callee") or "") if direction == "down" \
                    else (self.resolve_symbol(e["caller"]) if e.get("caller") else None)
                row = {"depth": d + 1, "via": f"{s['qualified_name']} -> " + (e.get("callee") or e.get("caller") or "?"),
                       "file": (t or {}).get("file") or e.get("resolved_file") or e.get("file"),
                       "line": (t or {}).get("line") or e["line"]}
                out.append(row)
                if t and t["qualified_name"] not in seen:
                    seen.add(t["qualified_name"])
                    q.append((t, d + 1))
        return out[:limit]

    def _ekey(self, ep: dict) -> tuple:
        m = (ep["method"] or "ALL").upper()
        return (ep["file"], ep["line"], "ALL" if m == "*" else m, normalize_path(ep["path"]) or "/")

    def effective_path(self, ep: dict) -> str:
        return self.effective.get(self._ekey(ep)) or ep["path"]

    def endpoint_key(self, ep: dict) -> str:
        return f"{ep['method']} {self.effective_path(ep)}"

    def find_endpoint(self, method: str | None, path: str) -> dict | None:
        want = _ENDPOINT_PARAM.sub("{}", path or "").rstrip("/") or "/"
        want = normalize_path(want) or want
        best = None
        for ep in self.endpoints:
            if method and ep["method"].upper() not in (method.upper(), "ALL", "*"):
                continue
            variants = self.eff_variants.get(self._ekey(ep), []) + [ep["path"]]
            for v in variants:
                if (normalize_path(_ENDPOINT_PARAM.sub("{}", v)).rstrip("/") or "/") == want:
                    return ep
            if path and ep["path"] == path:
                best = ep
        return best

    def span_of(self, sym: dict | None, ep: dict | None = None, default: int = 60) -> tuple[str, int, int]:
        if sym:
            return sym["file"], sym["line"], sym.get("end_line") or sym["line"] + default
        return ep["file"], ep["line"], ep["line"] + default

    # -- findings (rule engine) --------------------------------------------------------------
    def existing_findings(self) -> list[dict]:
        return [] if self.blind else self.findings

    def deployment_files(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        for p in self.file_paths:
            low = p.lower()
            base = low.rsplit("/", 1)[-1]
            if base.startswith("dockerfile") or base.endswith(".dockerfile"):
                out["docker"].append(p)
            elif re.match(r"(docker-)?compose[\w.-]*\.ya?ml$", base):
                out["compose"].append(p)
            elif low.endswith(".tf") or low.endswith(".tfvars"):
                out["terraform"].append(p)
            elif base in ("chart.yaml",) or "/templates/" in low and low.endswith((".yaml", ".yml", ".tpl")) \
                    or base.startswith("values") and low.endswith((".yaml", ".yml")):
                out["helm"].append(p)
            elif low.endswith((".yaml", ".yml")) and ("k8s" in low or "kube" in low or "manifests" in low
                                                      or "deployment" in base):
                out["kubernetes"].append(p)
            elif low.startswith(".github/workflows/") and low.endswith((".yaml", ".yml")):
                out["ci"].append(p)
            elif base.startswith(".env") or base.endswith(".env"):
                out["env"].append(p)
        return dict(out)
