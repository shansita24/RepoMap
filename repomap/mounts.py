"""Route *composition* facts: how a router's paths are prefixed before a client sees them.

`@router.get("/{id}")` inside `APIRouter(prefix="/items")`, mounted with
`app.include_router(router, prefix="/api/v1")`, is served at `/api/v1/items/{id}`. The
endpoint extractors record the router-relative path; a client calls the full one. These
facts carry the missing prefixes so the cross-repo linker can compose them — the same job
it does for Express `app.use('/x', router)` from the endpoint facts alone.

Like `HttpCall`, a *derived* fact: computed after parsing from the IR plus a little source
text, never cached per file. Python frameworks only (FastAPI/Starlette, Flask/Quart
blueprints, Django `include`, DRF routers); Express is composed from its own endpoints.

Fact kinds
  own      the endpoint at (file, line) sits on a router that has its own prefix
  include  every endpoint in `target_file` is served under `prefix` (+ the mounting file's own)
  route    a synthetic endpoint (a DRF `router.register` expands to a list and a detail route)
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Callable

from .httpcalls import _literal_text, _matching_close, _line_of, normalize_path, split_args
from .model import FileAnalysis


@dataclass
class Mount:
    file: str
    line: int
    kind: str                       # own | include | route
    prefix: str
    target_file: str | None = None
    target: str | None = None       # the viewset / router expression, for evidence
    framework: str = ""
    evidence: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)      # `route` only; empty = any method
    detail: bool = False            # `route` only: also serve `<prefix>/{}` (a DRF list + detail pair)


_ROUTER_DECL = re.compile(
    r"(?m)^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(?:[\w.]*\.)?(APIRouter|Blueprint|Router|DefaultRouter|SimpleRouter)\s*\(")
_INCLUDE = re.compile(r"\.\s*(include_router|register_blueprint)\s*\(")
_DJANGO_PATH = re.compile(r"\b(?:re_)?path\s*\(")
_DRF_REGISTER = re.compile(r"(?m)^[ \t]*([A-Za-z_]\w*)\s*\.\s*register\s*\(")
_AS_PAIR = re.compile(r"\b([A-Za-z_][\w.]*)\s+as\s+([A-Za-z_]\w*)")


def _kwarg(args: list[str], name: str) -> str | None:
    for a in args:
        m = re.match(r"\s*" + name + r"\s*=\s*(.+)$", a, re.S)
        if m:
            return m.group(1).strip()
    return None


def _call_args(text: str, open_idx: int) -> list[str]:
    close = _matching_close(text, open_idx)
    return split_args(text[open_idx + 1:close]) if close != -1 else []


def _prefix_lit(expr: str | None) -> str | None:
    lit = _literal_text(expr) if expr else None
    if lit is None:
        return None
    return normalize_path("/" + lit.lstrip("/")) if lit.strip("/") else ""


def _bindings(fa: FileAnalysis, text: str) -> dict[str, str]:
    """Identifier -> the repo file it names, from this file's internal imports (aliases
    included — the IR keeps `from x import y as z` as just `y`)."""
    bind: dict[str, str] = {}
    for imp in fa.imports:
        if not imp.resolved_file:
            continue
        for n in imp.names:
            bind[n] = imp.resolved_file
        if not imp.names and imp.module:
            bind[imp.module.lstrip(".")] = imp.resolved_file
    for line in text.splitlines():
        if re.match(r"\s*(?:from\s+\S+\s+)?import\s", line):
            for orig, alias in _AS_PAIR.findall(line):
                if orig in bind:
                    bind[alias] = bind[orig]
    return bind


def _resolve(expr: str, bind: dict[str, str], here: str) -> str | None:
    expr = expr.strip()
    if re.fullmatch(r"[A-Za-z_]\w*", expr):
        return bind.get(expr)
    parts = expr.split(".")
    for i in range(len(parts) - 1, 0, -1):               # app.routers.items.router -> app.routers.items
        head = ".".join(parts[:i])
        if head in bind:
            return bind[head]
    return None


def _django_target(module: str, files: dict[str, FileAnalysis]) -> str | None:
    """`billing.urls` -> `billing/urls.py` (or the same path under a source root)."""
    rel = module.replace(".", "/")
    hits = [p for p in files if p.endswith("/" + rel + ".py") or p == rel + ".py"
            or p.endswith("/" + rel + "/__init__.py")]
    return min(hits, key=len) if hits else None


def extract_mounts(files: list[FileAnalysis],
                   read_text: Callable[[str], "str | None"] | None = None) -> list[dict]:
    if read_text is None:
        return []
    try:
        return [asdict(m) for m in _extract(files, read_text)]
    except Exception:                  # a composition bug must never break `analyze`
        return []


def _extract(files: list[FileAnalysis], read_text) -> list[Mount]:
    by_path = {fa.path: fa for fa in files}
    out: list[Mount] = []
    for fa in files:
        if fa.language != "python" or fa.status not in ("analyzed", "error"):
            continue
        text = read_text(fa.path)
        if not text or not re.search(r"APIRouter|Blueprint|include_router|register_blueprint|include\s*\(|"
                                     r"\.register\s*\(|Router\s*\(", text):
            continue
        bind = _bindings(fa, text)

        # 1. routers that carry their own prefix
        own: dict[str, str] = {}
        drf: set[str] = set()
        for m in _ROUTER_DECL.finditer(text):
            var, kind = m.group(1), m.group(2)
            if kind in ("DefaultRouter", "SimpleRouter", "Router") and "rest_framework" in text:
                drf.add(var)
                continue
            args = _call_args(text, m.end() - 1)
            pre = _prefix_lit(_kwarg(args, "prefix") or _kwarg(args, "url_prefix"))
            if pre:
                own[var] = pre
        if own:
            lines = text.splitlines()
            for e in fa.endpoints:
                # Flask reports the decorator's line, FastAPI the `def` below it: look through the stack
                rm = None
                for ln in range(e.line, max(0, e.line - 7), -1):
                    src = lines[ln - 1] if 0 < ln <= len(lines) else ""
                    rm = re.match(r"\s*@\s*([A-Za-z_]\w*)\s*\.\s*(?:get|post|put|delete|patch|head|options|"
                                  r"route|api_route|websocket)\b", src)
                    if rm and rm.group(1) in own:
                        break
                    rm = None
                if rm:
                    out.append(Mount(fa.path, e.line, "own", own[rm.group(1)], framework=e.framework,
                                     evidence=[f"`{rm.group(1)}` declares prefix {own[rm.group(1)]}"]))

        # 2. include_router / register_blueprint
        for m in _INCLUDE.finditer(text):
            args = _call_args(text, m.end() - 1)
            if not args:
                continue
            pre = _prefix_lit(_kwarg(args, "prefix") or _kwarg(args, "url_prefix"))
            if not pre:
                continue
            tgt = _resolve(args[0], bind, fa.path)
            if tgt and tgt != fa.path:
                out.append(Mount(fa.path, _line_of(text, m.start()), "include", pre, target_file=tgt,
                                 target=args[0].strip(), framework="fastapi/flask",
                                 evidence=[f"{m.group(1)}({args[0].strip()}, prefix={pre})"]))

        # 3. Django: path("api/", include("billing.urls"))
        router_prefix: dict[str, str] = {}
        for m in _DJANGO_PATH.finditer(text):
            args = _call_args(text, m.end() - 1)
            if len(args) < 2 or not args[1].strip().startswith("include"):
                continue
            pre = _literal_text(args[0]) if not args[0].lstrip().startswith(("r'", 'r"')) else None
            if pre is None:
                continue
            pre = normalize_path("/" + pre.lstrip("/")) if pre.strip("/") else ""
            inner = re.search(r"include\s*\(\s*[\(\[]?\s*(?P<q>['\"])(?P<mod>[\w.]+)(?P=q)", args[1])
            drf_inc = re.search(r"include\s*\(\s*([A-Za-z_]\w*)\.urls\s*\)", args[1])
            if inner and pre:
                tgt = _django_target(inner.group("mod"), by_path)
                if tgt and tgt != fa.path:
                    out.append(Mount(fa.path, _line_of(text, m.start()), "include", pre, target_file=tgt,
                                     target=inner.group("mod"), framework="django",
                                     evidence=[f"path({args[0].strip()}, include({inner.group('mod')!r}))"]))
            elif drf_inc and drf_inc.group(1) in drf and pre:
                router_prefix[drf_inc.group(1)] = pre

        # 4. DRF: router.register(r"quotas", QuotaViewSet) -> /quotas and /quotas/{}
        for m in _DRF_REGISTER.finditer(text):
            var = m.group(1)
            if var not in drf:
                continue
            args = _call_args(text, m.end() - 1)
            seg = _literal_text(args[0]) if args else None
            if seg is None:
                continue
            base = (router_prefix.get(var, "") + "/" + seg.strip("^$/")).replace("//", "/")
            line = _line_of(text, m.start())
            view = args[1].strip() if len(args) > 1 else "?"
            ev = [f"{var}.register({args[0].strip()}, {view})"]
            out.append(Mount(fa.path, line, "route", normalize_path(base), target=view, framework="drf",
                             evidence=ev, detail=True))
    from .mounts_more import drf_action_routes, extra_mounts
    out += drf_action_routes([m for m in out if m.framework == "drf"], files, read_text)
    out += extra_mounts(files, read_text)
    return out
