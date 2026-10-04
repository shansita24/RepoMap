"""Route facts for frameworks whose routes are not (only) decorators or `app.get(...)` calls:

* **Go** `Group(prefix)` in gin/echo/fiber — `api := server.Group(apiPath)`, then `api.GET("/x", h)`
* **Next.js** file-system routing — `app/api/like/[postId]/route.ts` exporting `POST`, `pages/api/x.ts`
* **ASP.NET** minimal APIs (`app.MapGet("/x", …)`, `MapGroup`) and Razor Pages (`Pages/ads/delete.cshtml`)
* **DRF** `@action` methods on a viewset registered with `router.register`

They emit the same `Mount` facts as `mounts.py` (`own` prefix per endpoint, synthetic `route`s), so the
linker needs no framework knowledge. Derived, never cached, never able to fail an analysis.
"""
from __future__ import annotations

import re
from typing import Callable

from .httpcalls import _literal_text, _line_of, _matching_close, normalize_path, split_args
from .model import FileAnalysis


def _mount(file, line, kind, prefix, **kw):
    from .mounts import Mount
    return Mount(file, line, kind, prefix, **kw)


def extra_mounts(files: list[FileAnalysis], read_text: Callable[[str], "str | None"]) -> list:
    raw_read = read_text

    def read_text(path: str):                      # noqa: F811 - a UTF-8 BOM would defeat `^\s*@page`
        t = raw_read(path)
        return t.lstrip("﻿") if t else t

    out: list = []
    for fa in files:
        if fa.status not in ("analyzed", "error"):
            continue
        low = fa.path.lower()
        try:
            if fa.language == "go":
                out += _go_groups(fa, read_text)
            elif low.endswith(".cs"):
                out += _aspnet_minimal(fa, read_text) + _razor_page(fa, read_text)
            elif fa.language in ("javascript", "typescript"):
                out += _nextjs_route(fa, read_text)
        except Exception:
            continue
    return out


# ---------------------------------------------------------------------------
# Go: Group(prefix)
# ---------------------------------------------------------------------------

_GO_GROUP = re.compile(r"(?m)^[ \t]*(\w+)\s*:?=\s*(\w+)\.Group\(\s*([^,)]+)")
_GO_ROUTE_LINE = re.compile(r"(\w+)\s*\.\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Get|Post|Put|Delete|Patch|Head|Options|Add|Handle)\s*\(")


def _go_string_value(expr: str, text: str, depth: int = 0) -> str | None:
    """A group prefix: a literal, or a variable whose definition ends in a string literal
    (`var apiPath = utils.GetEnv("API_PATH", "/status-service")` — the default is the path)."""
    expr = expr.strip()
    lit = _literal_text(expr)
    if lit is not None:
        return lit
    if depth or not re.fullmatch(r"[A-Za-z_]\w*", expr):
        return None
    m = re.search(rf"(?m)^[ \t]*(?:var\s+)?{re.escape(expr)}\s*(?::?=|\s\w+\s*=)\s*(.+)$", text)
    if not m:
        return None
    lits = re.findall(r"""["'`]([^"'`]*)["'`]""", m.group(1))
    return lits[-1] if lits else None


def _go_groups(fa: FileAnalysis, read_text) -> list:
    text = read_text(fa.path)
    if not text or ".Group(" not in text:
        return []
    prefixes: dict[str, str] = {}
    for m in _GO_GROUP.finditer(text):
        var, parent, expr = m.group(1), m.group(2), m.group(3)
        val = _go_string_value(expr, text)
        if val is None:
            continue
        prefixes[var] = normalize_path((prefixes.get(parent, "") + "/" + val.strip("/")).replace("//", "/")) \
            if (prefixes.get(parent) or val.strip("/")) else prefixes.get(parent, "")
    out = []
    lines = text.splitlines()
    for e in fa.endpoints:
        src = lines[e.line - 1] if 0 < e.line <= len(lines) else ""
        rm = _GO_ROUTE_LINE.search(src)
        if rm and rm.group(1) in prefixes and prefixes[rm.group(1)]:
            out.append(_mount(fa.path, e.line, "own", prefixes[rm.group(1)], framework="go-group",
                              evidence=[f"`{rm.group(1)}` = Group({prefixes[rm.group(1)]})"]))
    return out


# ---------------------------------------------------------------------------
# Next.js
# ---------------------------------------------------------------------------

def _next_base_path(root: str, read_text) -> str:
    for name in ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"):
        cfg = read_text(f"{root}{name}")
        if cfg:
            m = re.search(r"""basePath\s*:\s*['"]([^'"]*)['"]""", cfg)
            return m.group(1).rstrip("/") if m else ""
    return ""


def _nextjs_route(fa: FileAnalysis, read_text) -> list:
    """The analyzer already turned the route file into endpoints (`framework == "nextjs"`); what it cannot
    know is the project's `basePath`, which is another file, so it becomes the endpoints' own prefix."""
    from .nextroutes import route_file
    rf = route_file(fa.path)
    if rf is None:
        return []
    base = _next_base_path(rf[2], read_text)
    if not base:
        return []
    return [_mount(fa.path, e.line, "own", base, framework="nextjs", evidence=[f"next.config basePath {base}"])
            for e in fa.endpoints if e.framework == "nextjs"]


# ---------------------------------------------------------------------------
# ASP.NET
# ---------------------------------------------------------------------------

_MAP_GROUP = re.compile(r"(?m)^[ \t]*(?:var\s+|\w+\s+)?(\w+)\s*=\s*(\w+)\.MapGroup\(\s*\"([^\"]*)\"")
_MAP_VERB = re.compile(r"(\w+)\s*\.\s*Map(Get|Post|Put|Delete|Patch|Methods)\s*\(\s*\"([^\"]*)\"")


def _aspnet_minimal(fa: FileAnalysis, read_text) -> list:
    text = read_text(fa.path)
    if not text or ".Map" not in text:
        return []
    groups: dict[str, str] = {}
    for m in _MAP_GROUP.finditer(text):
        groups[m.group(1)] = (groups.get(m.group(2), "") + "/" + m.group(3).strip("/")).rstrip("/")
    out = []
    for m in _MAP_VERB.finditer(text):
        prefix = groups.get(m.group(1), "")
        verb = m.group(2).upper()
        path = normalize_path(prefix + "/" + m.group(3).strip("/")) or "/"
        methods = ["ALL"] if verb == "METHODS" else [verb]
        if verb == "METHODS":
            ml = re.findall(r"\"(GET|POST|PUT|DELETE|PATCH)\"", text[m.end():m.end() + 120])
            methods = ml or ["ALL"]
        out.append(_mount(fa.path, _line_of(text, m.start()), "route", path, methods=methods,
                          framework="aspnet-minimal", target=m.group(0)[:60],
                          evidence=[f"{m.group(1)}.Map{m.group(2)}(\"{m.group(3)}\")"]))
    return out


_RAZOR_HANDLER = re.compile(r"\bOn(Get|Post|Put|Delete|Patch)\w*\s*\(")


def _razor_page(fa: FileAnalysis, read_text) -> list:
    path = fa.path.replace("\\", "/")
    m = re.match(r"^(?P<root>(?:.*/)?)Pages/(?P<route>.+)\.cshtml\.cs$", path)
    if not m or m.group("route").split("/")[-1].startswith("_") or m.group("route").startswith("Shared/"):
        return []
    page = read_text(path[:-3])                              # the .cshtml beside the PageModel
    if page is None or not re.search(r"(?m)^\s*@page\b", page):
        return []
    route = "/" + m.group("route")
    if route.lower().endswith("/index"):
        route = route[: -len("/index")] or "/"
    tm = re.search(r"""(?m)^\s*@page\s+["']([^"']*)["']""", page)
    if tm:
        tpl = tm.group(1)
        route = tpl if tpl.startswith("/") else route.rstrip("/") + "/" + tpl.lstrip("/")
    text = read_text(path) or ""
    methods = sorted({h.upper() for h in _RAZOR_HANDLER.findall(text)}) or ["ALL"]
    return [_mount(fa.path, 1, "route", normalize_path(route.lower()) or "/", methods=methods,
                   framework="razor-page", target=path, evidence=[f"Razor page {path}"])]


# ---------------------------------------------------------------------------
# DRF @action
# ---------------------------------------------------------------------------

_ACTION = re.compile(r"(?m)^[ \t]*@action\(([^)]*)\)\s*\n(?:[ \t]*@.*\n)*[ \t]*(?:async\s+)?def\s+(\w+)")


def drf_action_routes(register_mounts: list, files: list[FileAnalysis], read_text) -> list:
    """`@action(detail=True, methods=['post'], url_path='approve')` on a viewset registered at `/quotas`
    is served at `/quotas/{}/approve`; `detail=False` at `/quotas/approve`. `register_mounts` are the
    `route` mounts `mounts.py` produced for `router.register(...)` (their `target` is the viewset)."""
    out = []
    for rm in register_mounts:
        view = (rm.target or "").split(".")[-1]
        if not view or not re.fullmatch(r"\w+", view):
            continue
        for fa in files:
            if fa.language != "python":
                continue
            text = read_text(fa.path) or ""
            cm = re.search(rf"(?m)^class\s+{re.escape(view)}\b[^\n]*:\s*\n", text)
            if not cm:
                continue
            body_end = re.search(r"(?m)^\S", text[cm.end():])
            body = text[cm.end(): cm.end() + (body_end.start() if body_end else len(text))]
            for am in _ACTION.finditer(body):
                args = split_args(am.group(1))
                kw = {a.split("=", 1)[0].strip(): a.split("=", 1)[1].strip() for a in args if "=" in a}
                detail = kw.get("detail", "False") == "True"
                methods = [x.upper() for x in re.findall(r"['\"](\w+)['\"]", kw.get("methods", "['get']"))] or ["GET"]
                seg = _literal_text(kw.get("url_path", "")) or am.group(2)
                tail = ("/{}" if detail else "") + "/" + seg.strip("/")
                out.append(_mount(rm.file, rm.line, "route", normalize_path(rm.prefix + tail), methods=methods,
                                  framework="drf-action", target=f"{view}.{am.group(2)}",
                                  evidence=[f"@action on {view}.{am.group(2)}"]))
            break
    return out
