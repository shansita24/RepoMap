"""Next.js file-system routing: which source files are HTTP handlers, and at what path.

Shared by the JS/TS analyzer (which turns a route file into `Endpoint`s) and by the route-composition
facts (which add the project's `basePath`). No dependencies, so either can import it.
"""
from __future__ import annotations

import re

VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_APP = re.compile(r"^(?P<root>(?:.*?/)??)(?:src/)?app/(?P<route>(?:.*/)?)route\.(?:ts|js|tsx|jsx|mjs)$")
_PAGES = re.compile(r"^(?P<root>(?:.*?/)??)(?:src/)?pages/(?P<route>api/.+)\.(?:ts|js|tsx|jsx|mjs)$")


def _segments(route: str) -> str:
    segs = []
    for s in [x for x in route.split("/") if x]:
        if (s.startswith("(") and s.endswith(")")) or s.startswith("@"):
            continue                                       # route group / parallel slot: not in the URL
        if re.fullmatch(r"\[\[?\.\.\.\w+\]?\]", s):
            segs.append("{**}")
        elif re.fullmatch(r"\[\w+\]", s):
            segs.append("{}")
        else:
            segs.append(s)
    return "/" + "/".join(segs)


def route_file(path: str) -> tuple[str, str, str] | None:
    """(kind, url path, project root) for a Next.js route file, else None. kind: 'app' | 'pages'."""
    p = path.replace("\\", "/")
    m = _APP.match(p)
    if m:
        return "app", _segments(m.group("route")), m.group("root")
    m = _PAGES.match(p)
    if m:
        route = _segments(m.group("route"))
        return "pages", (route[: -len("/index")] or "/") if route.endswith("/index") else route, m.group("root")
    return None


def exported_methods(text: str, kind: str) -> list[tuple[str, int]]:
    """[(METHOD, 1-based line)] a route file serves. App router: the exported `GET`/`POST`…; pages
    router: `req.method === 'PUT'` branches, or ALL when the handler does not branch on the method."""
    out: list[tuple[str, int]] = []
    if kind == "app":
        for v in VERBS:
            m = (re.search(rf"export\s+(?:async\s+)?(?:function\s+{v}\b|const\s+{v}\b)", text)
                 or re.search(rf"export\s*\{{[^}}]*\b{v}\b", text))
            if m:
                out.append((v, text.count("\n", 0, m.start()) + 1))
        return out
    for v in VERBS:
        m = re.search(rf"""method\s*===?\s*['"]{v}['"]""", text)
        if m:
            out.append((v, text.count("\n", 0, m.start()) + 1))
    return out or [("ALL", 1)]
