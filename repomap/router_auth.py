"""Authentication applied above the handler: on the app, the router or the route's signature, not as a decorator on the function.

A FastAPI route protected by `dependencies=[Depends(require_user)]` on its APIRouter, a Flask app whose `before_request` aborts with 401,
or a Starlette `AuthenticationMiddleware` leaves nothing on the handler itself, so a per-handler check reads every such route as
unauthenticated. This module finds those guards and returns one auth point per route they cover.

Python only. Recognised:

  per route      a `Depends(...)` / `Security(...)` whose target names an identity check, in the route decorator or the handler's parameters
  router / app   `APIRouter(dependencies=[...])`, `FastAPI(dependencies=[...])`, `include_router(x, dependencies=[...])`
  middleware     `app.add_middleware(AuthLikeMiddleware)`, `@app.middleware("http")` whose body rejects with 401/403
  hooks          `@app.before_request` / `@bp.before_request` (and `before_app_request`) whose body rejects with 401/403 or authenticates
  Django         `LoginRequiredMiddleware` in MIDDLEWARE (Django 5.1+): every view needs a login

What is credited is authentication: that the caller is someone. Whether that caller may act on the resource is still authorization,
checked per handler.
"""
from __future__ import annotations

import re
from pathlib import Path

from .model import AuthPoint

_AUTHISH = re.compile(r"(?i)auth|user|login|token|session|jwt|api_?key|permission|role|admin|guard|verify|require|principal|identity|current|bearer|oauth|signed|signature")
_DEP = re.compile(r"\b(?:Depends|Security)\(\s*([\w.]+)")
_REJECTS = re.compile(r"abort\(\s*40[13]|status_code\s*=\s*40[13]|HTTP_40[13]|\b40[13]\b|raise\s+\w*(?:Unauthori[sz]ed|Forbidden|Authentication|Permission)\w*"
                      r"|login_required|authenticate|verify_(?:token|jwt|session)|jwt\.decode")
_BEFORE = re.compile(r"^@(\w+)\.(before_request|before_app_request)\b[^\n]*\n(?:@[^\n]*\n)*\s*(?:async\s+)?def\s+(\w+)", re.M)
_MW_DECO = re.compile(r"^@(\w+)\.middleware\(\s*[\"']http[\"']\s*\)[^\n]*\n\s*(?:async\s+)?def\s+(\w+)", re.M)
_ADD_MW = re.compile(r"\b(\w+)\.add_middleware\(\s*([\w.]+)")
_CTOR_DEPS = re.compile(r"\b(\w+)\s*=\s*(FastAPI|APIRouter)\(([^()]*(?:\([^()]*\)[^()]*)*)\)", re.S)
_INCLUDE = re.compile(r"\binclude_router\(\s*([\w.]+)([^()]*(?:\([^()]*\)[^()]*)*)\)", re.S)
_IMPORT_FROM = re.compile(r"^\s*from\s+([\w.]+)\s+import\s+([^\n(]+|\([^)]*\))", re.M)
_IMPORT = re.compile(r"^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?", re.M)
_DJANGO = re.compile(r"LoginRequiredMiddleware")
_HTTP = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY", "*", "ROUTE", "WEBSOCKET", "API_ROUTE"}
_KEYWORDS = ("before_request", "before_app_request", "add_middleware", ".middleware(", "dependencies", "Depends(", "Security(", "LoginRequiredMiddleware")


def _body(lines: list[str], def_line: int, limit: int = 40) -> str:
    """The lines of the function defined at 1-based `def_line`, up to its dedent."""
    if def_line < 1 or def_line > len(lines):
        return ""
    head = lines[def_line - 1]
    indent = len(head) - len(head.lstrip())
    out = [head]
    for ln in lines[def_line: def_line + limit]:
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent:
            break
        out.append(ln)
    return "\n".join(out)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _auth_deps(args: str) -> list[str]:
    m = re.search(r"dependencies\s*=\s*\[(.*?)\]", args, re.S)
    return [d for d in _DEP.findall(m.group(1))] if m else []


def _scope(rel: str, exists) -> str:
    """The directory whose routes an app-wide guard in `rel` covers: the parent of the topmost Python package that contains it."""
    d = Path(rel).parent
    top = None
    while str(d) not in ("", ".") and exists(str(d / "__init__.py")):
        top = d
        d = d.parent
    base = (top.parent if top is not None else Path(rel).parent)
    s = str(base)
    return "" if s in (".", "") else s + "/"


def _module_file(dotted: str, exists) -> str | None:
    p = dotted.replace(".", "/")
    for cand in (p + ".py", p + "/__init__.py"):
        if exists(cand):
            return cand
    return None


def scan(endpoints: list, texts: dict[str, str]) -> list[AuthPoint]:
    """`endpoints`: model Endpoint objects; `texts`: repository-relative path -> source of the Python files to look at."""
    exists = texts.__contains__
    # only HTTP routes: an agent tool, a queue consumer or a CLI command does not pass through the web app's middleware
    py_eps = [e for e in endpoints if (e.language or "") == "python" and str(e.method or "").upper() in _HTTP]
    if not py_eps:
        return []
    app_wide: list[tuple[str, str, int, str]] = []          # (scope prefix, file, line, evidence)
    file_wide: dict[str, tuple[str, int, str]] = {}          # file -> (guard file, line, evidence)
    route_level: dict[tuple[str, int], tuple[int, str]] = {}

    for rel, text in texts.items():
        if not rel.endswith(".py") or not any(k in text for k in _KEYWORDS):
            continue
        lines = text.splitlines()
        app_vars = set(re.findall(r"\b(\w+)\s*=\s*(?:Flask|FastAPI|Starlette|Quart|Sanic)\(", text))
        for m in _BEFORE.finditer(text):
            var, _hook, fn = m.groups()
            def_line = _line_of(text, m.end())
            body = _body(lines, def_line)
            if not _REJECTS.search(body):
                continue
            ev = f"@{var}.{_hook} {fn}()"
            if var in app_vars or _hook == "before_app_request":
                app_wide.append((_scope(rel, exists), rel, def_line, ev))
            else:
                file_wide[rel] = (rel, def_line, ev)
        for m in _MW_DECO.finditer(text):
            var, fn = m.groups()
            def_line = _line_of(text, m.end())
            if _REJECTS.search(_body(lines, def_line)):
                app_wide.append((_scope(rel, exists), rel, def_line, f"@{var}.middleware('http') {fn}()"))
        for m in _ADD_MW.finditer(text):
            if _AUTHISH.search(m.group(2).rsplit(".", 1)[-1]):
                app_wide.append((_scope(rel, exists), rel, _line_of(text, m.start()), f"{m.group(1)}.add_middleware({m.group(2)})"))
        for m in _CTOR_DEPS.finditer(text):
            var, kind, args = m.groups()
            deps = [d for d in _auth_deps(args) if _AUTHISH.search(d)]
            if not deps:
                continue
            ev = f"{var} = {kind}(dependencies=[Depends({deps[0]})])"
            if kind == "FastAPI":
                app_wide.append((_scope(rel, exists), rel, _line_of(text, m.start()), ev))
            else:
                file_wide[rel] = (rel, _line_of(text, m.start()), ev)
        if "include_router" in text:
            imported: dict[str, str] = {}
            for im in _IMPORT_FROM.finditer(text):
                mod, names = im.group(1), im.group(2).strip("() \n")
                for part in names.split(","):
                    bits = part.strip().split(" as ")
                    if not bits[0].strip():
                        continue
                    name, alias = bits[0].strip(), (bits[1].strip() if len(bits) > 1 else bits[0].strip())
                    f = _module_file(f"{mod}.{name}", exists)           # `from pkg import module`
                    imported[alias] = f or _module_file(mod, exists) or ""   # `from pkg.module import router`
            for im in _IMPORT.finditer(text):
                f = _module_file(im.group(1), exists)
                if f:
                    imported[im.group(2) or im.group(1).split(".")[0]] = f
            for m in _INCLUDE.finditer(text):
                target, args = m.groups()
                deps = [d for d in _auth_deps(args) if _AUTHISH.search(d)]
                if not deps:
                    continue
                f = imported.get(target.split(".")[0]) or (rel if "." not in target else None)
                if f:
                    file_wide[f] = (rel, _line_of(text, m.start()), f"include_router({target}, dependencies=[Depends({deps[0]})])")
        if _DJANGO.search(text) and "MIDDLEWARE" in text:
            m = _DJANGO.search(text)
            app_wide.append((_scope(rel, exists), rel, _line_of(text, m.start()), "MIDDLEWARE: LoginRequiredMiddleware"))

    out: list[AuthPoint] = []
    seen: set[str] = set()
    for e in py_eps:
        key = f"{e.method} {e.path}"
        hit = None
        text = texts.get(e.file)
        if text is not None:
            lines = text.splitlines()
            lo = max(0, e.line - 1)
            while lo > 0 and lines[lo - 1].lstrip().startswith("@"):        # this route's own decorators, not the previous route's
                lo -= 1
            window = "\n".join(lines[lo: e.line + 12])
            dm = re.search(r"def\s+\w+\s*\((.*?)\)\s*(?:->[^:\n]*)?:", window, re.S)
            sig = window[: dm.end()] if dm else window
            deps = [d for d in _DEP.findall(sig) if _AUTHISH.search(d)]
            if deps:
                hit = ("framework", e.file, e.line, f"Depends({deps[0]}) on the route")
        if hit is None and e.file in file_wide:
            gf, gl, ev = file_wide[e.file]
            hit = ("middleware", gf, gl, ev)
        if hit is None:
            for scope, gf, gl, ev in app_wide:
                if e.file.startswith(scope):
                    hit = ("middleware", gf, gl, ev)
                    break
        if hit is None or key in seen:
            continue
        seen.add(key)
        mech, gf, gl, ev = hit
        out.append(AuthPoint(kind="authentication", mechanism=mech, file=gf, line=gl, language="python", symbol=None, endpoint=key,
                             evidence=ev[:120]).finalize())
    return out
