"""Outbound HTTP requests as IR facts (`HttpCall`) — the client half of a
cross-repository link.

Two layers, kept apart so each can be tested alone:

1. **URL expression parsing** (`parse_url_expr`). A request's target is rarely a
   string; it is `"http://" + this.host + "/user/username/"`,
   `` `/users/${username}/posts` ``, `f"http://{HOST}/x/{id}"`,
   `new Uri("http://" + Environment.GetEnvironmentVariable("X") + "/auth/isValid")`
   or `path.join('http://', requireEnv('X'))`. The parser reduces all of them to
   one shape: a literal host, the environment variables that supply the host,
   the ones that supply a path prefix, and a *templated* path
   (`/users/{}/posts`).
2. **Client detection** (`extract_http_calls`). Which calls are HTTP requests —
   axios / fetch / requests / httpx / OkHttp / RestTemplate / HttpClient /
   Laravel `Http::` / `net/http` — and what their method and URL expression
   are. Detection is deliberately conservative: `Map.get(key)`, `req.get('x')`
   and `router.get('/path', handler)` are not requests, and a false link in a
   security graph is worse than a missing one.

The extractor reads only the IR (`Call` / `Assign` / `Import`) except where the
IR provably loses information (a Java builder chain's `Call.callee_expr` is
`new Request.Builder` for every link, so its method name is gone), where it
reads a source window. It never raises: a malformed expression yields no fact,
not an error.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable

from .rulekit import is_non_prod
from .model import Call, FileAnalysis, HttpCall
from .servicenames import (LOCAL_HOSTS, core_tokens, looks_like_base_path_env,
                           looks_like_host_name)

# ---------------------------------------------------------------------------
# environment / configuration references
# ---------------------------------------------------------------------------

_ENV_REF = re.compile(
    r"process\.env\.(?P<a>[A-Za-z_]\w*)"
    r"|process\.env\[\s*['\"](?P<b>[A-Za-z_]\w*)['\"]\s*\]"
    r"|import\.meta\.env\.(?P<c>[A-Za-z_]\w*)"
    r"|(?:[Gg]et_?[Ee]nv\w*|[Rr]equire_?[Ee]nv\w*|GetEnvironmentVariable|get_env_var\w*"
    r"|\benv|environ|ENV)(?:\.get)?\s*[\(\[]\s*['\"](?P<d>[A-Z][A-Z0-9_]+)['\"]"
    r"|\bsettings\.(?P<e>[A-Z][A-Z0-9_]{2,})"
    r"|\bconfig\w*(?:\.get)?\s*[\(\[]\s*['\"](?P<f>[A-Z][A-Z0-9_]{2,})['\"]")


def env_names(text: str) -> list[str]:
    """Every environment-variable / settings name a piece of code reads, in
    order, de-duplicated (`process.env.X`, `os.getenv("X")`, `settings.X`,
    `System.getenv("X")`, `requireEnv('X')`, `Environment.GetEnvironmentVariable("X")`)."""
    out: list[str] = []
    for m in _ENV_REF.finditer(text or ""):
        name = next((g for g in m.groups() if g), None)
        if name and name not in out:
            out.append(name)
    return out


# ---------------------------------------------------------------------------
# expression splitting (quote- and bracket-aware)
# ---------------------------------------------------------------------------

def split_top(expr: str, seps: tuple[str, ...]) -> list[str]:
    """Split `expr` at top-level occurrences of any separator, ignoring those
    inside string literals or (), [], {}."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    q: str | None = None
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if q:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(expr[i + 1])
                i += 2
                continue
            if ch == q:
                q = None
            i += 1
            continue
        if ch in "'\"`":
            q = ch
            cur.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth == 0:
            hit = next((s for s in seps if expr.startswith(s, i)), None)
            if hit:
                parts.append("".join(cur))
                cur = []
                i += len(hit)
                continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def split_args(inner: str) -> list[str]:
    return [a.strip() for a in split_top(inner, (",",)) if a.strip()]


def _balanced_call(expr: str, name_re: str) -> list[str] | None:
    """If `expr` is exactly `NAME( ... )` for a NAME matching `name_re`, return its
    top-level argument list."""
    m = re.match(rf"^(?:{name_re})\s*\(", expr)
    if not m:
        return None
    inner = expr[m.end():]
    depth, q = 1, None
    for i, ch in enumerate(inner):
        if q:
            if ch == q:
                q = None
            continue
        if ch in "'\"`":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return split_args(inner[:i]) if inner[i + 1:].strip() == "" else None
    return None


# ---------------------------------------------------------------------------
# path normalisation (shared with the linker — one definition of "the same path")
# ---------------------------------------------------------------------------

_CATCH_ALL = re.compile(
    r"^(?:\*+|\*\w+|\{\*\w*\}|\{\.\.\.\w+\}|\[\.\.\.\w+\]|\{\w+:path\}|<path:\w+>|\{\*\*\})$")
_PARAM_SEG = re.compile(
    r"^(?:\{[^{}]*\}|<[^<>]*>|:[A-Za-z_]\w*\??|\[\w+\]|\$\{[^}]*\}|\(\?P<\w+>[^)]*\)|\(\\d\+\))$")


def normalize_path(p: str | None) -> str:
    """`/Users/{userId}/posts/?x=1` / `/users/:id/posts` / `/users/<int:id>/posts` ->
    `/Users/{}/posts`. A catch-all segment becomes `{**}`. Empty -> ''."""
    p = (p or "").strip()
    if not p:
        return ""
    p = re.split(r"[?#]", p, 1)[0]
    segs: list[str] = []
    for seg in p.split("/"):
        if seg == "":
            continue
        if _CATCH_ALL.match(seg):
            segs.append("{**}")
        elif _PARAM_SEG.match(seg):
            segs.append("{}")
        elif "{" in seg or "<" in seg:
            segs.append(re.sub(r"\{[^{}]*\}|<[^<>]*>", "{}", seg))
        else:
            segs.append(seg)
    return "/" + "/".join(segs)


# ---------------------------------------------------------------------------
# URL expression -> UrlParts
# ---------------------------------------------------------------------------

@dataclass
class UrlParts:
    path: str | None = None                   # templated, '/x/{}'; None = no path in the expression
    host_literal: str | None = None
    host_envs: list[str] = field(default_factory=list)
    base_path_envs: list[str] = field(default_factory=list)
    host_vars: list[str] = field(default_factory=list)
    scheme: str | None = None
    local: bool = False
    dynamic: bool = False                     # nothing static at all: a bare caller-supplied value

    @property
    def has_host_evidence(self) -> bool:
        return bool(self.host_literal or self.host_envs or self.host_vars or self.local)


#: `resolve(name)` returns the right-hand side a variable was assigned — or, when that
#: assignment lives in ANOTHER file's scope (an imported constant), the pair
#: (rhs, resolver-for-that-file) so identifiers inside it resolve where they are defined.
Resolver = Callable[[str], "str | tuple[str, Callable] | None"]

_LIT_START = re.compile(r"""^(?P<p>[A-Za-z$@]{0,3})(?P<q>\"\"\"|'''|"|'|`)""")
_PREFIX_OK = re.compile(r"^[fFrRbBuU$@]{0,3}$")
_FMT_HOLE = re.compile(r"%[-+ 0#]*\d*(?:\.\d+)?[sdvqfx]|\{\d*\}|\{[A-Za-z_]\w*\}")
_JS_HOLE = re.compile(r"\$\{(.*?)\}")
_PYCS_HOLE = re.compile(r"(?<!\{)\{(?!\{)([^{}]*)\}")
_PHP_HOLE = re.compile(r"\{\$([^}]+)\}|\$([A-Za-z_]\w*(?:->\w+)?)")
_WRAP_URL = (r"new\s+Uri|Uri|new\s+URL|URL|new\s+URI|URI\.create|URI|Uri\.parse|URL\.parse|"
             r"HttpUrl\.parse|HttpUrl\.get|java\.net\.URI\.create|str|String\.valueOf|"
             r"encodeURI|String|Uri\.EscapeUriString")
_JOIN = (r"path\.join|path\.posix\.join|posixpath\.join|os\.path\.join|urljoin|url\.resolve|"
         r"urllib\.parse\.urljoin|urlparse\.urljoin|Path\.Combine|Url\.Combine|\w+\.urljoin")
_FMT_FN = r"fmt\.Sprintf|String\.format|string\.Format|sprintf|Sprintf|format"
_GENERIC_VARS = frozenset({"url", "uri", "target", "endpoint", "link", "href", "dest", "destination",
                           "address", "u", "path", "location", "request_url", "requesturl"})


def _squash(expr: str) -> str:
    return re.sub(r"\s+", " ", expr or "").strip()


def _strip_parens(e: str) -> str:
    while e.startswith("(") and e.endswith(")"):
        inner = e[1:-1]
        depth = 0
        ok = True
        for ch in inner:
            depth += (ch == "(") - (ch == ")")
            if depth < 0:
                ok = False
                break
        if not ok or depth != 0:
            break
        e = inner.strip()
    return e


def _literal_body(tok: str) -> tuple[str, str, str] | None:
    t = tok.strip()
    m = _LIT_START.match(t)
    if not m or not _PREFIX_OK.match(m.group("p")):
        return None
    q = m.group("q")
    if len(t) < m.end() + len(q) or not t.endswith(q):
        return None
    return m.group("p"), q, t[m.end(): len(t) - len(q)]


def _hole_part(expr: str, lang: str, resolve: Resolver | None, depth: int,
               seen: frozenset[str]) -> list[tuple[str, str]]:
    expr = expr.strip()
    envs = env_names(expr)
    if envs:
        return [("env", envs[0])]
    return _operand_parts(expr, lang, resolve, depth + 1, seen)


def _literal_parts(prefix: str, quote: str, body: str, lang: str, resolve: Resolver | None,
                   depth: int, seen: frozenset[str]) -> list[tuple[str, str]]:
    p = prefix.lower()
    if quote == "`" and lang in ("javascript", "typescript"):
        rx = _JS_HOLE
    elif "f" in p or ("$" in p and lang == "csharp"):
        rx = _PYCS_HOLE
    elif lang == "php" and quote == '"':
        rx = _PHP_HOLE
    else:
        rx = _FMT_HOLE
    out: list[tuple[str, str]] = []
    pos = 0
    for m in rx.finditer(body):
        if m.start() > pos:
            out.append(("lit", body[pos:m.start()]))
        inner = next((g for g in m.groups() if g), "") if m.groups() else ""
        if rx is _FMT_HOLE or not inner:
            out.append(("var", _UNKNOWN))
        else:
            out.extend(_hole_part(inner if rx is not _PHP_HOLE else "$" + inner.lstrip("$"),
                                  lang, resolve, depth, seen))
        pos = m.end()
    if pos < len(body):
        out.append(("lit", body[pos:]))
    return out


def _ident_clean(op: str) -> str | None:
    m = re.fullmatch(r"\$?(?:this\.|self\.|@)?([A-Za-z_][\w]*(?:(?:\.|->)[A-Za-z_]\w*)*)\??!?", op)
    return m.group(1) if m else None


def _expand(key: str, op: str, lang: str, resolve: Resolver | None, depth: int,
            seen: frozenset[str]) -> list[tuple[str, str]] | None:
    """Replace a variable (or a config lookup) by what it was assigned, resolving the
    identifiers inside that value in the scope where it was defined."""
    if not resolve or depth >= 4 or key in seen:
        return None
    r = resolve(key)
    if not r:
        return None
    rhs, sub = r if isinstance(r, tuple) else (r, resolve)
    if _squash(rhs) == op:
        return None
    return _parts(rhs, lang, sub, depth + 1, seen | {key})


def _operand_parts(op: str, lang: str, resolve: Resolver | None, depth: int,
                   seen: frozenset[str]) -> list[tuple[str, str]]:
    op = _strip_parens(op.strip())
    if not op:
        return []
    lit = _literal_body(op)
    if lit:
        return _literal_parts(*lit, lang, resolve, depth, seen)
    envs = env_names(op)
    if envs:
        return [("env", envs[0])]
    # wrappers that do not change the value: x.toString(), str(x), encodeURIComponent(x)
    inner = re.fullmatch(
        r"(?:str|String|Number|String\.valueOf|Integer\.toString|encodeURIComponent|encodeURI|"
        r"parseInt|int|toString|urlencode|quote)\((.*)\)", op)
    if inner:
        return _operand_parts(inner.group(1), lang, resolve, depth, seen)
    m = re.fullmatch(r"(.*)\.(?:toString|ToString|to_string)\(\)", op)
    if m:
        return _operand_parts(m.group(1), lang, resolve, depth, seen)
    name = _ident_clean(op)
    if name:
        sub = _expand(name, op, lang, resolve, depth, seen)
        return sub if sub is not None else [("var", name)]
    sub = _expand(op, op, lang, resolve, depth, seen)       # e.g. Laravel config('app.url')
    if sub is not None:
        return sub
    # a call / member chain we cannot read: still a hole, but keep its last identifier
    tail = re.findall(r"[A-Za-z_]\w*", op)
    return [("var", tail[-1] if tail else _UNKNOWN)]


def _format_subst(fmt_tok: str, args: list[str], lang: str, resolve: Resolver | None,
                  depth: int, seen: frozenset[str]) -> list[tuple[str, str]] | None:
    lit = _literal_body(fmt_tok)
    if not lit:
        return None
    body = lit[2]
    out: list[tuple[str, str]] = []
    pos, seq = 0, 0
    for m in _FMT_HOLE.finditer(body):
        if m.start() > pos:
            out.append(("lit", body[pos:m.start()]))
        tok = m.group(0)
        idx = int(tok[1:-1]) if re.fullmatch(r"\{\d+\}", tok) else seq
        if not re.fullmatch(r"\{\d+\}", tok):
            seq += 1
        if idx < len(args):
            out.extend(_hole_part(args[idx], lang, resolve, depth, seen))
        else:
            out.append(("var", _UNKNOWN))
        pos = m.end()
    if pos < len(body):
        out.append(("lit", body[pos:]))
    return out


def _parts(expr: str, lang: str, resolve: Resolver | None, depth: int,
           seen: frozenset[str]) -> list[tuple[str, str]]:
    e = _strip_parens(_squash(expr))
    e = re.sub(r"\.(?:toString\(\)|href|toURL\(\)|toExternalForm\(\)|toASCIIString\(\))$", "", e)
    if not e or depth > 6:
        return []
    # `process.env.X || 'http://localhost'` / `a ?? b`: prefer the alternative that reads config
    alts = [a for a in split_top(e, ("||", "??", " or ")) if a.strip()]
    if len(alts) > 1:
        # prefer the alternative that reads config; else a literal default that names a host or path
        pick = next((a for a in alts if env_names(a)),
                    next((a for a in alts if _literal_body(a.strip()) and re.search(r"://|^['\"`]/", a.strip())),
                         alts[0]))
        return _parts(pick, lang, resolve, depth + 1, seen)
    # fmt.Sprintf / String.format / "…".format(…)
    args = _balanced_call(e, _FMT_FN)
    if args:
        sub = _format_subst(args[0], args[1:], lang, resolve, depth, seen)
        if sub is not None:
            return sub
    m = re.fullmatch(r"(.+?)\.format\((.*)\)", e)
    if m and _literal_body(m.group(1)):
        sub = _format_subst(m.group(1), split_args(m.group(2)), lang, resolve, depth, seen)
        if sub is not None:
            return sub
    pct = split_top(e, (" % ",))
    if len(pct) == 2 and _literal_body(pct[0]):
        rhs = _strip_parens(pct[1].strip())
        sub = _format_subst(pct[0], split_args(rhs) if "," in rhs else [rhs], lang, resolve, depth, seen)
        if sub is not None:
            return sub
    # URL wrappers: new Uri(x) / URI.create(x) / new URL(path, base)
    args = _balanced_call(e, _WRAP_URL)
    if args:
        if len(args) >= 2:
            return _parts(args[1], lang, resolve, depth + 1, seen) + \
                _parts(args[0], lang, resolve, depth + 1, seen)
        return _parts(args[0], lang, resolve, depth + 1, seen)
    # path.join / urljoin: arguments joined with '/'
    args = _balanced_call(e, _JOIN)
    if args:
        out: list[tuple[str, str]] = []
        for i, a in enumerate(args):
            if i:
                out.append(("lit", "/"))
            out.extend(_parts(a, lang, resolve, depth + 1, seen))
        return out
    seps = ("+", " . ") if lang == "php" else ("+",)
    ops = split_top(e, seps)
    out = []
    for o in ops:
        out.extend(_operand_parts(o, lang, resolve, depth, seen))
    return out


#: name of the placeholder for a variable whose name is unknown; must not contain URL-significant
#: characters (`?` would be taken for a query string and cut the placeholder in half)
_UNKNOWN = "_unknown"
_PH = re.compile(r"\x00([EV])([^\x00]*)\x00")


def _only_hostish(prefix: str) -> bool:
    if not prefix:
        return False
    rest = _PH.sub("", prefix)
    return bool(re.fullmatch(r"[A-Za-z0-9.:_-]*", rest)) and (
        bool(_PH.search(prefix)) or "." in prefix or bool(re.search(r":\d+$", prefix)))


def _assemble(parts: list[tuple[str, str]]) -> UrlParts:
    raw = "".join(v if k == "lit" else f"\x00{'E' if k == 'env' else 'V'}{v}\x00" for k, v in parts)
    scheme_relative = bool(re.match(r"^//[A-Za-z0-9]", raw))       # `//cdn.example.com/a.js`: a host, not a path
    if scheme_relative:
        raw = "https:" + raw
    s = re.sub(r"(?<!:)/{2,}", "/", raw)
    s = re.sub(r"^\x00[EV][^\x00]*\x00(?=://)", "http", s)    # `${scheme}://host`: the scheme is a variable
    out = UrlParts()
    m = re.match(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*):/{1,2}(?P<rest>.*)$", s, re.S)
    if m:
        out.scheme = None if scheme_relative else m.group("scheme").lower()
        rest = m.group("rest")
        slash = rest.find("/")
        auth, path = (rest, "") if slash < 0 else (rest[:slash], rest[slash:])
    elif s.startswith("/"):
        auth, path = "", s
    else:
        slash = s.find("/")
        if slash > 0 and _only_hostish(s[:slash]):
            auth, path = s[:slash], s[slash:]
        elif slash < 0 and _PH.search(s) and _only_hostish(s):
            auth, path = s, ""
        else:
            auth, path = "", s
    if auth:
        auth = auth.rsplit("@", 1)[-1]
        auth = re.sub(r":(?:\d+|\x00[EV][^\x00]*\x00)$", "", auth)
        for kind, name in _PH.findall(auth):
            if kind == "E":
                if re.search(r"(?i)port$", name):
                    continue
                if looks_like_base_path_env(name) and (out.host_envs or _PH.sub("", auth).strip(" .:")):
                    # `HOST + BASE_PATH`: the second variable is a path prefix, not another host
                    if name not in out.base_path_envs:
                        out.base_path_envs.append(name)
                elif name not in out.host_envs:
                    out.host_envs.append(name)
            else:
                v = re.sub(r"^(?:this|self)\.", "", name)
                if v != _UNKNOWN and v not in out.host_vars:
                    out.host_vars.append(v)
        lit_host = _PH.sub("", auth).strip(" .:").lower()
        if lit_host and lit_host in LOCAL_HOSTS:
            out.local = True
        elif lit_host:
            out.host_literal = lit_host
    path = re.split(r"[?#]", path, 1)[0]
    while True:
        bm = re.match(r"^/*\x00E([^\x00]*)\x00(?=/|$)", path)
        if bm and looks_like_base_path_env(bm.group(1)):
            if bm.group(1) not in out.base_path_envs:
                out.base_path_envs.append(bm.group(1))
            path = path[bm.end():]
            continue
        break
    path = _PH.sub("{}", path)
    norm = normalize_path(path) if path.strip("/") or path.startswith("/") else ""
    out.path = norm or None
    only_vars = bool(_PH.search(raw)) and not _PH.sub("", raw).strip() \
        and all(k == "var" for k, _ in parts)
    if only_vars and not out.host_envs:
        generic = not out.host_vars or all(
            not core_tokens(v.split(".")[-1]) or v.split(".")[-1].lower() in _GENERIC_VARS
            for v in out.host_vars)
        out.dynamic = generic
    return out


def parse_url_expr(expr: str, language: str = "", resolve: Resolver | None = None) -> UrlParts:
    """Reduce a URL-building expression to host evidence + a templated path.

    `resolve(name)` may return the right-hand side a local variable was assigned,
    so `new Uri(userAuthServiceUri)` reads through to the literal it was built from."""
    try:
        return _assemble(_parts(expr, language, resolve, 0, frozenset()))
    except Exception:
        return UrlParts(dynamic=True)


# ===========================================================================
# Client detection
# ===========================================================================

_VERB_NAMES = {"get", "post", "put", "patch", "delete", "head", "options"}
_JS_LIB_RECV = re.compile(
    r"^(?:axios(?:\.default)?|got|ky|superagent|needle|request|rp|\$http|http|https|undici|"
    r"\$|jQuery|axiosInstance|wretch)$")
_PY_LIB_RECV = re.compile(
    r"^(?:requests|httpx|aiohttp|urllib3|requests\.Session\(\)|httpx\.Client\(\)|"
    r"httpx\.AsyncClient\(\)|requests_toolbelt|http\.client)$")
#: a receiver NAME that plausibly holds an HTTP client. Names alone are weak
#: (`userService.get(id)` is a local object), so every use also needs a URL-ish
#: first argument; and calls that are route registrations are excluded outright.
_CLIENT_RECV = re.compile(
    r"(?i)^(?:api|http\w*|\w*http|client|\w*client|\w*api|axios\w*|instance|\w*instance|fetcher|"
    r"requester|rest\w*|backend|service|\w*service|\w*svc|\w*gateway|\w*sdk|session|sess|"
    r"\w*session|agent|\w*requests?|\w*fetch)$")
_CONFIG_CALL = re.compile(r"(?:\?Config::get|config)\(\s*['\"]([\w.\-]+)['\"][^)]*\)")
_FACTORY = re.compile(r"^(?P<fn>[A-Za-z_$][\w$]*)\((?P<fargs>[^()]*)\)$")
_CREATE_CLIENT = re.compile(
    r"(?:axios\.create|createAxiosInstance|ky\.create|got\.extend|new\s*HttpClient|"
    r"axios\.default\.create|wretch|requests\.Session|requests\.session|httpx\.(?:Async)?Client|"
    r"aiohttp\.ClientSession|urllib3\.PoolManager)\s*\(")
_CS_VERB = {"GetAsync": "GET", "GetStringAsync": "GET", "GetByteArrayAsync": "GET",
            "GetStreamAsync": "GET", "GetFromJsonAsync": "GET", "PostAsync": "POST",
            "PostAsJsonAsync": "POST", "PutAsync": "PUT", "PutAsJsonAsync": "PUT",
            "PatchAsync": "PATCH", "PatchAsJsonAsync": "PATCH", "DeleteAsync": "DELETE",
            "DeleteFromJsonAsync": "DELETE", "SendAsync": None}
_JAVA_REST = {"getForObject": "GET", "getForEntity": "GET", "postForObject": "POST",
              "postForEntity": "POST", "postForLocation": "POST", "put": "PUT",
              "delete": "DELETE", "headForHeaders": "HEAD", "patchForObject": "PATCH"}
_GENERIC_TAILS = frozenset({"self", "this", "cls"})


def _clean_target(name: str) -> str:
    n = (name or "").strip().lstrip("$@")
    n = re.sub(r"^(?:this|self)(?:\.|->)", "", n)
    return n


def _tail(recv: str) -> str:
    return re.split(r"[.>:-]+", recv.rstrip("()"))[-1] if recv else ""


class _Index:
    """Per-repository lookup tables the extractor needs: variable assignments by
    scope, import bindings, symbols, and the lines where routes are *registered*
    (a `router.get('/x', fn)` is an endpoint, never a request)."""

    def __init__(self, files: list[FileAnalysis], read_text=None):
        self.read_text = read_text
        self.files = {fa.path: fa for fa in files}
        self.assigns: dict[str, dict[str, dict[str, list[tuple[int, str]]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(list)))
        self.imports: dict[str, dict[str, str]] = defaultdict(dict)
        self.symbols: dict[tuple[str, str], object] = {}
        self.functions: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.endpoint_lines: set[tuple[str, int]] = set()
        self.endpoint_routes: set[tuple[str, int, str]] = set()      # (file, line, declared path)
        self.instantiations: dict[str, list[tuple[Call, FileAnalysis]]] = defaultdict(list)
        for fa in files:
            for e in fa.endpoints:
                self.endpoint_lines.add((fa.path, e.line))
                self.endpoint_routes.add((fa.path, e.line, e.path))
            for a in fa.assigns:
                self.assigns[fa.path][a.func or ""][_clean_target(a.target)].append((a.line, a.rhs))
            for imp in fa.imports:
                if imp.resolved_file:
                    for nm in imp.names:
                        self.imports[fa.path][nm] = imp.resolved_file
            for s in fa.symbols:
                self.symbols[(fa.path, s.qualified_name)] = s
                if s.kind in ("function", "method", "constructor"):
                    self.functions[s.name].append((fa.path, s.qualified_name))
            for c in fa.calls:
                nm = re.sub(r"^new\s+", "", re.sub(r"\s+", " ", c.callee_expr)).split(".")[-1].strip()
                if nm[:1].isupper():
                    self.instantiations[nm].append((c, fa))
        self._factory_cache: dict[str, tuple[list[str], list[str]] | None] = {}
        self._instance_cache: dict[str, dict[str, UrlParts]] = {}

    # -- variables ---------------------------------------------------------
    def resolver(self, file: str, func: str | None, line: int) -> Resolver:
        def resolve(name: str):
            cfg = _CONFIG_CALL.fullmatch(_squash(name))
            if cfg:
                return self._config_value(cfg.group(1))
            key = _clean_target(name)
            for scope in (func or "", ""):
                cands = self.assigns[file][scope].get(key)
                if cands:
                    before = [r for ln, r in cands if ln <= line] or [r for _, r in cands]
                    rhs = next((r for r in reversed(before) if env_names(r)), before[-1])
                    # a module-level constant is read in its own file's scope
                    return rhs if scope else (rhs, self.resolver(file, None, 1 << 30))
            head = key.split(".")[0]
            tf = self.imports[file].get(head)
            if tf:
                obj = self._module_object(tf, head, key.split(".")[1:])
                if obj:
                    return obj, self.resolver(tf, None, 1 << 30)
                cands = self.assigns[tf][""].get(key.split(".")[-1])
                if cands:
                    return cands[-1][1], self.resolver(tf, None, 1 << 30)
            return None
        return resolve

    _OBJ_ROOT = (r"module\.exports\s*=\s*\{", r"export\s+default\s*\{")

    def _module_object(self, path: str, name: str, props: list[str]) -> str | None:
        """`config.services.users` -> the expression at that path in the object literal a JS/TS
        module exports (`module.exports = {...}`, `export default {...}`, `const config = {...}`)."""
        if not props or not self.read_text or not path.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")):
            return None
        text = self.read_text(path) or ""
        for pat in (*self._OBJ_ROOT, rf"(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=]+)?=\s*\{{"):
            m = re.search(pat, text)
            if not m:
                continue
            i = m.end() - 1
            depth, q, j = 0, None, i
            while j < len(text):
                ch = text[j]
                if q:
                    if ch == "\\":
                        j += 1
                    elif ch == q:
                        q = None
                elif ch in "\"'`":
                    q = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            node: str | None = text[i:j + 1]
            for prop in props:
                node = _obj_get(node, prop) if node else None
            if node:
                return node
        return None

    def _config_value(self, key: str):
        """Laravel `config('app.auth_service_url')` -> the expression in config/app.php."""
        if not self.read_text or "." not in key:
            return None
        first, rest = key.split(".", 1)
        last = rest.split(".")[-1]
        for path in self.files:
            if path.endswith(f"config/{first}.php"):
                text = self.read_text(path) or ""
                m = re.search(rf"['\"]{re.escape(last)}['\"]\s*=>\s*", text)
                if m:
                    expr = split_top(text[m.end(): m.end() + 800], (",",))[0]
                    return expr.strip(), self.resolver(path, None, 1 << 30)
        return None

    def enclosing_class(self, file: str, caller: str | None) -> str | None:
        s = self.symbols.get((file, caller or ""))
        parent = getattr(s, "parent", None)
        return parent.split(".")[-1] if parent else None

    # -- axios-style clients -------------------------------------------------
    def factory_info(self, name: str) -> tuple[list[str], list[str]] | None:
        """For `getUserApi()`-style client factories: the host and base-path env
        vars read inside the function that builds the client."""
        if name in self._factory_cache:
            return self._factory_cache[name]
        info = None
        for path, qual in self.functions.get(name, [])[:3]:
            fa = self.files[path]
            host: list[str] = []
            base: list[str] = []
            texts = [a for c in fa.calls if c.caller == qual for a in c.args]
            texts += [r for lst in self.assigns[path].get(qual, {}).values() for _, r in lst]
            for t in texts:
                for e in env_names(t):
                    bucket = base if looks_like_base_path_env(e) else host
                    if e not in bucket:
                        bucket.append(e)
            if host or base:
                info = (host, base)
                break
        self._factory_cache[name] = info
        return info

    def client_instances(self, file: str) -> dict[str, UrlParts]:
        """Variables assigned `axios.create({baseURL})`-style clients in this file."""
        if file in self._instance_cache:
            return self._instance_cache[file]
        self._instance_cache[file] = {}            # import cycles resolve to "nothing found"
        out: dict[str, UrlParts] = {}
        fa = self.files.get(file)
        calls_at: dict[int, list] = defaultdict(list)
        for c in (fa.calls if fa else ()):
            calls_at[c.line].append(c)
        for scope in self.assigns[file].values():
            for target, lst in scope.items():
                for line, rhs in lst:
                    if not _CREATE_CLIENT.search(rhs):
                        continue
                    bm = re.search(r"(?:baseURL|prefixUrl|baseUrl)\s*:\s*([^,}]+)|\bbase_url\s*=\s*([^,)]+)", rhs)
                    # the IR keeps a call's argument values (not keyword names) but renders an assigned
                    # call as `f()`, so a constructor's arguments come from the call fact on that line
                    ctor_args = next((c.args for c in calls_at.get(line, ())
                                      if _CREATE_CLIENT.search(c.callee_expr + "(")), [])
                    pylike = bool(re.search(r"requests\.|httpx\.|aiohttp\.|urllib3\.|os\.environ|getenv", rhs))
                    if bm:
                        arg = (bm.group(1) or bm.group(2)).strip()
                    elif pylike:
                        arg = ""
                        for cand in (ctor_args or split_args(rhs[rhs.find("(") + 1: rhs.rfind(")")])):
                            p0 = parse_url_expr(cand, "python", None)
                            if p0.host_envs or p0.host_literal or p0.scheme:
                                arg = cand
                                break
                    else:
                        arg = (split_args(rhs[rhs.find("(") + 1:])[:1] or [""])[0]
                    out[target] = parse_url_expr(arg, "python" if pylike else "", None)
        # `const { internal } = require('../clients/http')`: the instance lives in the module it came from
        for name, tf in list(self.imports[file].items()):
            if name not in out and tf != file:
                inst = self.client_instances(tf).get(name)
                if inst is not None:
                    out[name] = inst
        self._instance_cache[file] = out
        return out


def _obj_get(obj: str, key: str) -> str | None:
    """Value text of `key:` in an object-literal / config-dict argument."""
    inner = obj.strip()
    inner = inner[1:-1] if inner[:1] == "{" and inner[-1:] == "}" else inner
    for part in split_top(inner, (",",)):
        m = re.match(rf"\s*['\"]?{re.escape(key)}['\"]?\s*[:=]\s*(.+)$", part, re.S)
        if m:
            return m.group(1).strip()
    return None


def _literal_text(expr: str | None) -> str | None:
    lit = _literal_body(expr or "")
    return lit[2] if lit else None


def _urlish(u: UrlParts, raw: str) -> bool:
    if u.scheme in ("http", "https", "ws", "wss"):
        return True
    if u.path and u.path.startswith("/"):
        return True
    if u.host_envs or u.host_literal:
        return True
    if u.dynamic:
        return bool(re.fullmatch(r"[\w.$]*(?:url|uri|endpoint|href|link)\w*", raw.strip(), re.I))
    return any(looks_like_host_name(v) for v in u.host_vars)


def _confidence(*, lib: bool, path: bool, host: bool, resolved: bool) -> float:
    c = 0.5 + (0.2 if lib else 0.05) + (0.15 if path else 0) + (0.1 if host else 0)
    return round(min(c - (0.1 if resolved else 0), 0.95), 2)


def _make(fa: FileAnalysis, line: int, symbol: str | None, client: str, method: str | None,
          raw_url: str, u: UrlParts, index: _Index, *, lib: bool, evidence: list[str],
          extra_hosts: list[str] | None = None, extra_base: list[str] | None = None,
          resolved: bool = False) -> HttpCall:
    host_envs = list(dict.fromkeys([*(extra_hosts or []), *u.host_envs]))
    base_envs = list(dict.fromkeys([*(extra_base or []), *u.base_path_envs]))
    hints: list[str] = list(u.host_vars)
    cls = index.enclosing_class(fa.path, symbol)
    if cls:
        hints.append(cls)
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", fa.path.rsplit("/", 1)[-1])
    if stem and stem.lower() not in ("index", "main", "app", "client", "api", "utils", "util"):
        hints.append(stem)
    return HttpCall(
        file=fa.path, line=line, language=fa.language or "", client=client, method=method,
        path=u.path, url_expr=_squash(raw_url)[:160], host_literal=u.host_literal,
        host_envs=host_envs, base_path_envs=base_envs,
        hints=list(dict.fromkeys(hints)), symbol=symbol, local=u.local, dynamic=u.dynamic,
        confidence=_confidence(lib=lib, path=bool(u.path), host=bool(host_envs or u.host_literal),
                               resolved=resolved),
        evidence=evidence).finalize()


# ---------------------------------------------------------------------------
# per-language matchers over IR calls
# ---------------------------------------------------------------------------

def _js_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    res = index.resolver(fa.path, c.caller, c.line)
    args = c.args
    lang = fa.language or ""
    # fetch(url, {method})
    if ce in ("fetch", "window.fetch", "globalThis.fetch", "self.fetch", "global.fetch",
              "nodeFetch", "crossFetch", "undici.fetch") and args:
        u = parse_url_expr(args[0], lang, res)
        if not _urlish(u, args[0]):
            return None
        method: str | None = "GET"
        if len(args) > 1:
            mexpr = _obj_get(args[1], "method")
            mv = _literal_text(mexpr)
            method = mv.upper() if mv else ("GET" if mexpr is None else None)
        return _make(fa, c.line, c.caller, "fetch", method, args[0], u, index, lib=True,
                     evidence=["fetch()"], resolved=not _literal_body(args[0].strip()))
    # axios(config) / axios.request(config) / got({url})
    if ce in ("axios", "axios.request", "got", "$.ajax", "jQuery.ajax", "$http", "request") and args:
        first = args[0].strip()
        if first.startswith("{"):
            url_e = _obj_get(first, "url") or ""
            u = parse_url_expr(url_e, lang, res)
            base = _obj_get(first, "baseURL")
            if base:
                bu = parse_url_expr(base, lang, res)
                u.host_envs = list(dict.fromkeys(bu.host_envs + u.host_envs))
                u.host_literal = u.host_literal or bu.host_literal
                u.base_path_envs = list(dict.fromkeys(bu.base_path_envs + u.base_path_envs))
            mv = _literal_text(_obj_get(first, "method") or _obj_get(first, "type"))
            if _urlish(u, url_e):
                return _make(fa, c.line, c.caller, "axios" if ce.startswith("axios") else ce,
                             (mv or "GET").upper(), url_e, u, index, lib=True,
                             evidence=[f"{ce}({{url, method}})"])
            return None
        if ce in ("axios", "got", "request"):
            u = parse_url_expr(first, lang, res)
            if _urlish(u, first):
                return _make(fa, c.line, c.caller, ce, "GET", first, u, index, lib=True,
                             evidence=[f"{ce}(url)"])
        return None
    m = re.match(r"^(?P<recv>.+)\.(?P<verb>get|post|put|patch|delete|head|options)$", ce)
    if not m or not args:
        return None
    recv, verb = m.group("recv"), m.group("verb")
    u = parse_url_expr(args[0], lang, res)
    if not _urlish(u, args[0]):
        return None
    factory = _FACTORY.match(recv)
    if not factory and re.fullmatch(r"[A-Za-z_$][\w$.]*", recv):
        # `const api = getStatusServiceApi(); api.get('x')`
        r = res(recv)
        rhs = (r[0] if isinstance(r, tuple) else r) or ""
        factory = _FACTORY.match(re.sub(r"^(?:await\s+|new\s+)", "", _squash(rhs)))
    evidence: list[str] = []
    extra_h: list[str] = []
    extra_b: list[str] = []
    lib = False
    inst0 = None if factory else index.client_instances(fa.path).get(_clean_target(recv))
    if _JS_LIB_RECV.match(recv) and inst0 is None:      # a local `const http = axios.create(...)` is an instance
        lib = True
        evidence.append(f"{recv}.{verb}()")
    elif factory:
        fn = factory.group("fn")
        info = index.factory_info(fn)
        if info is None and not re.search(r"(?i)api|client|http|axios|service|instance|fetch", fn):
            return None
        if info:
            extra_h, extra_b = info
            evidence.append(f"client factory {fn}() reads {', '.join(extra_h + extra_b)}")
        else:
            evidence.append(f"client factory {fn}()")
        lib = bool(info)
    else:
        tail = _tail(recv)
        inst = index.client_instances(fa.path).get(_clean_target(recv))
        if inst is not None:
            extra_h, extra_b = inst.host_envs, inst.base_path_envs
            if inst.host_literal and not u.host_literal:
                u.host_literal = inst.host_literal
            lib = True
            evidence.append(f"axios instance {recv}")
        elif _CLIENT_RECV.match(tail) and tail not in _GENERIC_TAILS:
            evidence.append(f"receiver `{recv}` looks like an HTTP client")
        else:
            return None
    return _make(fa, c.line, c.caller, "axios" if (lib or factory) else "http-client", verb.upper(),
                 args[0], u, index, lib=lib, evidence=evidence, extra_hosts=extra_h,
                 extra_base=extra_b, resolved=not _literal_body(args[0].strip()))


def _py_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    res = index.resolver(fa.path, c.caller, c.line)
    args = c.args
    if not args:
        return None
    if ce in ("urllib.request.urlopen", "urlopen", "urllib.urlopen"):
        method, raw = "GET", args[0]
        lib, client = True, "urllib"
    else:
        m = re.match(r"^(?P<recv>.+)\.(?P<verb>get|post|put|patch|delete|head|options|request)$", ce)
        if not m:
            return None
        recv, verb = m.group("recv"), m.group("verb")
        lib = bool(_PY_LIB_RECV.match(recv))
        tail = _tail(recv)
        inst = None if lib else index.client_instances(fa.path).get(_clean_target(recv))
        if inst is not None:
            lib = True                      # `s = requests.Session(); s.get(...)`
        elif not lib and not (_CLIENT_RECV.match(tail) and tail not in _GENERIC_TAILS):
            return None
        client = recv.split(".")[0] if lib and inst is None else "http-client"
        if verb == "request":
            vlit = _literal_text(args[0])
            if not vlit or vlit.lower() not in _VERB_NAMES:
                return None
            method, raw = vlit.upper(), (args[1] if len(args) > 1 else "")
        else:
            method, raw = verb.upper(), args[0]
    if not raw:
        return None
    u = parse_url_expr(raw, "python", res)
    base = index.client_instances(fa.path).get(_clean_target(recv)) if "recv" in locals() and not _PY_LIB_RECV.match(recv)         else None
    if base is not None:
        u.host_literal = u.host_literal or base.host_literal
    if not _urlish(u, raw) and not (base and (base.host_envs or base.host_literal)):
        return None
    return _make(fa, c.line, c.caller, client, method, raw, u, index, lib=lib,
                 extra_hosts=base.host_envs if base else None, extra_base=base.base_path_envs if base else None,
                 evidence=[f"{ce}()"], resolved=not _literal_body(raw.strip()))


def _cs_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    m = re.match(r"^(?P<recv>.+)\.(?P<name>\w+)$", ce)
    if not m or m.group("name") not in _CS_VERB or not c.args:
        return None
    recv = m.group("recv")
    named = bool(re.search(r"(?i)client|http", _tail(recv)))
    res = index.resolver(fa.path, c.caller, c.line)
    raw = c.args[0]
    u = parse_url_expr(raw, "csharp", res)
    # `GetAsync/PostAsync/...` are HttpClient's own verbs, so any receiver is accepted when the URL
    # itself is unmistakable (a host or a leading-slash path); a name hint is not required
    if not _urlish(u, raw) or (not named and not (u.host_literal or u.host_envs or u.scheme)):
        return None
    return _make(fa, c.line, c.caller, "httpclient", _CS_VERB[m.group("name")], raw, u, index,
                 lib=named, evidence=[f"{recv}.{m.group('name')}()"],
                 resolved=not _literal_body(raw.strip()))


def _php_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    m = re.match(r"^(?:\\?Illuminate\\Support\\Facades\\)?Http::(get|post|put|patch|delete|head)$", ce)
    if not m and c.args and c.callee_name in ("request", "requestAsync", "get", "post", "put", "patch",
                                              "delete", "head"):
        # Guzzle: `$client->request('POST', $url)` / `$client->get($url)`. The PHP IR keeps only the
        # method name, so the receiver comes from the source line.
        text = index.read_text(fa.path) if index.read_text else None
        lines = (text or "").splitlines()
        line = lines[c.line - 1] if 0 < c.line <= len(lines) else ""
        g = re.search(r"(?:\$this->)?\$?([A-Za-z_]\w*)\s*->\s*" + re.escape(c.callee_name) + r"\s*\(", line)
        if g and _CLIENT_RECV.match(g.group(1)) and g.group(1) not in _GENERIC_TAILS:
            res = index.resolver(fa.path, c.caller, c.line)
            verb = c.callee_name
            if verb.startswith("request"):
                mv = _literal_text(c.args[0])
                url_i = 1
                verb = (mv or "").lower()
            else:
                url_i = 0
            if verb and len(c.args) > url_i:
                raw = c.args[url_i]
                u = parse_url_expr(raw, "php", res)
                if _urlish(u, raw):
                    return _make(fa, c.line, c.caller, "guzzle", verb.upper(), raw, u, index, lib=False,
                                 evidence=[f"${g.group(1)}->{c.callee_name}()"],
                                 resolved=not _literal_body(raw.strip()))
        return None
    if not m or not c.args:
        return None
    res = index.resolver(fa.path, c.caller, c.line)
    raw = c.args[0]
    u = parse_url_expr(raw, "php", res)
    if not _urlish(u, raw):
        return None
    return _make(fa, c.line, c.caller, "laravel-http", m.group(1).upper(), raw, u, index, lib=True,
                 evidence=[f"{ce}()"], resolved=not _literal_body(raw.strip()))


def _go_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    res = index.resolver(fa.path, c.caller, c.line)
    m = re.match(r"^http\.(Get|Post|PostForm|Head)$", ce)
    if m and c.args:
        raw = c.args[0]
        method: str | None = {"Get": "GET", "Post": "POST", "PostForm": "POST", "Head": "HEAD"}[m.group(1)]
    elif ce in ("http.NewRequest", "http.NewRequestWithContext"):
        off = 1 if ce.endswith("WithContext") else 0
        if len(c.args) < off + 2:
            return None
        mv = _literal_text(c.args[off])
        method = mv.upper() if mv else (c.args[off].replace("http.Method", "").upper() or None)
        raw = c.args[off + 1]
    else:
        return None
    u = parse_url_expr(raw, "go", res)
    if not _urlish(u, raw):
        return None
    return _make(fa, c.line, c.caller, "net/http", method, raw, u, index, lib=True,
                 evidence=[f"{ce}()"], resolved=not _literal_body(raw.strip()))


def _java_call(fa: FileAnalysis, c: Call, ce: str, index: _Index) -> HttpCall | None:
    m = re.match(r"^(?P<recv>.+)\.(?P<name>\w+)$", ce)
    if not m or m.group("name") not in _JAVA_REST or not c.args:
        return None
    recv = m.group("recv")
    if not re.search(r"(?i)rest|template", _tail(recv)):
        return None
    res = index.resolver(fa.path, c.caller, c.line)
    raw = c.args[0]
    u = parse_url_expr(raw, "java", res)
    if not _urlish(u, raw):
        return None
    return _make(fa, c.line, c.caller, "resttemplate", _JAVA_REST[m.group("name")], raw, u, index,
                 lib=True, evidence=[f"{recv}.{m.group('name')}()"],
                 resolved=not _literal_body(raw.strip()))


_MATCHERS = {
    "javascript": _js_call, "typescript": _js_call, "python": _py_call, "csharp": _cs_call,
    "php": _php_call, "go": _go_call, "java": _java_call,
}
_INTERESTING_LEAF = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "fetch", "axios", "got",
     "urlopen", "newrequest", "newrequestwithcontext", "postform", "ajax"}
    | {k.lower() for k in _CS_VERB} | {k.lower() for k in _JAVA_REST})


# ---------------------------------------------------------------------------
# Java: builder chains whose method name the IR does not keep
# ---------------------------------------------------------------------------

_COMMENT_GAP = r"(?:\s|//[^\n]*\n|/\*.*?\*/)*"
_LINK_RX = re.compile(_COMMENT_GAP + r"\.\s*([A-Za-z_]\w*)\s*\(", re.S)


def _matching_close(text: str, open_idx: int) -> int:
    depth, q = 0, None
    i, n = open_idx, len(text)
    while i < n:
        ch = text[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _chain(text: str, start: int) -> list[tuple[str, str, int]]:
    links: list[tuple[str, str, int]] = []
    i = start
    while True:
        m = _LINK_RX.match(text, i)
        if not m:
            break
        open_idx = m.end() - 1
        close = _matching_close(text, open_idx)
        if close == -1:
            break
        links.append((m.group(1), text[open_idx + 1:close], m.start(1)))
        i = close + 1
    return links


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _symbol_at(fa: FileAnalysis, line: int) -> str | None:
    best = None
    for s in fa.symbols:
        if s.kind in ("function", "method", "constructor") and s.line <= line <= (s.end_line or s.line):
            if best is None or s.line >= best.line:
                best = s
    return best.qualified_name if best else None


def _httpurl_expr(text: str, ident: str, before: int) -> str | None:
    """Rebuild a URL expression from `HttpUrl x = new HttpUrl.Builder().scheme()
    .host(h).addPathSegment("a")...build()`."""
    last = None
    for m in re.finditer(rf"\b{re.escape(ident)}\s*=\s*new\s+HttpUrl\.Builder\s*\(\s*\)", text):
        if m.start() < before:
            last = m
    if not last:
        return None
    scheme, host, segs = "http", "", []
    for name, arg, _ in _chain(text, last.end()):
        if name == "scheme":
            scheme = _literal_text(arg) or scheme
        elif name == "host":
            host = arg.strip()
        elif name in ("addPathSegment", "addEncodedPathSegment", "addPathSegments",
                      "addEncodedPathSegments", "encodedPath"):
            segs.append(arg.strip())
    expr = f'"{scheme}://" + {host or chr(34) + chr(34)}'
    for sg in segs:
        expr += f' + "/" + {sg}'
    return expr


def _java_requests(fa: FileAnalysis, text: str, index: _Index) -> list[HttpCall]:
    out: list[HttpCall] = []

    def resolver(line: int, sym: str | None) -> Resolver:
        return index.resolver(fa.path, sym, line)

    for m in re.finditer(r"new\s+Request\.Builder\s*\(\s*\)", text):
        links = _chain(text, m.end())
        url = next((a for n, a, _ in links if n == "url"), None)
        if url is None:
            continue
        pos = next(p for n, a, p in links if n == "url")
        line = _line_of(text, pos)
        sym = _symbol_at(fa, line)
        method = None
        for n, a, _ in links:
            if n in ("get", "post", "put", "patch", "delete", "head"):
                method = n.upper()
                break
            if n == "method":
                args = split_args(a)
                lit = _literal_text(args[0]) if args else None
                method = lit.upper() if lit else None
                break
        method = method or "GET"
        raw = url.strip()
        if re.fullmatch(r"[A-Za-z_]\w*", raw):
            raw = _httpurl_expr(text, raw, m.start()) or raw
        u = parse_url_expr(raw, "java", resolver(line, sym))
        if _urlish(u, raw):
            out.append(_make(fa, line, sym, "okhttp", method, raw, u, index, lib=True,
                             evidence=["okhttp Request.Builder().url(...)." + method.lower() + "()"],
                             resolved=raw != url.strip()))
    for m in re.finditer(r"\b(\w+(?:\.\w+)*)\s*\.\s*(get|post|put|delete|patch|head)\s*\(\s*\)"
                         r"\s*\.\s*uri\s*\(", text):
        if not re.search(r"(?i)web\s*client|client|api|rest", m.group(1).split(".")[-1]):
            continue
        close = _matching_close(text, m.end() - 1)
        if close == -1:
            continue
        raw = (split_args(text[m.end(): close]) or [""])[0]
        line = _line_of(text, m.start())
        sym = _symbol_at(fa, line)
        u = parse_url_expr(raw, "java", resolver(line, sym))
        if _urlish(u, raw):
            out.append(_make(fa, line, sym, "webclient", m.group(2).upper(), raw, u, index, lib=True,
                             evidence=[f"{m.group(1)}.{m.group(2)}().uri(...)"]))
    for m in re.finditer(r"new\s+Http(Get|Post|Put|Delete|Patch|Head)\s*\(", text):
        close = _matching_close(text, m.end() - 1)
        if close == -1:
            continue
        raw = (split_args(text[m.end(): close]) or [""])[0]
        line = _line_of(text, m.start())
        sym = _symbol_at(fa, line)
        u = parse_url_expr(raw, "java", resolver(line, sym))
        if _urlish(u, raw) or u.dynamic:
            out.append(_make(fa, line, sym, "apache-httpclient", m.group(1).upper(), raw, u, index,
                             lib=True, evidence=[f"new Http{m.group(1)}(...)"]))
    for m in re.finditer(r"HttpRequest\.newBuilder\s*\(", text):
        close = _matching_close(text, m.end() - 1)
        links = _chain(text, close + 1) if close != -1 else []
        uri = next((a for n, a, _ in links if n == "uri"), None) or \
            (split_args(text[m.end(): close])[:1] or [None])[0]
        if not uri:
            continue
        method = next((n.upper() for n, _a, _p in links
                       if n in ("GET", "POST", "PUT", "DELETE", "PATCH")), "GET")
        line = _line_of(text, m.start())
        sym = _symbol_at(fa, line)
        u = parse_url_expr(uri, "java", resolver(line, sym))
        if _urlish(u, uri):
            out.append(_make(fa, line, sym, "java-httpclient", method, uri, u, index, lib=True,
                             evidence=["HttpRequest.newBuilder().uri(...)"]))
    return out


# ---------------------------------------------------------------------------
# constructor-injected hosts: `new Client(System.getenv("X"))` / `Client(settings.X)`
# ---------------------------------------------------------------------------

def _param_names(params: list[str] | None) -> list[str]:
    out = []
    for p in params or []:
        p = p.split("=", 1)[0].strip().lstrip("*&")
        p = re.sub(r":.*$", "", p) if "<" not in p else p
        toks = re.findall(r"[A-Za-z_$][\w$]*", p)
        out.append(toks[-1] if toks else "")
    return [x for x in out if x not in ("self", "this", "cls")]


def _ctor_envs(call: HttpCall, fa: FileAnalysis, index: _Index) -> list[str]:
    """A client class that builds its URL from a constructor-injected field has no
    env var of its own: the env var is read where the class is *instantiated*.
    Follow `self.base_url = base_url` back to the constructor parameter, then to
    each `Client(settings.X)` / `new Client(System.getenv("X"))` call site."""
    cls = index.enclosing_class(fa.path, call.symbol)
    if not cls:
        return []
    fields = [_clean_target(h) for h in call.hints if _clean_target(h)]
    found: list[str] = []

    def add_all(names: list[str]) -> None:
        for e in names:
            if e not in found:
                found.append(e)

    for fld in fields:
        for fn_qual, scope in index.assigns[fa.path].items():
            if cls not in fn_qual:
                continue
            for _ln, rhs in scope.get(fld, []):
                p = _clean_target(rhs.strip())
                sym = index.symbols.get((fa.path, fn_qual))
                params = _param_names(getattr(sym, "params", None))
                if p in params:
                    k = params.index(p)
                    for inst_call, inst_fa in index.instantiations.get(cls, []):
                        with_env = [a for a in inst_call.args if env_names(a)]
                        if k < len(inst_call.args) and (env_names(inst_call.args[k]) or len(with_env) != 1):
                            arg = inst_call.args[k]
                        elif len(with_env) == 1:
                            arg = with_env[0]
                        else:
                            continue
                        res = index.resolver(inst_fa.path, inst_call.caller, inst_call.line)
                        add_all(parse_url_expr(arg, inst_fa.language or "", res).host_envs)
                elif env_names(rhs):
                    add_all(env_names(rhs))
                else:
                    # `this.host = (host == null) ? "localhost" : host;` with
                    # `String host = System.getenv("X")` earlier in the same constructor
                    for ident in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", rhs)):
                        for _l2, r2 in scope.get(ident, []):
                            add_all(env_names(r2))
    # a default value in the signature: `def __init__(self, base_url=settings.X)`
    for (f, q), sym in index.symbols.items():
        if f != fa.path or cls not in q:
            continue
        for p in getattr(sym, "params", None) or []:
            names = _param_names([p])
            if "=" in p and names and names[0] in fields:
                add_all(env_names(p))
    return found


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# non-REST channels: inventoried, not linked
# ---------------------------------------------------------------------------
# A system that talks GraphQL, WebSocket and Supabase realtime as well as REST needs to *see*
# that traffic even before it can be joined to a server. Each rule is gated on the library
# being imported, so `.channel(` in an unrelated file is not a Supabase subscription.

_JS_LANGS = frozenset({"javascript", "typescript"})
_CHANNEL_RULES: tuple[tuple[str, str, frozenset, str, str, str | None], ...] = (
    # channel, client, languages, import gate, call pattern, url key inside an options object
    ("websocket", "WebSocket", _JS_LANGS, "", r"\bnew\s+WebSocket\s*\(", None),
    ("websocket", "socket.io-client", _JS_LANGS, r"socket\.io-client", r"(?<![\w.$])io\s*\(", None),
    ("supabase-realtime", "supabase-js", _JS_LANGS, r"@supabase/", r"\.channel\s*\(", None),
    ("graphql", "apollo-client", _JS_LANGS, r"@apollo/client|apollo-client|apollo-boost",
     r"\bnew\s+ApolloClient\s*\(", "uri"),
    ("graphql", "graphql-request", _JS_LANGS, r"graphql-request", r"\bnew\s+GraphQLClient\s*\(", None),
    ("websocket", "websockets", frozenset({"python"}), r"\bwebsockets?\b",
     r"\b(?:websockets\.connect|websocket\.create_connection|websocket\.WebSocketApp)\s*\(", None),
    ("graphql", "gql", frozenset({"python"}), r"\bgql\b",
     r"\b(?:RequestsHTTPTransport|AIOHTTPTransport|HTTPXTransport|HTTPXAsyncTransport)\s*\(", "url"),
    ("supabase-realtime", "supabase-py", frozenset({"python"}), r"\bsupabase\b", r"\.channel\s*\(", None),
)


def _first_arg(text: str, open_idx: int) -> str:
    close = _matching_close(text, open_idx)
    if close == -1:
        return ""
    args = split_args(text[open_idx + 1:close])
    return args[0].strip() if args else ""


def _channel_calls(fa: FileAnalysis, text: str, index: _Index) -> list[HttpCall]:
    out: list[HttpCall] = []
    for channel, client, langs, gate, pat, urlkey in _CHANNEL_RULES:
        if fa.language not in langs or (gate and not re.search(gate, text)):
            continue
        for m in re.finditer(pat, text):
            line = _line_of(text, m.start())
            if (fa.path, line) in index.endpoint_lines:
                continue
            arg = _first_arg(text, m.end() - 1)
            if urlkey and arg.startswith("{"):
                arg = _obj_get(arg, urlkey) or ""             # bracket-aware: the value may hold `${...}`
            elif urlkey:                          # python: url=... keyword
                km = re.search(r"\b" + urlkey + r"\s*=\s*([^,)]+)", text[m.end():m.end() + 300])
                arg = km.group(1).strip() if km else arg
            symbol = _symbol_at(fa, line)
            if channel == "supabase-realtime":
                # the argument is a channel name; the project URL is what `createClient(url, key)` was given
                cm = re.search(r"\b(?:createClient|create_client)\s*\(", text)
                host_arg = _first_arg(text, cm.end() - 1) if cm else ""
                u = parse_url_expr(host_arg, fa.language or "", index.resolver(fa.path, symbol, line))                     if host_arg else UrlParts()
            else:
                u = parse_url_expr(arg, fa.language or "", index.resolver(fa.path, symbol, line)) if arg else UrlParts()
            h = _make(fa, line, symbol, client, None, arg, u, index, lib=True,
                      evidence=[f"{client} ({channel})"])
            h.channel = channel
            h.path = None if channel == "supabase-realtime" else h.path
            out.append(h.finalize())
    return out


def extract_http_calls(files: list[FileAnalysis],
                       read_text: Callable[[str], "str | None"] | None = None) -> list[HttpCall]:
    """All outbound HTTP requests in a repository, as `HttpCall` facts. Pure over the
    IR except for source windows read through `read_text` (Java builder chains)."""
    try:
        return _extract(files, read_text)
    except Exception:          # an extractor bug must never break `analyze`
        return []


def _extract(files: list[FileAnalysis], read_text) -> list[HttpCall]:
    index = _Index(files, read_text)
    out: list[HttpCall] = []
    seen: set[tuple] = set()

    def add(h: HttpCall) -> None:
        key = (h.file, h.line, h.method, h.path, h.url_expr[:60])
        if key not in seen:
            seen.add(key)
            out.append(h)

    for fa in files:
        if fa.status not in ("analyzed", "error") or not fa.language:
            continue
        if is_non_prod(fa.path):
            continue                # tests, mocks and examples call their own app's routes; not a runtime edge
        matcher = _MATCHERS.get(fa.language)
        if matcher:
            for c in fa.calls:
                if c.callee_name.lower() not in _INTERESTING_LEAF:
                    continue
                if fa.language in ("javascript", "typescript"):
                    # `router.get('/me', (req, res) => internal.get(url))`: the registration is the call
                    # whose first argument IS the declared route, not everything on that line
                    if c.args and (fa.path, c.line, _literal_text(c.args[0])) in index.endpoint_routes:
                        continue
                elif (fa.path, c.line) in index.endpoint_lines:
                    continue            # a route being *registered*, not a request
                ce = re.sub(r"\s+", "", c.callee_expr)
                try:
                    h = matcher(fa, c, ce, index)
                except Exception:
                    h = None
                if h:
                    add(h)
        if fa.language in ("javascript", "typescript", "python") and read_text:
            text = read_text(fa.path)
            if text and re.search(r"WebSocket|socket\.io|supabase|ApolloClient|GraphQLClient|gql|websocket",
                                  text):
                for h in _channel_calls(fa, text, index):
                    add(h)
        if fa.language == "java" and read_text:
            text = read_text(fa.path)
            if text and re.search(r"Request\.Builder|WebClient|HttpGet|HttpPost|HttpRequest\.newBuilder|"
                                  r"Http(?:Put|Delete|Patch)", text):
                for h in _java_requests(fa, text, index):
                    add(h)
    for h in out:
        if not h.host_envs and h.hints and not h.host_literal:
            envs = _ctor_envs(h, index.files[h.file], index)
            if envs:
                h.host_envs = envs
                h.evidence.append("host injected through the client constructor: " + ", ".join(envs))
                h.confidence = round(min(h.confidence + 0.1, 0.95), 2)
    return out
