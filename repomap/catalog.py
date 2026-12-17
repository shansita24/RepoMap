"""Structured catalog of taint **sources**, **sinks** and **sanitizers**.

Each entry is a regex matched against an *expression string* — a
``Call.callee_expr``, an assignment RHS, or an argument text. Sink and sanitizer
regexes are case-insensitive, source regexes case-sensitive (they name identifiers:
FastAPI's ``Path(`` is not pathlib's ``path(``); ``Pattern.ignore_case`` overrides
either. Entries carry a ``confidence`` used by the rule engine, and an optional
``framework`` tag: given a :class:`SourceScope` (see :func:`source_scopes`), a
framework-tagged source does not match where the code demonstrably uses something
else (see ``Pattern.framework_scope``). Sources never
match inside a plain string literal (an f-string / template literal still counts).

Extend by appending to the module-level lists or passing ``extra`` to
:class:`Catalog`. ``security.py`` is a thin backward-compatible wrapper over this.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Pattern:
    id: str
    category: str            # source | sink | sanitizer
    subcategory: str
    regex: str
    confidence: float = 0.6
    languages: tuple[str, ...] = ()          # () == all languages
    framework: str | None = None
    #: "repo": applies unless the repository imports another framework of the same family and not this one (a Flask
    #: `request` is often passed into a helper module that imports nothing, and a serverless handler imports no
    #: framework at all, so no detected framework proves nothing); "file": the file imports it, and the name the regex
    #: captures in group 1 is one it imports from the framework and from nowhere else (FastAPI's `Path` vs pathlib's)
    framework_scope: str = "repo"
    ignore_case: bool | None = None          # None == the category default (sources: case-sensitive)


#: import roots that put a framework in use, for framework-tagged patterns. `express` stands for any Node server whose
#: handlers take `req`, so Koa/Fastify/Next/plain `http` count too.
FRAMEWORK_IMPORTS: dict[str, tuple[str, ...]] = {
    "flask": ("flask", "quart", "werkzeug"),
    "django": ("django", "rest_framework"),
    "fastapi": ("fastapi",),
    "express": ("express", "koa", "fastify", "next", "@hapi/hapi", "hapi", "restify", "polka", "connect", "h3", "hono",
                "@nestjs/common", "@nestjs/core", "multer", "body-parser", "http", "https", "node:http", "node:https"),
    "spring": ("org.springframework",),
}


#: frameworks whose source patterns compete for the same code: using one of them rules the others' "repo" patterns out
FRAMEWORK_FAMILIES: tuple[frozenset[str], ...] = (frozenset({"flask", "django", "fastapi"}),)


@dataclass(frozen=True, eq=False)
class SourceScope:
    """The frameworks in use around one file, which decide whether a framework-tagged source pattern applies there."""
    repo: frozenset[str]                       # frameworks imported anywhere in the repository
    file: dict[str, frozenset[str]]            # framework -> names this file imports from it ("" = the module itself)
    other_names: frozenset[str]                # names this file imports from any other module


def _framework_of(module: str) -> str | None:
    for fw, roots in FRAMEWORK_IMPORTS.items():
        if any(module == r or module.startswith((r + ".", r + "/")) for r in roots):
            return fw
    return None


def source_scopes(files) -> dict[str, SourceScope]:
    """path -> :class:`SourceScope`, from the imports of a list of ``FileAnalysis``."""
    per_file: dict[str, tuple[dict[str, set[str]], set[str]]] = {}
    repo: set[str] = set()
    for fa in files:
        fws: dict[str, set[str]] = {}
        other: set[str] = set()
        for imp in fa.imports:
            fw = _framework_of(imp.module or "")
            if fw is None:
                other.update(imp.names)
                continue
            repo.add(fw)
            fws.setdefault(fw, set()).update(imp.names or [""])
        per_file[fa.path] = (fws, other)
    frozen_repo = frozenset(repo)
    return {p: SourceScope(frozen_repo, {fw: frozenset(n) for fw, n in fws.items()}, frozenset(other))
            for p, (fws, other) in per_file.items()}


#: languages whose string literals can splice in code: Python f-strings, JS/TS template literals, PHP double quotes,
#: C# `$"..."`
def _interpolates(language: str, quote: str, prefix: str) -> bool:
    if language == "python":
        return "f" in prefix.lower()
    if language in ("javascript", "typescript"):
        return quote == "`"
    if language == "php":
        return quote == '"'
    if language == "csharp":
        return "$" in prefix
    return False


def blank_string_literals(expr: str, language: str) -> str:
    """`expr` with the contents of every non-interpolating string literal removed (the quotes stay), so a test
    fixture that holds the text `request.args.get(...)` is not itself a source. An unterminated literal (a truncated
    expression) runs to the end."""
    out: list[str] = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch not in "'\"`":
            out.append(ch)
            i += 1
            continue
        j = i
        while j > 0 and i - j < 2 and (expr[j - 1].isalpha() or expr[j - 1] in "$@"):
            j -= 1
        prefix = expr[j:i]
        quote = expr[i:i + 3] if expr[i:i + 3] in ('"""', "'''") else ch
        k = i + len(quote)
        while k < n and not expr.startswith(quote, k):
            k += 2 if expr[k] == "\\" else 1
        end = min(k + len(quote), n)
        out.append(expr[i:end] if _interpolates(language, ch, prefix) else quote + (quote if k < n else ""))
        i = end
    return "".join(out)


#: Sink pattern ids that only count when an argument contains literal HTML markup (a tag), not any tainted value.
MARKUP_SINKS = frozenset({"sink.xss.response-html"})

# ===========================================================================
# SOURCES — attacker-controlled input
# ===========================================================================
SOURCES: list[Pattern] = [
    Pattern("src.http.flask", "source", "http-parameter",
            r"request\.(args|form|values|json|data|files|cookies|headers|get_json)",
            0.9, ("python",), "flask"),
    # request.host/url/referrer/path are request *metadata*, not just body/
    # query params -- still fully attacker-controlled (the Host header, the
    # request path, the Referer header the client sends), and a real SSRF/
    # open-redirect source: confirmed live against a real launcher that
    # rebuilds an outbound URL from request.host with no allow-list, only
    # caught because a full manual review traced it — the original source
    # taxonomy here missed it entirely. A separate, slightly lower-
    # confidence pattern rather than folding into src.http.flask above,
    # since a header/metadata value is marginally easier to spoof-detect
    # (TRUSTED_HOSTS, reverse-proxy config) than a body/query parameter is.
    Pattern("src.http.flask.metadata", "source", "http-parameter",
            r"request\.(host|url|referrer|path|base_url|host_url|full_path)\b",
            0.8, ("python",), "flask"),
    Pattern("src.http.django", "source", "http-parameter",
            r"request\.(GET|POST|body|COOKIES|META|FILES)", 0.9, ("python",), "django"),
    Pattern("src.http.django.metadata", "source", "http-parameter",
            r"request\.(get_host|path|path_info|build_absolute_uri)\b",
            0.8, ("python",), "django"),
    Pattern("src.http.fastapi", "source", "http-parameter",
            r"\b(Query|Path|Body|Form|Header|Cookie)\(", 0.75, ("python",), "fastapi", "file"),
    Pattern("src.http.express", "source", "http-parameter",
            r"req(uest)?\.(query|params|body|cookies|headers|get)\b",
            0.9, ("javascript", "typescript"), "express"),
    Pattern("src.http.express.metadata", "source", "http-parameter",
            r"req(uest)?\.(hostname|host|originalUrl|path)\b",
            0.8, ("javascript", "typescript"), "express"),
    Pattern("src.http.spring", "source", "http-parameter",
            r"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)",
            0.85, ("java",), "spring"),
    Pattern("src.http.go", "source", "http-parameter",
            r"\br\.(URL\.Query|FormValue|PostFormValue|Header\.Get|Cookie)\b"
            r"|\bc\.(Query|Param|PostForm|FormValue|GetHeader)\b",
            0.85, ("go",)),
    Pattern("src.http.aspnet", "source", "http-parameter",
            r"\[(FromQuery|FromBody|FromRoute|FromForm|FromHeader)\]"
            r"|HttpContext\.Request|Request\.(Query|Form|Headers)",
            0.8, ("csharp",)),
    Pattern("src.http.php", "source", "http-parameter",
            r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b", 0.9, ("php",)),
    Pattern("src.env", "source", "environment",
            r"os\.environ|os\.getenv|process\.env|System\.getenv"
            r"|Environment\.GetEnvironmentVariable|\bgetenv\(", 0.55),
    Pattern("src.cli", "source", "cli-argument",
            r"sys\.argv|process\.argv|os\.Args\b|\bargparse\b"
            r"|flag\.(String|Int|Bool)\(", 0.5),
    Pattern("src.file-upload", "source", "file-upload",
            # `.file` alone matched any attribute of that name (`fn.file`); an upload is the request's: multer's
            # `req.file`/`req.files`, Flask/Tornado `request.files`
            r"\b(req|request)\.files?\b|\bMultipartFile\b|\bFormFile\b", 0.6),
    Pattern("src.deserialized", "source", "deserialized-input",
            r"json\.loads?\(|JSON\.parse\(|yaml\.safe_load\(", 0.35),
    # Lower-trust sources: values the application reads back from its own database or configuration. An attacker controls them only if
    # they can write that row or that file first (a stored profile field later spliced into SQL is second-order injection), so a flow
    # from here is a lead of capped severity (rules.py), never a remote-input finding on its own.
    Pattern("src.stored.db", "source", "stored-data",
            r"\.(fetchone|fetchall|fetchmany|fetchrow|fetchval|scalar_one|scalar_one_or_none)\b|\.objects\.(get|raw)\b"
            r"|\.query\.(get|first|one)\b|\bfind_one\b|\.findOne\b|\.findUnique\b|\.findFirst\b", 0.3),
    Pattern("src.config", "source", "config-value",
            r"\b(config|cfg|parser|conf)\.get(int|boolean|float)?\(|\bConfigParser\b|\btoml\.load\b"
            r"|yaml\.(safe_)?load\(\s*open\b|\bdotenv_values\b", 0.3),
]


# ===========================================================================
# SINKS — dangerous operations
# ===========================================================================
SINKS: list[Pattern] = [
    # Patterns match a `callee_expr` (no arguments), so they must NOT require "(".
    # --- SQL --------------------------------------------------------
    Pattern("sink.sql.cursor", "sink", "sql-execution",
            r"\.execute\w*\b|\.executemany\b|\.executescript\b", 0.9, ("python",)),
    Pattern("sink.sql.py-orm", "sink", "sql-execution",
            r"\.raw\b|\.extra\b|(?<![.\w])text\b", 0.55, ("python",)),
    Pattern("sink.sql.js", "sink", "sql-execution",
            r"\.query\b|\.execute\b|knex\.raw\b|sequelize\.query\b",
            0.75, ("javascript", "typescript")),
    Pattern("sink.sql.java", "sink", "sql-execution",
            r"\bStatement\b|createStatement|\.execute(Query|Update)?\b"
            r"|createQuery\b|prepareStatement\b|\.executeSql\b", 0.7, ("java",)),
    Pattern("sink.sql.go", "sink", "sql-execution",
            r"\bdb\.(Query|QueryRow|Exec)\b|\.Raw\b|\.Exec\b|\.Query\b", 0.8, ("go",)),
    Pattern("sink.sql.cs", "sink", "sql-execution",
            r"\bSqlCommand\b|ExecuteReader|ExecuteNonQuery|FromSqlRaw|\.ExecuteSql",
            0.8, ("csharp",)),
    Pattern("sink.sql.php", "sink", "sql-execution",
            r"mysqli?_query|->query\b|->prepare\b|pg_query", 0.8, ("php",)),
    # --- command / code -----------------------------------------
    Pattern("sink.cmd", "sink", "command-execution",
            r"os\.system|subprocess\.(run|call|Popen|check_output|check_call)"
            r"|os\.popen|commands\.getoutput"
            # `from os import popen, system` -> the call site is a bare name, not
            # `os.`-qualified. The lookbehind keeps `.popen`/`obj.system` out.
            r"|(?<![.\w])popen\s*\(|(?<![.\w])system\s*\(", 0.9, ("python",)),
    Pattern("sink.cmd.js", "sink", "command-execution",
            r"child_process|\.exec(Sync|File)?\b|\.spawn(Sync)?\b"
            r"|(?<![.\w])(exec|execSync|execFile|spawn|spawnSync)\b",   # destructured `const { exec } = require('child_process')`
            0.9, ("javascript", "typescript")),
    Pattern("sink.cmd.java", "sink", "command-execution",
            r"Runtime\.getRuntime|ProcessBuilder|\.exec\b", 0.9, ("java",)),
    Pattern("sink.cmd.go", "sink", "command-execution", r"exec\.Command\b", 0.9, ("go",)),
    Pattern("sink.cmd.cs", "sink", "command-execution", r"Process\.Start|ProcessStartInfo",
            0.85, ("csharp",)),
    Pattern("sink.cmd.php", "sink", "command-execution",
            r"(?<![.\w])(shell_exec|exec|system|passthru|proc_open|popen)\b",
            0.9, ("php",)),
    Pattern("sink.cmd.c", "sink", "command-execution",
            r"(?<![.\w])(system|execl|execlp|execv|execvp|popen)\b",
            0.85, ("c", "cpp")),
    Pattern("sink.eval", "sink", "code-eval",
            r"(?<![.\w])eval\b|(?<![.\w])exec\b|new Function\b|Function\.__globals__",
            0.85),
    # --- path / file ---------------------------------------------
    Pattern("sink.path", "sink", "path-traversal",
            # `Path` is pathlib's class: case-SENSITIVE, or every JS `path.extname(...)` /
            # `path.normalize(...)` (which take a path, they do not open one) becomes a sink
            r"(?<![.\w])open\b|io\.open\b|(?<![.\w])(?-i:Path)\b|os\.path\.join\b"
            r"|(?<![.\w])path\.(join|resolve)\b|\bsendFile\b"
            r"|fs\.(readFile|writeFile|createReadStream|createWriteStream)"
            r"|new File\b|ioutil\.ReadFile|os\.(Open|ReadFile|WriteFile)"
            r"|File\.(ReadAll|WriteAll|Open)|file_get_contents|fopen\b|send_file\b",
            0.5),
    Pattern("sink.file-write", "sink", "file-write",
            # `.write` on an HTTP response, socket, stdio stream or logger is not a file write
            r"(?<!res)(?<!response)(?<!stdout)(?<!stderr)(?<!socket)(?<!ws)(?<!log)(?<!logger)"
            r"\.write\b|writeFile|WriteAll(Text|Bytes)|fwrite\b|file_put_contents", 0.45),
    # --- web -----------------------------------------------------
    Pattern("sink.ssrf", "sink", "ssrf",
            # `requests\.` with no left boundary matched ANY identifier merely ending in
            # "requests" (e.g. a `TemporaryMobileDeviceRequests.delete` model call) — confirmed
            # live on a real repo. Every alternative here now requires a real identifier boundary.
            r"(?<![.\w])requests\.(get|post|put|delete|request|head|patch)\b"
            r"|urllib\.request\.urlopen|(?<![.\w])urlopen\b|(?<![.\w])httpx\.(get|post|Client)"
            r"|(?<![.\w])fetch\b|(?<![.\w])axios\.(get|post|request)"
            r"|(?<![.\w])http\.(Get|Post|NewRequest)|(?<![.\w])(HttpClient|WebClient|URLConnection)"
            r"|(?<![.\w])curl_exec", 0.6),
    Pattern("sink.redirect", "sink", "open-redirect",
            r"(?<![.\w])redirect\b|sendRedirect\b|HttpResponseRedirect\b"
            r"|res\.redirect\b", 0.55),
    Pattern("sink.xss", "sink", "xss",
            r"\.innerHTML\b|dangerouslySetInnerHTML|document\.write\b"
            r"|render_template_string|Html\.Raw|->assign\b", 0.6),
    # HTML written straight to the response. `res.send(obj)` is usually JSON, so taint.py only accepts this sink when the written text
    # itself contains literal markup (see MARKUP_SINKS): a tainted value spliced into `"<div>" + q + "</div>"` is reflected XSS.
    Pattern("sink.xss.response-html", "sink", "xss",
            r"(?<![.\w])(res|response|reply)\.send\b|(?<![.\w])(Markup|mark_safe|HttpResponse|HTMLResponse|make_response)\b",
            0.55),
    Pattern("sink.template", "sink", "template-injection",
            r"render_template_string|(?<![.\w])Template\b|\.from_string\b", 0.5),
    # --- deserialization / crypto -----------------------------
    Pattern("sink.deser", "sink", "insecure-deserialization",
            r"pickle\.loads?\b|(?<!safe_)yaml\.load\b|marshal\.loads?\b"
            r"|ObjectInputStream|readObject\b|BinaryFormatter|unserialize\b", 0.7),
    Pattern("sink.crypto-weak", "sink", "weak-crypto",
            r"hashlib\.(md5|sha1)\b|MessageDigest\.getInstance|createHash", 0.45),
    Pattern("sink.jwt", "sink", "jwt-verification",
            r"jwt\.decode\b|jwt\.verify\b|verify_jwt|JwtBearer|decode_token", 0.5),
]


# ===========================================================================
# SANITIZERS — break the dangerous flow
# ===========================================================================
SANITIZERS: list[Pattern] = [
    Pattern("san.int", "sanitizer", "cast-numeric",
            r"(?<![.\w])(int|float|Number|parseInt|parseFloat|Long\.parseLong"
            r"|Integer\.parseInt|strconv\.Atoi|uuid\.UUID)\(", 0.8),
    Pattern("san.sql-param", "sanitizer", "parameterized-query",
            r"\?|%s|:\w+|\$\d+|@\w+|execute\([^,]+,\s*[\[(]", 0.7),
    # An ORM query-expression builder (SQLAlchemy Core/ORM, Django querysets)
    # binds its operands as parameters: `select(T).where(T.c == x)`,
    # `.filter(T.id.in_(ids))`, `sa.delete(T).where(...)`. Tainted data routed
    # through one of these is parameterised, not spliced into raw SQL. Like
    # `san.sql-param`, this is discarded (see `taint._real_sanitizer`) when the
    # same text also builds a string by f-string/%/+/.format -- e.g.
    # `.where(text(f"c = {x}"))` -- so raw-SQL-in-ORM stays flagged.
    Pattern("san.sql-expr", "sanitizer", "parameterized-query",
            r"(?<![.\w])(select|insert|update|delete)\s*\("
            r"|\.(where|filter|filter_by|in_|values)\s*\(", 0.7, ("python",)),
    Pattern("san.escape", "sanitizer", "escaping",
            r"escape\(|quote\(|shlex\.quote|pipes\.quote|escapeshellarg"
            r"|html\.escape|escapeHtml|htmlspecialchars|sanitize|bleach\.clean",
            0.7),
    Pattern("san.encode", "sanitizer", "encoding",
            r"urlencode|quote_plus|encodeURIComponent|base64\.|hexlify", 0.5),
    Pattern("san.allowlist", "sanitizer", "allowlist",
            r"\bin\s+[A-Z_]{3,}\b|allowlist|whitelist|choices\s*=|Enum\[", 0.5),
    Pattern("san.pathnorm", "sanitizer", "path-normalisation",
            # `os\.path\.basename` (Python) had no JS/Go/etc. equivalent — bare
            # `path.basename(...)`, Node's own stdlib containment idiom, was
            # invisible here, which meant a value run through it still read as an
            # unsanitised flow into a path-traversal sink. Confirmed live: this
            # exact idiom (`path.basename(name).replace(/[^\w.-]/g, "_")` before
            # `path.join`) produced a false positive on a real repo — and needed
            # `\s*` around the dot, not a literal `.`: Prettier-formatted chained
            # calls routinely wrap as `path\n  .basename(...)`, which the source
            # text of the assign's RHS preserves exactly (confirmed live: the
            # literal-dot version still missed this repo's own formatting style).
            r"os\.path\.(abspath|realpath|normpath|basename)|Path\([^)]*\)\.resolve"
            r"|filepath\.Clean|(?<![.\w])path\s*\.\s*(basename|normalize)\b|secure_filename"
            r"|safe[_-]?file[_-]?name|sanitize[_-]?file[_-]?name|sanitize[_-]?path", 0.6),
    Pattern("san.validate", "sanitizer", "schema-validation",
            r"validate\(|is_valid\(|pydantic|marshmallow|joi\.|zod\.|cerberus"
            r"|\.matches\(|re\.fullmatch", 0.55),
]

_ALL = {"source": SOURCES, "sink": SINKS, "sanitizer": SANITIZERS}


class Catalog:
    def __init__(self, extra: list[Pattern] | None = None):
        self._pats: dict[str, list[Pattern]] = {k: list(v) for k, v in _ALL.items()}
        for p in extra or []:
            self._pats.setdefault(p.category, []).append(p)
        self._compiled: dict[tuple[str, str], list[tuple[Pattern, re.Pattern]]] = {}

    def _for(self, category: str, language: str) -> list[tuple[Pattern, re.Pattern]]:
        key = (category, language)
        if key not in self._compiled:
            out = []
            for p in self._pats.get(category, []):
                if p.languages and language not in p.languages:
                    continue
                ignore_case = p.ignore_case if p.ignore_case is not None else category != "source"
                out.append((p, re.compile(p.regex, re.I if ignore_case else 0)))
            self._compiled[key] = out
        return self._compiled[key]

    def _match(self, category: str, expr: str, language: str,
               scope: SourceScope | None = None) -> Pattern | None:
        if not expr:
            return None
        for pat, rx in self._for(category, language):
            m = rx.search(expr)
            if m and (scope is None or pat.framework is None or _in_use(pat, m, scope)):
                return pat
        return None

    def match_source(self, expr: str, language: str, scope: SourceScope | None = None) -> Pattern | None:
        """`scope` (from :func:`source_scopes`) restricts framework-tagged patterns to where the framework is in use;
        without it every pattern applies."""
        return self._match("source", blank_string_literals(expr or "", language), language, scope)

    def match_sink(self, expr: str, language: str) -> Pattern | None:
        return self._match("sink", expr, language)

    def match_sanitizer(self, expr: str, language: str) -> Pattern | None:
        return self._match("sanitizer", expr, language)

    def all(self, category: str) -> list[Pattern]:
        return list(self._pats.get(category, []))


def _in_use(pat: Pattern, m: re.Match, scope: SourceScope) -> bool:
    if pat.framework_scope != "file":
        family = next((f for f in FRAMEWORK_FAMILIES if pat.framework in f), frozenset({pat.framework}))
        return pat.framework in scope.repo or not (scope.repo & family)
    names = scope.file.get(pat.framework)
    if names is None:
        return False
    name = m.group(1) if m.re.groups else ""
    if name in names and name not in scope.other_names:
        return True
    # `import fastapi` then `fastapi.Query(...)`
    roots = {r.rsplit(".", 1)[-1] for r in FRAMEWORK_IMPORTS.get(pat.framework, ())}
    return "" in names and bool(m.re.groups) and any(m.string[:m.start(1)].endswith(r + ".") for r in roots)
