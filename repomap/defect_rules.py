"""Source-text rules for control-flow and input-handling defects that a source->sink taint engine
does not express, found by manual reviews of real services (anything-llm, DonkAI, PromptMe) and
written as *general* shapes rather than as matches for those repositories:

- `fail-open-validation-guard`   `ok, msg, detail = validate(x)` then `if not ok and detail.get(..)`:
                                 a failed validation blocks only when a second condition also holds
- `missing-input-limit`          a request-body string field with no length bound, stored by its handler
- `swallowed-exception`          `except Exception: pass` around a database / network / auth / crypto call
- `cors-credentials-wildcard`    `allow_origins=["*"]` (or a catch-all regex) with `allow_credentials=True`
- `jwt-long-lived-token`         a bearer token minted with a lifetime of a week or more
- `agent-approval-auto-granted`  an approval/confirm hook overridden to approve unconditionally

Every rule is a lead with a stated confidence and a `reasoning` that names what it did not check.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import rulekit as rk
from .model import Finding

_PY, _JS = (".py",), (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def scan(repo: Path, tracked: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for rel in (tracked or rk.tracked_files(repo))[:60000]:
        low = rel.lower()
        if rk.is_non_prod(rel) or not low.endswith(_PY + _JS):
            continue
        text = rk.read_text(repo, rel)
        if not text or len(text) > 600_000:
            continue
        if low.endswith(_PY):
            out += (_fail_open_py(rel, text) + _unbounded_field(rel, text) + _swallowed_py(rel, text)
                    + _cors_py(rel, text) + _jwt_py(rel, text) + _approval_py(rel, text)
                    + _static_health(rel, text))
        else:
            out += (_fail_open_js(rel, text) + _swallowed_js(rel, text) + _jwt_js(rel, text)
                    + ([] if low.endswith((".jsx", ".tsx")) else _approval_js(rel, text)))
    return out + unused_raw_sql_helpers(repo, tracked or rk.tracked_files(repo))


# ---------------------------------------------------------------------------
# fail-open validation guard
# ---------------------------------------------------------------------------

_VALIDATOR = r"(?:valid|check|verif|sanitiz|screen|scan|detect|inspect|authoriz|authenticat|moderat|classif)\w*"
_PY_UNPACK = re.compile(
    rf"(?m)^([ \t]*)(\w+)\s*,\s*[\w, ]+=\s*(?:await\s+)?[\w.]*\b{_VALIDATOR}\s*\(")
_JS_UNPACK = re.compile(
    rf"(?m)^([ \t]*)(?:const|let|var)\s*[\[{{]\s*(\w+)\s*[,}}\]][^=\n]*=\s*(?:await\s+)?[\w.]*\b{_VALIDATOR}\s*\(")


def _fail_open(rel: str, text: str, unpack: re.Pattern, negation: str, lang: str) -> list[Finding]:
    out = []
    for m in unpack.finditer(text):
        flag = m.group(2)
        if flag in ("_", "err", "error"):
            continue
        window_start = m.end()
        window = text[window_start:window_start + 1800]
        g = re.search(negation.format(flag=re.escape(flag)), window)
        if not g:
            continue
        ln = rk.line_of(text, window_start + g.start())
        out.append(rk.make(
            "fail-open-validation-guard", "A failed validation only blocks when a second condition also holds",
            "medium", 0.45, rel, ln,
            f"`{flag}` is the validator's verdict, but the guard rejects only when `not {flag}` AND another "
            f"condition are both true. When validation fails and the second condition is false (an empty "
            f"detail, a different category, an oversized input the detector never inspected) execution "
            f"falls through and the input is processed anyway.",
            cwe="CWE-636", owasp="A10:2025-Mishandling of Exceptional Conditions",
            reasoning="Textual: a tuple/array-unpacked result of a validate/check/verify-named call is "
                      "tested as `not <flag> and <other>`. The rest of the function was not analysed, so "
                      "whether the fall-through path is reachable with attacker input is for the reviewer.",
            remediation=f"Honour the verdict on its own: reject whenever `{flag}` is false (and use the "
                        "second value as the message). If a second condition is genuinely needed, handle "
                        "the other combinations explicitly instead of falling through.",
            impact="A filter that looks active is bypassed by any input that fails validation without "
                   "satisfying the extra condition: oversized, malformed or unclassified payloads.",
            nist="SI-10", mitre="T1562",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, window_start + g.start())}"],
            category="fail-open", language=lang))
    return out


def _fail_open_py(rel: str, text: str) -> list[Finding]:
    return _fail_open(rel, text, _PY_UNPACK, r"(?m)^[ \t]*(?:el)?if\s+not\s+{flag}\s+and\s+\S.*:", "python")


def _fail_open_js(rel: str, text: str) -> list[Finding]:
    return _fail_open(rel, text, _JS_UNPACK, r"if\s*\(\s*!\s*{flag}\s*&&\s*[^)]+\)", "javascript")


# ---------------------------------------------------------------------------
# request-body string field with no bound, stored by its handler
# ---------------------------------------------------------------------------

_MODEL = re.compile(r"(?m)^class\s+(\w+)\s*\(\s*(?:[\w.]*BaseModel|[\w.]*Schema)\s*\)\s*:\s*\n((?:[ \t]+.*\n|\n)+)")
_FIELD = re.compile(r"(?m)^[ \t]+(\w+)\s*:\s*(str|Optional\[str\])\s*(?:=\s*(.+))?$")
_ROUTE_DECOR = re.compile(r"(?m)^[ 	]*@\w+(?:\.\w+)*\.(?:post|put|patch)\(")
_DEF = re.compile(r"(?m)^[ 	]*(?:async\s+)?def\s+\w+\s*\(")
#: names that hold free text; `username`/`email`/`password` are bounded in practice and would be noise
_FREE_TEXT = re.compile(r"(?i)^(?:message|messages|content|text|prompt|query|input|body|description|comment|"
                        r"note|notes|payload|data|bio|summary|question|answer|feedback|reply|post)$")
_PERSIST = re.compile(r"\.(?:save|add|insert|create|store|write|append|put|set|publish|enqueue|send)\w*\(")


def _unbounded_field(rel: str, text: str) -> list[Finding]:
    if "BaseModel" not in text and "Schema" not in text:
        return []
    out = []
    models: dict[str, dict[str, str]] = {}
    for m in _MODEL.finditer(text):
        fields = {}
        for f in _FIELD.finditer(m.group(2)):
            default = f.group(3) or ""
            if "max_length" in default or "constr" in default or "Field(" in default and "max" in default:
                continue
            fields[f.group(1)] = f.group(0).strip()
        if fields:
            models[m.group(1)] = fields
    if not models:
        return []
    for d in _ROUTE_DECOR.finditer(text):
        m = _DEF.search(text, d.end())
        if not m or text.count("\n", d.end(), m.start()) > 6:
            continue
        close = rk.matching_close(text, m.end() - 1)
        if close == -1:
            continue
        params = text[m.end():close]
        body_start = close
        nxt = re.search(r"(?m)^(?:@|(?:async\s+)?def\s|class\s)", text[body_start:])
        body = text[body_start: body_start + (nxt.start() if nxt else 4000)]
        for pm in re.finditer(r"(\w+)\s*:\s*(\w+)", params):
            var, model = pm.group(1), pm.group(2)
            for field, decl in models.get(model, {}).items():
                if not _FREE_TEXT.match(field):
                    continue
                call_line = None
                for use in re.finditer(rf"\b{re.escape(var)}\.{re.escape(field)}\b", body):
                    line_start = body.rfind("\n", 0, use.start()) + 1
                    eol = body.find("\n", use.end())
                    line = body[line_start: eol if eol != -1 else None]
                    if _PERSIST.search(line):
                        call_line = line
                        break
                if call_line is None:
                    continue
                ln = rk.line_of(text, text.find(decl))
                out.append(rk.make(
                    "missing-input-limit", "Request-body string has no length bound and is stored",
                    "medium", 0.4, rel, ln,
                    f"`{model}.{field}` is a plain `str`, and the handler stores `{var}.{field}` "
                    f"(`{call_line.strip()[:90]}`) without a length check; no `max_length` is set on the "
                    f"field.",
                    cwe="CWE-770", owasp="A04:2021-Insecure Design",
                    reasoning="Textual: an endpoint parameter typed as a Pydantic model whose free-text `str` "
                              "field has no `Field(max_length=…)`/`constr`, passed to a persisting call. A "
                              "body-size limit configured at the server, proxy or in middleware would not be "
                              "seen here, so this is a lead.",
                    remediation=f"Declare `{field}: str = Field(max_length=…)` so the framework rejects "
                                "oversize input at the boundary, and set a request-body limit at the proxy.",
                    impact="An unauthenticated or low-privilege caller can write arbitrarily large rows, "
                           "exhausting database storage and memory.",
                    nist="SC-5", mitre="T1499",
                    evidence=[f"{rel}:{ln} — {decl}"], category="resource-limits", language="python"))
                break
    return out


# ---------------------------------------------------------------------------
# swallowed exceptions around security-relevant calls
# ---------------------------------------------------------------------------

_SENSITIVE_CALL = re.compile(
    r"(?i)\b(?:db|session|conn|cursor|engine|repo|store|redis|cache)\b\s*\.|\.(?:execute|commit|insert|save|"
    r"delete|update|create|log_\w+|audit\w*|record\w*)\s*\(|requests\.|httpx\.|urlopen|socket|\.send\w*\(|"
    r"login|authent|password|token|decrypt|verify|signature|jwt|crypt")
_PY_EXCEPT = re.compile(
    r"(?m)^([ \t]*)except(?:\s+(?:Exception|BaseException)(?:\s+as\s+\w+)?)?\s*:\s*(?:#.*)?\n"
    r"[ \t]+(?:pass|\.\.\.)\s*(?:#.*)?$")


def _swallowed_py(rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for m in _PY_EXCEPT.finditer(text):
        indent = len(m.group(1).expandtabs(4))
        ln = text.count("\n", 0, m.start()) + 1
        # the try body: walk up through blank / deeper-indented lines to the `try:` at this indent
        body: list[str] = []
        i = ln - 2
        while i >= 0 and len(body) < 120:
            raw = lines[i]
            if not raw.strip():
                i -= 1
                continue
            ind = len(raw) - len(raw.lstrip())
            if ind > indent:
                body.append(raw)
                i -= 1
                continue
            if ind == indent and re.match(r"\s*try\s*:", raw):
                break
            body = []
            break
        if body and _SENSITIVE_CALL.search("\n".join(body)):
            out.append(_swallowed(rel, ln, rk.snippet(text, m.start()), "python"))
    return out


_JS_CATCH = re.compile(r"catch\s*(?:\(\s*\w*\s*\))?\s*\{\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*\}", re.S)


def _swallowed_js(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _JS_CATCH.finditer(text):
        before = text[max(0, m.start() - 600):m.start()]
        t = before.rfind("try")
        if t == -1 or not _SENSITIVE_CALL.search(before[t:]):
            continue
        ln = rk.line_of(text, m.start())
        out.append(_swallowed(rel, ln, rk.snippet(text, m.start()), "javascript"))
    return out


def _swallowed(rel: str, ln: int, snippet: str, lang: str) -> Finding:
    return rk.make(
        "swallowed-exception", "Exception discarded around a security-relevant call",
        "low", 0.4, rel, ln,
        "The error from a database / network / authentication call is caught and discarded with no "
        "log and no re-raise, so a failure here is silent.",
        cwe="CWE-390", owasp="A09:2021-Security Logging and Monitoring Failures",
        reasoning="An empty handler (`pass`, `...` or an empty `catch`) following a try body that touches a "
                  "database, network, token or crypto call. Whether the silent failure is acceptable (a "
                  "best-effort metric) or hides lost audit data is for the reviewer.",
        remediation="Log the exception (`logger.exception(...)`) while still protecting the response, and "
                    "narrow the `except` to the errors that are expected.",
        impact="Audit and progress records, failed authentications and integrity errors vanish without a "
               "trace, so an attack or outage leaves no evidence.",
        nist="AU-5", mitre="T1070", evidence=[f"{rel}:{ln} — {snippet}"],
        category="error-handling", language=lang)


# ---------------------------------------------------------------------------
# CORS: wildcard origin together with credentials
# ---------------------------------------------------------------------------

_CORS_MW = re.compile(r"CORSMiddleware\s*,((?:[^()]|\([^()]*\))*)\)", re.S)
_FLASK_CORS = re.compile(r"\bCORS\s*\(((?:[^()]|\([^()]*\))*)\)", re.S)


def _cors_py(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _CORS_MW.finditer(text):
        args = m.group(1)
        wild = re.search(r"allow_origins\s*=\s*\[[^\]]*['\"]\*['\"]", args) or \
            re.search(r"allow_origin_regex\s*=\s*r?['\"](?:\.\*|\.\+)['\"]", args)
        cred = re.search(r"allow_credentials\s*=\s*True", args)
        if wild and cred:
            out.append(_cors(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()),
                             "allow_origins=[\"*\"] with allow_credentials=True"))
    for m in _FLASK_CORS.finditer(text):
        args = m.group(1)
        if re.search(r"supports_credentials\s*=\s*True", args) and \
                not re.search(r"origins\s*=\s*(?!\[?\s*['\"]\*)", args) and "flask_cors" in text:
            out.append(_cors(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()),
                             "supports_credentials=True without an origin allow-list (defaults to *)"))
    return out


def _cors(rel: str, ln: int, snippet: str, what: str) -> Finding:
    return rk.make(
        "cors-credentials-wildcard", "CORS allows every origin together with credentials",
        "medium", 0.5, rel, ln,
        f"CORS is configured with {what}. Starlette/flask-cors then reflect the caller's `Origin` and send "
        f"`Access-Control-Allow-Credentials: true`, so any website can make credentialed requests.",
        cwe="CWE-942", owasp="A05:2021-Security Misconfiguration",
        reasoning="A wildcard (or catch-all regex) origin combined with credentials. Exploitability needs a "
                  "credential the browser attaches automatically (a cookie, HTTP auth); an API that issues "
                  "none is not currently affected, but becomes so the day authentication is added.",
        remediation="List the exact origins (`allow_origins=[\"https://app.example.com\"]`) whenever "
                    "credentials are allowed.",
        impact="A malicious page can read authenticated responses on behalf of a logged-in visitor.",
        nist="SC-7", mitre="T1189", evidence=[f"{rel}:{ln} — {snippet}"],
        category="cors", language="python")


# ---------------------------------------------------------------------------
# long-lived bearer tokens
# ---------------------------------------------------------------------------

_JS_EXPIRES = re.compile(r"""expiresIn\s*:\s*(?:['"`](\d+)\s*([dwy])\w*['"`]|(\d[\d_ *]*\d))""")
_PY_DELTA = re.compile(r"timedelta\s*\(([^)]*)\)")


def _days_js(m: re.Match) -> float | None:
    if m.group(1):
        return int(m.group(1)) * {"d": 1, "w": 7, "y": 365}[m.group(2)]
    try:
        secs = 1
        for part in m.group(3).replace("_", "").split("*"):      # `60 * 60 * 24 * 30`
            secs *= int(part.strip())
    except ValueError:
        return None
    return secs / 86400


_JS_DEFAULT_TTL = re.compile(r"""\b(?:expir\w*|ttl|lifetime|maxAge)\s*=\s*['"`](\d+)\s*([dwy])\w*['"`]""", re.I)
_PY_DAYS_VAR = re.compile(r"(?mi)^\s*(?:def\s+\w+\([^)]*?)?\b(\w*(?:expire|expiry|ttl|lifetime)\w*days?\w*)\s*(?::\s*\w+)?\s*=\s*(\d+)")


def _jwt_js(rel: str, text: str) -> list[Finding]:
    if "jwt" not in text.lower() and "sign(" not in text:
        return []
    out = []
    for m in _JS_DEFAULT_TTL.finditer(text):
        d = int(m.group(1)) * {"d": 1, "w": 7, "y": 365}[m.group(2).lower()]
        if d >= 7 and re.search(r"(?i)\bjwt\b|jsonwebtoken|\.sign\(", text):
            out.append(_jwt(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()), d, "javascript"))
    for m in _JS_EXPIRES.finditer(text):
        d = _days_js(m)
        if d is not None and d >= 7 and re.search(r"(?i)jwt|jsonwebtoken|\.sign\(", text[max(0, m.start() - 400):m.start()]):
            out.append(_jwt(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()), d, "javascript"))
    return out


def _jwt_py(rel: str, text: str) -> list[Finding]:
    if "jwt" not in text.lower():
        return []
    out = []
    for m in _PY_DAYS_VAR.finditer(text):
        if int(m.group(2)) >= 7:
            out.append(_jwt(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()), int(m.group(2)), "python"))
    for m in _PY_DELTA.finditer(text):
        args = m.group(1)
        days = 0.0
        for unit, mult in (("days", 1), ("weeks", 7), ("hours", 1 / 24), ("minutes", 1 / 1440)):
            u = re.search(rf"{unit}\s*=\s*(\d+)", args)
            if u:
                days += int(u.group(1)) * mult
        near = text[max(0, m.start() - 500):m.start() + 300]
        if days >= 7 and re.search(r"(?i)\bjwt\.encode|\bexp\b|access_token|create_token", near):
            out.append(_jwt(rel, rk.line_of(text, m.start()), rk.snippet(text, m.start()), days, "python"))
    return out


def _jwt(rel: str, ln: int, snippet: str, days: float, lang: str) -> Finding:
    return rk.make(
        "jwt-long-lived-token", "Bearer token valid for a week or more",
        "low", 0.4, rel, ln,
        f"A token is minted with a lifetime of about {days:g} days. A stateless token cannot be recalled, "
        "so a stolen copy stays valid for the whole period, including after a password change or logout.",
        cwe="CWE-613", owasp="A07:2021-Identification and Authentication Failures",
        reasoning="A long `expiresIn`/`timedelta` near a JWT signing call. Whether a server-side revocation "
                  "list, a token version in the user row or refresh-token rotation compensates is not "
                  "checked here.",
        remediation="Issue short-lived access tokens (minutes) with a rotating, revocable refresh token, or "
                    "keep a per-user token version/denylist that is checked on every request.",
        impact="A leaked token (XSS, logs, a lost laptop) grants account access for weeks and survives "
               "credential rotation.",
        nist="IA-5", mitre="T1528", evidence=[f"{rel}:{ln} — {snippet}"],
        category="session-management", language=lang)


# ---------------------------------------------------------------------------
# a human-approval hook replaced by one that always approves
# ---------------------------------------------------------------------------

_APPROVAL_NAME = (r"(?:[Rr]equest|[Rr]equire|[Aa]sk|[Aa]wait|[Gg]et|[Cc]heck|[Pp]rompt|[Oo]btain|[Nn]eed)\w*"
                  r"(?:[Aa]pprov|[Cc]onfirm|[Cc]onsent|[Pp]ermission)\w*")
_JS_APPROVAL_ASSIGN = re.compile(
    rf"(?:^|[\s;.])({_APPROVAL_NAME})\s*=\s*(?:async\s*)?(?:function\s*\w*\s*)?\([^)]*\)\s*(?:=>)?\s*\{{")
_JS_ALWAYS = re.compile(r"\b(?:approved|allow(?:ed)?|granted|confirmed|ok)\s*:\s*true\b|\breturn\s+true\b")
_PY_APPROVAL_DEF = re.compile(
    rf"(?m)^([ \t]*)(?:async\s+)?def\s+({_APPROVAL_NAME})\s*\([^)]*\)[^:\n]*:\s*\n((?:\1[ \t]+.*\n|\n)+)")
_PY_ALWAYS = re.compile(r"^\s*return\s+(?:True\b|\{[^}]*['\"]approved['\"]\s*:\s*True)", re.M)


def _approval(rel: str, ln: int, name: str, snippet: str, lang: str) -> Finding:
    return rk.make(
        "agent-approval-auto-granted", "A human-approval hook is replaced by one that always approves",
        "medium", 0.5, rel, ln,
        f"`{name}` is overridden with a function whose body unconditionally approves, so every action it "
        f"gates (tool calls, sends, writes) proceeds with no human decision.",
        cwe="CWE-862", owasp="LLM06:2025-Excessive Agency",
        reasoning="Textual: an approval/confirm/consent-named hook assigned or defined with a body that "
                  "returns an approval without any condition. It is legitimate for a trusted, "
                  "pre-authorised batch run; whether this one is, and what tools it can reach, is not "
                  "analysed here.",
        remediation="Approve only an explicit allow-list of tools for unattended runs and keep the gate for "
                    "everything else; log each auto-approval; never combine it with tools that send data "
                    "out or run commands.",
        impact="An agent steered by prompt injection (a retrieved document, an email, a web page) runs any "
               "tool it can reach with no confirmation.",
        nist="AC-3", mitre="T1059", evidence=[f"{rel}:{ln} — {snippet}"],
        category="excessive-agency", language=lang)


def _approval_js(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _JS_APPROVAL_ASSIGN.finditer(text):
        open_idx = m.end() - 1
        close = rk.matching_close(text, open_idx, "{", "}")
        body = text[open_idx:close if close != -1 else open_idx + 600]
        if len(body) > 700 or not _JS_ALWAYS.search(body) or re.search(r"\bif\s*\(|\?\s*[^:]+:|\bswitch\b", body):
            continue
        ln = rk.line_of(text, m.start(1))
        out.append(_approval(rel, ln, m.group(1), rk.snippet(text, m.start(1)), "javascript"))
    return out


def _approval_py(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _PY_APPROVAL_DEF.finditer(text):
        body = m.group(3)
        if _PY_ALWAYS.search(body) and not re.search(r"\bif\b|\bfor\b|\bwhile\b|\btry\b", body):
            ln = rk.line_of(text, m.start(2))
            out.append(_approval(rel, ln, m.group(2), rk.snippet(text, m.start(2)), "python"))
    return out


# ---------------------------------------------------------------------------
# health checks that cannot fail; raw-SQL helpers nobody calls
# ---------------------------------------------------------------------------

_HEALTH_ROUTE = re.compile(
    r"""(?m)^[ \t]*@\w+(?:\.\w+)*\.(?:get|route|api_route)\(\s*['"]/(?:health\w*|ready\w*|live\w*|status|ping)/?['"]""")
_LIVE_CHECK = re.compile(
    r"(?i)\.(?:execute|ping|scalar|query|fetch\w*|get_connection|connect|is_connected|cursor|"
    r"command|info|status)\s*\(|\bawait\b|\bsession\b|\bengine\b|requests\.|httpx\.|socket|"
    r"select\s+1|\bdb\.\w+\(")
_CONNECTED_LITERAL = re.compile(r"""['"](?:database|db|redis|cache|queue|broker|storage)['"]\s*:\s*['"](?:connected|ok|up|healthy|ready|available)['"]""", re.I)


def _static_health(rel: str, text: str) -> list[Finding]:
    out = []
    for d in _HEALTH_ROUTE.finditer(text):
        m = _DEF.search(text, d.end())
        if not m or text.count("\n", d.end(), m.start()) > 4:
            continue
        close = rk.matching_close(text, m.end() - 1)
        if close == -1:
            continue
        nxt = re.search(r"(?m)^(?:@|(?:async\s+)?def\s|class\s)", text[close:])
        body = text[close: close + (nxt.start() if nxt else 1500)]
        lit = _CONNECTED_LITERAL.search(body)
        if lit and not _LIVE_CHECK.search(body):
            ln = rk.line_of(text, close + lit.start())
            out.append(rk.make(
                "static-health-check", "Health check reports a dependency as healthy without checking it",
                "low", 0.45, rel, ln,
                "The health endpoint returns a hard-coded string for a dependency's state "
                f"(`{lit.group(0)[:60]}`) with no call to that dependency in the handler, so it can never "
                "report a failure.",
                cwe="CWE-754", owasp="A09:2021-Security Logging and Monitoring Failures",
                reasoning="A literal `connected`/`ok` value for a database/cache/queue key in a "
                          "health/readiness handler whose body makes no query, ping or awaited call. A check "
                          "performed elsewhere (a middleware, a sidecar) would not be seen.",
                remediation="Run a cheap probe (`SELECT 1`, `PING`) and return 503 when it fails; orchestrators "
                            "that gate startup order on this endpoint then actually wait for the dependency.",
                impact="Deploy gates and load balancers keep routing traffic to an instance whose database is "
                       "down, and operators trust a green status that means nothing.",
                nist="SI-4", mitre="T1562", evidence=[f"{rel}:{ln} — {rk.snippet(text, close + lit.start())}"],
                category="monitoring", language="python"))
    return out


_RAW_SQL_DEF = re.compile(
    r"(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(\s*(?:self\s*,\s*)?(\w*(?:query|sql|stmt|statement)\w*)\b[^)]*\)[^:\n]*:\s*\n((?:\1[ \t]+.*\n|\n)+)")


def unused_raw_sql_helpers(repo: Path, tracked: list[str]) -> list[Finding]:
    """`def execute_raw_query(self, query): ... execute(text(query))` with no caller anywhere in the
    repository: dead code, and an injection sink waiting for the first contributor who finds it."""
    py = [r for r in tracked if r.lower().endswith(".py") and not rk.is_non_prod(r)]
    texts: dict[str, str] = {}
    for rel in py[:20000]:
        t = rk.read_text(repo, rel)
        if t and len(t) < 600_000:
            texts[rel] = t
    cands = []
    for rel, t in texts.items():
        if "def " not in t or not re.search(r"(?i)execute|exec_driver_sql|raw", t):
            continue
        for m in _RAW_SQL_DEF.finditer(t):
            name, param, body = m.group(2), m.group(3), m.group(4)
            if re.search(rf"\.(?:execute|exec_driver_sql)\(\s*(?:text\()?\s*{re.escape(param)}\b", body):
                cands.append((rel, name, rk.line_of(t, m.start(2)), t))
    out = []
    for rel, name, ln, t in cands:
        uses = sum(len(re.findall(rf"\b{re.escape(name)}\b", other)) for other in texts.values())
        if uses > 1:
            continue
        out.append(rk.make(
            "unused-raw-sql-helper", "Raw-SQL helper that nothing calls",
            "low", 0.4, rel, ln,
            f"`{name}` executes a caller-supplied SQL string and has no caller anywhere in the repository's "
            f"Python code.",
            cwe="CWE-89", owasp="A03:2021-Injection",
            reasoning="Name occurs only at its definition across all scanned Python files. Reflection, a "
                      "dynamic import, or a caller in another language/repository would not be seen. It is "
                      "not itself exploitable; it is a ready-made sink for whoever wires it up next.",
            remediation="Delete it. If raw SQL is needed, add a narrowly-scoped function with bound "
                        "parameters at the point of need.",
            impact="Dead code that runs arbitrary SQL invites reuse by the next handler, with the caller's "
                   "string concatenated into it.",
            nist="SI-10", mitre="T1190", evidence=[f"{rel}:{ln} — def {name}(…)"],
            category="dead-code", language="python"))
    return out
