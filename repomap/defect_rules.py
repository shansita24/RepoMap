"""Source-text rules for defects a source->sink taint engine does not express:

- `swallowed-exception`          `except Exception: pass` around a database / network / auth / crypto call
- `cors-credentials-wildcard`    `allow_origins=["*"]` (or a catch-all regex) with `allow_credentials=True`
- `jwt-long-lived-token`         a bearer token minted with a lifetime of a week or more

Every rule is a lead with a stated confidence and a `reasoning` that names what it did not check.
Rules that matched only the shape of one reviewed repository (a fail-open validation guard, an
always-approving hook, a hard-coded "connected" health check, an unused raw-SQL helper, an unbounded
Pydantic field) were removed rather than kept: they never fired anywhere else, so their precision was
unmeasurable and the benchmark score they bought was a fit, not evidence.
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
            out += _swallowed_py(rel, text) + _cors_py(rel, text) + _jwt_py(rel, text)
        else:
            out += _swallowed_js(rel, text) + _jwt_js(rel, text)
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


_JS_CATCH = re.compile(r"catch\s*(?:\(\s*\w*\s*\))?\s*\{")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _swallowed_js(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _JS_CATCH.finditer(text):
        close = rk.matching_close(text, m.end() - 1, "{", "}")
        # an empty body once comments are removed (a linear check: no regex over the body's structure)
        if close == -1 or close - m.end() > 400 or _COMMENT.sub("", text[m.end():close]).strip():
            continue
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
