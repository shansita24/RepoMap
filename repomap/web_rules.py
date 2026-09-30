"""Source-text rules for Node/JS/TS web services: unsafe defaults and missing
controls that a manual review reports and a source->sink taint engine cannot,
because the defect is a setting, a call's *absence*, or a framework semantic —
not a value flowing anywhere.

Every rule here is a **lead with a stated confidence**, not a proof:

- `node-bind-all-interfaces`     `.listen(port, "0.0.0.0")`
- `cors-permissive`              `cors({ origin: true })`, `Allow-Origin: *`
- `express-text-body-csrf`       `bodyParser.text()` with no `type` (CORS-simple)
- `port-forward-all-interfaces`  QEMU `hostfwd=tcp::PORT` (empty host address)
- `key-file-written-world-readable`  `writeFileSync(<key/env path>, …)` with no `mode`
- `prisma-undefined-predicate`   `where: { user_id: user?.id }` — Prisma drops `undefined`
- `prisma-unscoped-mutation`     `updateMany/deleteMany({ where: param })` with `param = {}`
- `multer-original-filename`     disk storage keyed on the client's `originalname`
- `vite-define-process-env`      `define: { "process.env": process.env }`
- `html-parse-mode-unescaped`    Telegram-style `parse_mode: "HTML"` with raw interpolation
- `service-without-authentication`, `missing-rate-limiting`,
  `missing-security-headers`    per-service absence rules (see `service_level`)
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from . import rulekit as rk
from .model import Finding

_JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_MAX_FILES = 6000


def scan(repo: Path, tracked: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for rel in (tracked or rk.tracked_files(repo))[:60000]:
        if not rel.lower().endswith(_JS_EXT) or rk.is_non_prod(rel):
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        for rule in _FILE_RULES:
            out.extend(rule(rel, text))
        if len(out) > _MAX_FILES:
            break
    return out


# ---------------------------------------------------------------------------
# listeners, CORS, body parsing
# ---------------------------------------------------------------------------

_LISTEN_ALL = re.compile(r"""\.listen\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)""")
_ALL_IFACES = re.compile(r"""["']0\.0\.0\.0["']""")


def _bind_all(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _LISTEN_ALL.finditer(text):
        if _ALL_IFACES.search(m.group(1)):
            out.append(rk.make(
                "node-bind-all-interfaces", "Server bound to all network interfaces",
                "medium", 0.55, rel, rk.line_of(text, m.start()),
                "`.listen(..., \"0.0.0.0\")` accepts connections on every interface, "
                "not just loopback.",
                cwe="CWE-1327", owasp="A05:2021-Security Misconfiguration",
                reasoning="Literal `0.0.0.0` host argument to a `.listen()` call. Whether "
                          "that is a defect depends on what authenticates the callers — "
                          "see the service-without-authentication rule for that half.",
                remediation="Bind 127.0.0.1 by default and make 0.0.0.0 an explicit, "
                            "documented opt-in (environment variable), or put the service "
                            "behind an authenticating proxy.",
                impact="Every route this process serves becomes reachable from the local "
                       "network, or the internet on a permissive host.",
                nist="SC-7", mitre="T1190", evidence=[f"{rel}:{rk.line_of(text, m.start())} — "
                                                      f"{rk.snippet(text, m.start())}"],
                category="network-exposure", language="javascript"))
    return out


_CORS_ANY = re.compile(
    r"""cors\s*\(\s*\{[^}]*\borigin\s*:\s*(?:true|["']\*["'])""")
_CORS_HEADER_STAR = re.compile(
    r"""["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']""")


def _cors(rel: str, text: str) -> list[Finding]:
    out = []
    # A reflected origin (`origin: true`) also works with credentials; a bare `*` header
    # cannot carry cookies, so on token-authenticated routes (often SSE streams) it is minor.
    for rx, what, sev, conf in (
            (_CORS_ANY, "`cors({ origin: true })` reflects any caller's Origin", "medium", 0.6),
            (_CORS_HEADER_STAR, "`Access-Control-Allow-Origin: *` allows every origin", "low", 0.4)):
        for m in rx.finditer(text):
            ln = rk.line_of(text, m.start())
            out.append(rk.make(
                "cors-permissive", "Permissive cross-origin policy", sev, conf, rel, ln,
                f"{what}, so any web page the user visits can call this API from their browser.",
                cwe="CWE-942", owasp="A05:2021-Security Misconfiguration",
                reasoning="A wildcard/reflected CORS origin removes the same-origin barrier. "
                          "It matters most when the API is unauthenticated or uses ambient "
                          "credentials; it is weaker when every route needs a bearer token "
                          "the attacker page cannot read.",
                remediation="Allow an explicit list of origins, and never combine a "
                            "reflected origin with credentialed requests.",
                impact="A malicious page can drive the API cross-origin, and read responses "
                       "when `origin: true` is combined with credentials.",
                nist="AC-4", mitre="T1189",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
                category="cors", language="javascript"))
    return out


_TEXT_PARSER = re.compile(r"""\b(?:bodyParser|express)\.text\s*\(""")


def _text_parser(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _TEXT_PARSER.finditer(text):
        close = rk.matching_close(text, m.end() - 1)
        args = text[m.end(): close if close != -1 else m.end() + 200]
        if re.search(r"\btype\s*:", args):
            continue
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "express-text-body-csrf", "text/plain bodies parsed globally", "medium", 0.5,
            rel, ln,
            "`bodyParser.text()` with no `type` claims `text/plain`, which a cross-origin "
            "form or `fetch` can send WITHOUT a CORS preflight — so if handlers "
            "`JSON.parse` string bodies, every state-changing route is CSRF-able.",
            cwe="CWE-352", owasp="A01:2021-Broken Access Control",
            reasoning="Whether it is exploitable depends on the handlers parsing the text "
                      "body as JSON and on the absence of an Origin / CSRF check; this "
                      "rule sees only the parser registration.",
            remediation="Give `text()` an explicit `type` that excludes text/plain, or stop "
                        "JSON-parsing string bodies; add an Origin/Sec-Fetch-Site check on "
                        "state-changing routes.",
            impact="Drive-by administration of the API from any page a user visits.",
            nist="SC-23", mitre="T1185",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="csrf", language="javascript"))
    return out


_HOSTFWD = re.compile(r"""hostfwd=(?:tcp|udp)::""")


def _port_forward(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _HOSTFWD.finditer(text):
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "port-forward-all-interfaces", "VM port forward bound to all host interfaces",
            "high", 0.7, rel, ln,
            "A QEMU `hostfwd=tcp::PORT-…` with an EMPTY host address binds the forward on "
            "0.0.0.0, exposing the guest service to the whole network.",
            cwe="CWE-1327", owasp="A05:2021-Security Misconfiguration",
            reasoning="The host-address field between the two colons is empty; QEMU treats "
                      "that as all interfaces.",
            remediation="Write `hostfwd=tcp:127.0.0.1:PORT-:GUESTPORT` so the forward is "
                        "loopback-only.",
            impact="Anything listening in the guest (an unauthenticated control plane, "
                   "SSH) is reachable from every host on the network.",
            nist="SC-7", mitre="T1190",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="network-exposure", language="typescript"))
    return out


# ---------------------------------------------------------------------------
# files, secrets, storage
# ---------------------------------------------------------------------------

_WRITE_FILE = re.compile(r"""\b(?:fs\.)?(?:promises\.)?writeFile(?:Sync)?\s*\(""")
_KEYISH = re.compile(
    r"(?i)priv|secret|\bkey\b|key(?:name|file|path|loc)|\.pem\b|\.key\b|\benv(?:path|file)?\b|"
    r"\.env\b|token|credential|passw")


def _key_write_no_mode(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _WRITE_FILE.finditer(text):
        close = rk.matching_close(text, m.end() - 1)
        if close == -1:
            continue
        args = text[m.end(): close]
        first_end = _first_arg_end(args)
        first = args[:first_end]
        rest = args[first_end:]
        if not _KEYISH.search(first) or re.search(r"\bmode\b|0o?[0-7]{3}", rest):
            continue
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "key-file-written-world-readable", "Key or env file written with default permissions",
            "medium", 0.55, rel, ln,
            "A file whose name says key/secret/token/.env is written with no `mode`, so it "
            "gets the process umask default (typically 0644 — readable by every local user).",
            cwe="CWE-732", owasp="A05:2021-Security Misconfiguration",
            reasoning="`writeFile(Sync)` called with a credential-shaped path and no `mode` "
                      "option. Matched on the path expression's identifiers, so a benign "
                      "file with a key-like variable name is a possible false positive.",
            remediation="Pass `{ mode: 0o600 }` (and create the directory with 0o700) for "
                        "private keys, env files and token stores.",
            impact="Any local user or co-tenant process can read the key/credentials and "
                   "impersonate the service.",
            nist="AC-3", mitre="T1552",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="file-permissions", language="javascript"))
    return out


def _first_arg_end(args: str) -> int:
    depth = 0
    quote: str | None = None
    for i, ch in enumerate(args):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return i
    return len(args)


_DISK_STORAGE = re.compile(r"""\bdiskStorage\s*\(""")
_UNIQUE = re.compile(r"(?i)uuid|\bv4\b|randomUUID|randomBytes|Date\.now|nanoid|cuid|hrtime")


def _multer_name(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _DISK_STORAGE.finditer(text):
        close = rk.matching_close(text, m.end() - 1)
        block = text[m.end(): close if close != -1 else m.end() + 1500]
        fm = re.search(r"\bfilename\s*[:(]", block)
        if not fm:
            continue
        fn = block[fm.start():]
        if "originalname" not in fn or _UNIQUE.search(fn):
            continue
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "multer-original-filename", "Uploads stored under the client-supplied filename",
            "medium", 0.5, rel, ln,
            "multer `diskStorage` names the file after `originalname` with no unique "
            "component, into a directory shared by every uploader.",
            cwe="CWE-362", owasp="A01:2021-Broken Access Control",
            reasoning="Two uploads with the same name write the same path, so a later "
                      "upload can replace an earlier user's file before it is processed "
                      "(a race), and nothing separates users' files.",
            remediation="Prefix the stored name with a per-request UUID or the user id "
                        "(`${uuid()}-${sanitized}`), as avatar/pfp storage usually already does.",
            impact="Cross-user file substitution in a shared upload/ingest directory.",
            nist="SI-10", mitre="T1565",
            evidence=[f"{rel}:{ln} — diskStorage filename uses originalname, no unique suffix"],
            category="file-upload", language="javascript"))
    return out


_VITE_DEFINE = re.compile(
    r"""\bdefine\s*:\s*\{[^}]*["']process\.env["']\s*:\s*process\.env\b""")


def _vite_define(rel: str, text: str) -> list[Finding]:
    if not rel.lower().rsplit("/", 1)[-1].startswith("vite.config"):
        return []
    out = []
    for m in _VITE_DEFINE.finditer(text):
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "vite-define-process-env", "Whole build environment inlined into the client bundle",
            "medium", 0.6, rel, ln,
            "`define: { \"process.env\": process.env }` is a textual substitution: any "
            "`process.env.*` reference in app or dependency code is replaced with the "
            "BUILD MACHINE's value, bypassing Vite's own VITE_-prefix guard.",
            cwe="CWE-540", owasp="A02:2021-Cryptographic Failures",
            reasoning="Exploitability needs a bundled dependency to actually reference "
                      "`process.env`, and a build environment holding secrets.",
            remediation="Replace with explicit `define` entries for the few variables the "
                        "client needs.",
            impact="Server secrets present in the build environment ship to every browser.",
            nist="SC-28", mitre="T1552",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="secret-exposure", language="javascript"))
    return out


# ---------------------------------------------------------------------------
# Prisma semantics
# ---------------------------------------------------------------------------

_WHERE_BLOCK = re.compile(r"""\bwhere\s*:\s*\{""")
_OPT_CHAIN_PROP = re.compile(
    r"""(?<![\w$])(\w+)\s*:\s*([A-Za-z_$][\w$]*)\?\.[\w$.]+\s*(?=[,}\n])(?!\s*\?\?)""")


def _prisma_predicate(rel: str, text: str) -> list[Finding]:
    if "prisma" not in text.lower():
        return []
    out = []
    for m in _WHERE_BLOCK.finditer(text):
        close = rk.matching_close(text, m.end() - 1, "{", "}")
        if close == -1:
            continue
        block = text[m.end(): close] + "\n"    # so the last property still sees a terminator
        for pm in _OPT_CHAIN_PROP.finditer(block):
            tail = block[pm.end(): pm.end() + 6]
            if tail.lstrip().startswith("??"):
                continue
            ln = rk.line_of(text, m.end() + pm.start())
            out.append(rk.make(
                "prisma-undefined-predicate", "Tenant scoping predicate can silently disappear",
                "medium", 0.6, rel, ln,
                f"`{pm.group(1)}: {pm.group(2)}?.…` inside a Prisma `where`: when "
                f"`{pm.group(2)}` is null/undefined this evaluates to `undefined`, and "
                "Prisma REMOVES an undefined predicate from the query instead of matching "
                "NULL — so the filter vanishes and the query matches every row.",
                cwe="CWE-639", owasp="A01:2021-Broken Access Control",
                reasoning="Optional-chained value used directly as a Prisma filter with no "
                          "`?? null` fallback. Safe only while the caller guarantees the "
                          "object is non-null, which is invisible at this call site.",
                remediation="Use `user?.id ?? null` (match NULL explicitly) or spread the "
                            "predicate conditionally (`...(user ? { user_id: user.id } : {})`); "
                            "centralise it in one `scopeToUser()` helper.",
                impact="A null user turns a scoped read/update/delete into an unscoped one — "
                       "cross-tenant disclosure or destruction.",
                nist="AC-3", mitre="T1078",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.end() + pm.start())}"],
                category="tenancy", language="javascript"))
    return out


_DEFAULT_EMPTY = re.compile(r"""(?<![\w$.])(\w+)\s*=\s*\{\s*\}""")
_MUTATE_WHERE = re.compile(
    r"""prisma\.\w+\.(updateMany|deleteMany)\s*\(\s*\{\s*where\s*:\s*(\w+)\b""")


def _prisma_unscoped_mutation(rel: str, text: str) -> list[Finding]:
    if "prisma" not in text.lower():
        return []
    defaults = {m.group(1) for m in _DEFAULT_EMPTY.finditer(text)}
    out = []
    for m in _MUTATE_WHERE.finditer(text):
        op, var = m.group(1), m.group(2)
        if var not in defaults:
            continue
        ln = rk.line_of(text, m.start())
        # `delete(clause = {})` is a per-model idiom (dozens per repo) whose callers
        # normally pass a key; an updateMany that silently rewrites rows is the sharper lead.
        out.append(rk.make(
            "prisma-unscoped-mutation", "Bulk mutation whose filter is a caller-supplied object",
            "medium" if op == "updateMany" else "low", 0.55 if op == "updateMany" else 0.4,
            rel, ln,
            f"`{op}({{ where: {var} }})` where `{var}` "
            "defaults to `{}` — an empty object is a valid Prisma filter that matches "
            "EVERY row, and a guard like `if (!clause) return` does not catch it.",
            cwe="CWE-863", owasp="A01:2021-Broken Access Control",
            reasoning="The filter is built by callers, so one caller that drops a "
                      "predicate (see prisma-undefined-predicate) turns this into a "
                      "table-wide update or delete.",
            remediation="Require a non-empty filter (e.g. assert a workspace/user key is "
                        "present) inside the function, not at each caller.",
            impact="One missing predicate at any call site destroys or alters every "
                   "tenant's rows.",
            nist="AC-3", mitre="T1485",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="tenancy", language="javascript"))
    return out


# ---------------------------------------------------------------------------
# HTML-mode messaging
# ---------------------------------------------------------------------------

_PARSE_HTML = re.compile(r"""parse_mode\s*:\s*["']HTML["']""", re.I)
_TAG_INTERP = re.compile(r"""<(?:b|i|code|pre|a)\b[^>]*>\s*\$\{""")
_ESCAPER = re.compile(r"(?i)escape\s*html|escapeHTML|he\.encode|sanitize|htmlspecialchars")


def _html_parse_mode(rel: str, text: str) -> list[Finding]:
    if not _PARSE_HTML.search(text):
        return []
    out = []
    for m in _TAG_INTERP.finditer(text):
        window = text[max(0, m.start() - 1500): m.end() + 800]
        if _ESCAPER.search(window):
            continue
        ln = rk.line_of(text, m.start())
        expr = text[m.end(): m.end() + 60].split("}", 1)[0]
        # a serialised payload / free text is the lead; a bare identifier (a tool or
        # skill name) is usually a constant-ish label, so it goes to observations
        strong = "JSON.stringify" in expr or "." in expr or "(" in expr
        out.append(rk.make(
            "html-parse-mode-unescaped", "Untrusted text interpolated into an HTML-mode message",
            "medium" if strong else "low", 0.45 if strong else 0.3, rel, ln,
            "A message sent with `parse_mode: \"HTML\"` interpolates a value into markup "
            "with no HTML escaping nearby. `JSON.stringify` does not escape `<`, `>` or `&`.",
            cwe="CWE-79", owasp="A03:2021-Injection",
            reasoning="Whoever controls the interpolated value (a model-generated tool "
                      "payload, a username) can close the tag and forge the rest of the "
                      "message — including a consent/approval prompt.",
            remediation="Escape `& < >` in every interpolated value (the repo's own "
                        "escapeHTML helper, if any) or send without `parse_mode`.",
            impact="The text a human reads to approve an action need not match the action.",
            nist="SI-10", mitre="T1204",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="output-encoding", language="javascript"))
    return out


# ---------------------------------------------------------------------------
# An opt-in security check whose *absence* is permissive
# ---------------------------------------------------------------------------

# "a control whose 'unset' state is permissive rather than restrictive" is a
# named, recurring pattern in manual security reviews of this shape (an
# unset AUTH_TOKEN means no auth; an unset embed allow-list means allow-any-
# origin) — this catches the specific syntactic tell: `"FLAG" in process.env`
# as a POSITIVE (non-negated) guard on a deny/abort action. If the flag is
# unset, the whole condition is false, the deny never runs — the hardening
# is opt-in. The negated form (`if (!("FLAG" in process.env)) return ...`)
# is deliberately NOT matched: its polarity depends on what the branch does
# (an early `return next()` past a protective middleware IS this same bug;
# an early deny when a feature is disabled is correct, safe code — telling
# those apart needs understanding the return value's meaning, not just its
# shape, so guessing would flag as much safe code as unsafe).
_OPT_IN_ENV_CHECK = re.compile(r'"([A-Z][A-Z0-9_]*)"\s+in\s+process\.env')
_SECURITY_SHAPED_VAR = re.compile(
    r"(?i)ALLOWLIST|ALLOW_LIST|PROTECTION|REQUIRE|\bSSO\b|APPROV|VERIF|VALIDAT|"
    r"SECURITY|PERMISSION|RESTRICT|\bAUTH\b|\bACL\b")
_DENY_ACTION = re.compile(
    r"(?i)\.status\(\s*40[13]\b|throw\s+new\s+\w*Error|\.sendStatus\(\s*40[13]\b|"
    r"\bunauthorized\b|\bforbidden\b|access\s*denied")


def _opt_in_security_check(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _OPT_IN_ENV_CHECK.finditer(text):
        var = m.group(1)
        if not _SECURITY_SHAPED_VAR.search(var):
            continue
        # skip a negated form: `!(...)` or `!("X" in process.env)` immediately before
        before = text[max(0, m.start() - 3): m.start()]
        if "!" in before:
            continue
        brace = text.find("{", m.end())
        if brace == -1 or brace - m.end() > 200:
            continue
        close = rk.matching_close(text, brace, "{", "}")
        if close == -1:
            continue
        body = text[brace: close]
        if not _DENY_ACTION.search(body):
            continue
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "opt-in-security-check-fails-open",
            "A security control only applies when an optional env var is set",
            "high", 0.5, rel, ln,
            f"The check that denies the request only runs when `{var}` is set in the "
            f"environment — an operator who never sets it gets no enforcement at all, "
            f"silently. The variable's own name says it is meant to harden something.",
            cwe="CWE-1188", owasp="A05:2021-Security Misconfiguration",
            reasoning="`\"X\" in process.env` as a positive condition guarding a deny/abort "
                      "action means the deny is opt-in: unset the variable (the default on "
                      "any fresh install) and the branch that denies never executes. Matched "
                      "on the variable's own name containing a hardening-shaped word "
                      "(allowlist/require/sso/approv/verify/auth/…) to avoid flagging an "
                      "ordinary feature flag.",
            remediation="Invert the default: treat an unset variable as the SAFE state "
                        "(deny/require), and make explicitly opting OUT the thing that "
                        "needs an environment variable, not opting in.",
            impact="The hardening this code was written to provide is off by default on "
                   "every fresh install until an operator discovers and sets this variable.",
            nist="CM-6", mitre="T1562.001",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="security-misconfiguration", language="javascript"))
    return out


# ---------------------------------------------------------------------------
# React href rendered from an unchecked URL() — javascript:/data: XSS
# ---------------------------------------------------------------------------

# `new URL(x)` accepts ANY scheme — javascript:, data:, vbscript: — it only
# validates that the string parses as a URL, not that it is safe to render as
# a link. Rendered into `href={...}` (React does not sanitise attribute
# values), a click executes the scheme's payload. File-scoped, not a real
# taint trace (JSX has no taint model here), so this is deliberately
# conservative: only a .jsx/.tsx file, and only when NO scheme check
# (`.protocol`, an allowlist, a `startsWith("http")` guard) appears anywhere
# in the file — a real check anywhere silences it, even if this specific
# construction isn't the one doing it, trading recall for not flagging a
# file that plainly does check.
_NEW_URL = re.compile(r"\bnew\s+URL\s*\(\s*(?!window\.location|['\"])")
_HREF_ATTR = re.compile(r"\bhref\s*=\s*\{|(?<![\w.])href\s*:")
_SCHEME_CHECK = re.compile(
    r"(?i)\.protocol\b|isSafeUrl|isAllowedProtocol|allowedProtocols|allowedSchemes|"
    r"startsWith\(\s*[\"'`]https?:")


def _unsafe_url_scheme_href(rel: str, text: str) -> list[Finding]:
    if not rel.lower().endswith((".jsx", ".tsx")):
        return []
    if not _NEW_URL.search(text) or not _HREF_ATTR.search(text):
        return []
    if _SCHEME_CHECK.search(text):
        return []
    out = []
    for m in _HREF_ATTR.finditer(text):
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "unsafe-url-scheme-href", "Link rendered from a URL with no scheme check",
            "high", 0.45, rel, ln,
            "This file builds a URL with `new URL(...)` and renders an `href` — `new URL()` "
            "accepts any scheme (`javascript:`, `data:`, `vbscript:`), and nothing in this "
            "file checks `.protocol` or otherwise restricts it before rendering.",
            cwe="CWE-79", owasp="A03:2021-Injection",
            reasoning="File-scoped co-occurrence, not a proven data-flow from this exact "
                      "`new URL()` call to this exact `href` — a real taint trace through "
                      "JSX isn't attempted here. Whoever controls the value passed to "
                      "`new URL()` (a document's citation source, a redirect target) can "
                      "make a click execute arbitrary script.",
            remediation="Check `url.protocol === \"http:\" || url.protocol === \"https:\"` "
                        "before using the value as an href, or use a vetted sanitiser.",
            impact="A crafted `javascript:`/`data:` link runs in the clicking user's session.",
            nist="SI-10", mitre="T1189",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="output-encoding", language="javascript"))
        break     # one lead per file — every href in it shares the same missing file-wide check
    return out


# ---------------------------------------------------------------------------
# A security-named counter that is written but never read (a no-op limiter)
# ---------------------------------------------------------------------------

# General dead-store detection (a variable assigned but never used) is a
# linter's job, not this one, and is not attempted generally — the search
# space of "every unused variable in every file" is enormous and almost none
# of it is a security bug. This is narrower and specific: the identifier's
# own NAME says it enforces a limit (rate_limit/request_count/throttle/
# attempt_count/...), it is only ever WRITTEN to (declared + incremented),
# and it is never read in a comparison, a raise, or any other context — i.e.
# nothing anywhere ever actually enforces the limit the name promises.
_COUNTER_DECL = re.compile(
    r"(?im)^[ \t]*(?:const\s+|let\s+|self\.)?"
    r"(\w*(?:rate[_-]?limit|request[_-]?count|throttle|attempt[_-]?count)\w*)"
    r"\s*(?::\s*[\w\[\], .]+)?\s*=\s*(?:\{\}|dict\(\))\s*$")
_COUNTER_WRITE = re.compile(
    r"\[[^\]]*\]\s*=\s*\w[\w.]*\.get\([^)]*\)\s*\+\s*1|\[[^\]]*\]\s*\+=\s*1|\+=\s*1\s*$")


def _write_only_security_counter(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _COUNTER_DECL.finditer(text):
        name = m.group(1)
        occurrences = [om for om in re.finditer(rf"\b{re.escape(name)}\b", text)]
        if len(occurrences) < 2:
            continue
        other_use = False
        for om in occurrences:
            if om.start() == m.start(1):
                continue          # the declaration itself
            line_start = text.rfind("\n", 0, om.start()) + 1
            line_end = text.find("\n", om.end())
            line = text[line_start: line_end if line_end != -1 else len(text)]
            if not _COUNTER_WRITE.search(line):
                other_use = True
                break
        if other_use:
            continue
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "write-only-security-counter",
            "A rate-limit-shaped counter is written but never read",
            "medium", 0.5, rel, ln,
            f"`{name}` is declared and incremented, but this file never reads it in a "
            f"comparison, a raise, or any other check — nothing anywhere enforces the "
            f"limit the name promises.",
            cwe="CWE-770", owasp="A04:2021-Insecure Design",
            reasoning="File-scoped: every occurrence of this identifier in the file is "
                      "either its declaration or an increment-shaped write. A real read "
                      "elsewhere (a different file, a decorator) would not be seen here, "
                      "so this is a lead, not a proof it's unused repo-wide.",
            remediation="Either implement the check the name promises (compare against a "
                        "limit and reject/429 over it, with eviction), or delete the dead "
                        "counter — a no-op labelled as a safeguard is worse than no code "
                        "at all.",
            impact="Unbounded growth keyed by caller-supplied input, and a false sense "
                   "that a limit exists where none is enforced.",
            nist="SC-5", mitre="T1499",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="rate-limiting", language="python" if rel.endswith(".py") else "javascript"))
    return out


def write_only_counters(repo: Path, tracked: list[str] | None = None) -> list[Finding]:
    """Not JS-only like `scan()` — this shape (a security-named dict/counter
    declared and incremented, never read) is equally a Python idiom, and the
    finding that motivated this rule was Python. Own small scan loop, own
    extension list."""
    out: list[Finding] = []
    for rel in (tracked or rk.tracked_files(repo))[:60000]:
        if not rel.lower().endswith((".py", ".js", ".jsx", ".ts", ".tsx")) or rk.is_non_prod(rel):
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        out.extend(_write_only_security_counter(rel, text))
    return out


_FILE_RULES = [_bind_all, _cors, _text_parser, _port_forward, _key_write_no_mode,
               _opt_in_security_check, _unsafe_url_scheme_href,
               _multer_name, _vite_define, _prisma_predicate, _prisma_unscoped_mutation,
               _html_parse_mode]


# ---------------------------------------------------------------------------
# per-service absence rules
# ---------------------------------------------------------------------------

_MANIFESTS = ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "pom.xml")
_AUTH_ROUTE = re.compile(r"(?i)login|signin|sign-in|request-token|auth|recover|reset|password|otp")
# A limiter *applied to routes*: a library import or a middleware factory call. The bare
# words "rate limit" are not evidence (LLM-provider retry code talks about them constantly).
_RATE_LIMIT = re.compile(
    r"(?i)express-rate-limit|rate-limiter-flexible|express-slow-down|express-brute|"
    r"@nestjs/throttler|fastify-rate-limit|@fastify/rate-limit|koa-ratelimit|"
    r"\brateLimit(?:er)?\s*\(|\bslowDown\s*\(|\bnew\s+RateLimiter\w*\s*\(")
_HEADERS = re.compile(r"(?i)helmet|content-security-policy|strict-transport-security|"
                      r"x-content-type-options")


def service_level(repo: Path, tracked: list[str], endpoints: list, auth_points: list) -> list[Finding]:
    """Rules about a *service as a whole* — whether it has any authentication,
    rate limiting or security headers at all. Absence claims, so each states
    exactly what was searched and is low-to-medium confidence."""
    roots = sorted({p.rsplit("/", 1)[0] if "/" in p else "" for p in tracked
                    if p.rsplit("/", 1)[-1] in _MANIFESTS and "node_modules" not in p},
                   key=len, reverse=True)

    def root_of(path: str) -> str:
        for r in roots:
            if r == "" or path == r or path.startswith(r + "/"):
                return r
        return ""

    by_root: dict[str, list] = defaultdict(list)
    for e in endpoints:
        if rk.is_non_prod(e.file) or e.language not in ("javascript", "typescript", "python"):
            continue
        by_root[root_of(e.file)].append(e)
    guarded = {a.get("endpoint") for a in auth_points if a.get("endpoint")}

    js_by_root: dict[str, list[str]] = defaultdict(list)
    for p in tracked:
        if p.lower().endswith(_JS_EXT) and not rk.is_non_prod(p):
            js_by_root[root_of(p)].append(p)

    out: list[Finding] = []
    for root, eps in by_root.items():
        if len(eps) < 5:
            continue
        label = root or "(repository root)"
        src = _service_text(repo, js_by_root.get(root, []))
        anchor = _listen_site(repo, js_by_root.get(root, [])) or (eps[0].file, eps[0].line)

        if not any(f"{e.method} {e.path}" in guarded for e in eps):
            out.append(rk.make(
                "service-without-authentication", "Service exposes routes with no authentication",
                "medium", 0.5, anchor[0], anchor[1],
                f"{len(eps)} routes in `{label}` and none carries a detected "
                "authentication/authorization guard (middleware, decorator or check).",
                cwe="CWE-306", owasp="A07:2021-Identification and Authentication Failures",
                reasoning="Searched every route's middleware and every decorator/call for "
                          "an auth-shaped name. A guard with an unrecognised name (or auth "
                          "done by an upstream proxy) is a false positive; combined with a "
                          "0.0.0.0 bind or a wildcard CORS policy it is a real exposure.",
                remediation="Add an authentication middleware to the service (a shared "
                            "bearer token is enough for an internal control plane) and "
                            "bind it to loopback unless it must be reachable.",
                impact="Anyone who can reach the port can call every route.",
                nist="IA-2", mitre="T1190",
                evidence=[f"{e.file}:{e.line} — {e.method} {e.path}" for e in eps[:6]],
                category="authentication"))

        auth_eps = [e for e in eps if _AUTH_ROUTE.search(e.path)]
        if auth_eps and not _RATE_LIMIT.search(src):
            e = next((x for x in auth_eps if re.search(r"(?i)request-token|login|sign-?in", x.path)),
                     auth_eps[0])
            out.append(rk.make(
                "missing-rate-limiting", "No rate limiting on authentication routes",
                "medium", 0.45, e.file, e.line,
                f"`{label}` serves {len(auth_eps)} login/recovery-shaped route(s) "
                f"(e.g. `{e.method} {e.path}`) and no rate-limiting library or call was "
                "found anywhere in the service.",
                cwe="CWE-307", owasp="A07:2021-Identification and Authentication Failures",
                reasoning="Searched the service's JS/TS source for rate-limit / slow-down / "
                          "throttle / limiter. Limiting done by a gateway or WAF in front "
                          "of the service is invisible here.",
                remediation="Add express-rate-limit (or equivalent) to the credential and "
                            "recovery routes with a lockout/backoff, and log failures.",
                impact="Unlimited online password and recovery-code guessing, plus CPU "
                       "exhaustion where each attempt runs bcrypt.",
                nist="SC-5", mitre="T1110",
                evidence=[f"{x.file}:{x.line} — {x.method} {x.path}" for x in auth_eps[:5]],
                category="rate-limiting"))

        if src and "express" in src and not _HEADERS.search(src):
            out.append(rk.make(
                "missing-security-headers", "No CSP or standard security headers set",
                "medium", 0.4, anchor[0], anchor[1],
                f"`{label}` is an Express service and neither `helmet` nor any "
                "Content-Security-Policy / HSTS / X-Content-Type-Options header appears "
                "anywhere in its source.",
                cwe="CWE-693", owasp="A05:2021-Security Misconfiguration",
                reasoning="Searched the service's JS/TS source for helmet and those header "
                          "names. Headers set by a reverse proxy are invisible here.",
                remediation="Add `helmet()` with a CSP, and set headers on the HTML "
                            "document path, not only on static assets.",
                impact="Removes the browser-side mitigation under every XSS finding and "
                       "leaves the UI framable/sniffable.",
                nist="SC-8", mitre="T1189",
                evidence=[f"{anchor[0]}:{anchor[1]}"], category="security-headers"))
    return out


def _service_text(repo: Path, files: list[str]) -> str:
    chunks: list[str] = []
    for p in files[:400]:
        t = rk.read_text(repo, p)
        if t:
            chunks.append(t)
    return "\n".join(chunks)


_EXPRESS_APP = re.compile(
    r"""\bexpress\s*\(\s*\)|require\(\s*["']express["']\s*\)\s*\(\s*\)""")


def _listen_site(repo: Path, files: list[str]) -> tuple[str, int] | None:
    """Where the Express app is assembled: the file that calls `express()` and
    mounts the most middleware (that is where a missing control would be added),
    else the first `.listen(<port>...)` that takes arguments. A bare
    `.listen()` (a graceful-shutdown helper, a queue) is not a server."""
    best: tuple[int, str, int] | None = None
    for p in files[:400]:
        t = rk.read_text(repo, p)
        if not t:
            continue
        m = _EXPRESS_APP.search(t)
        if m:
            score = len(re.findall(r"\.use\s*\(", t))
            if best is None or score > best[0]:
                best = (score, p, rk.line_of(t, m.start()))
    if best:
        return best[1], best[2]
    for p in files[:400]:
        t = rk.read_text(repo, p)
        if not t:
            continue
        m = re.search(r"\.listen\s*\(\s*[^)\s]", t)
        if m:
            return p, rk.line_of(t, m.start())
    return None
