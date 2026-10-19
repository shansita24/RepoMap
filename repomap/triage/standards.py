"""The standard each reported issue maps to (CWE, OWASP Top 10 2021), how sure the report is, and how to fix it.

Scanners fill these fields unevenly: Semgrep puts CWE and OWASP in rule metadata, Bandit gives a CWE id, the native rules set both, and
configuration or history findings often carry neither. This module reads whatever the finding already carries first and only falls back to
the category's default when the scanner said nothing, so a mapping is never invented over a scanner's own. Every reported finding leaves
here with a CWE, an OWASP category, a confidence label and a remediation."""
from __future__ import annotations

import re

OWASP_2021 = {
    "A01": "A01:2021-Broken Access Control",
    "A02": "A02:2021-Cryptographic Failures",
    "A03": "A03:2021-Injection",
    "A04": "A04:2021-Insecure Design",
    "A05": "A05:2021-Security Misconfiguration",
    "A06": "A06:2021-Vulnerable and Outdated Components",
    "A07": "A07:2021-Identification and Authentication Failures",
    "A08": "A08:2021-Software and Data Integrity Failures",
    "A09": "A09:2021-Security Logging and Monitoring Failures",
    "A10": "A10:2021-Server-Side Request Forgery",
}

# CWE -> OWASP Top 10 2021 (the categories' own published CWE lists, restricted to the CWEs the scanners emit most)
_CWE_TO_OWASP = {
    **dict.fromkeys((22, 23, 35, 59, 200, 201, 219, 264, 275, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601,
                     639, 651, 668, 706, 862, 863, 913, 922, 1275), "A01"),
    **dict.fromkeys((261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720,
                     757, 759, 760, 780, 818, 916), "A02"),
    **dict.fromkeys((20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138, 184, 470, 471,
                     564, 610, 643, 644, 652, 917), "A03"),
    **dict.fromkeys((73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522, 525,
                     539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173), "A04"),
    **dict.fromkeys((2, 11, 13, 15, 16, 260, 315, 489, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174), "A05"),
    **dict.fromkeys((937, 1035, 1104), "A06"),
    **dict.fromkeys((255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216), "A07"),
    **dict.fromkeys((345, 353, 426, 494, 502, 565, 784, 829, 830, 915, 1357), "A08"),
    **dict.fromkeys((117, 223, 532, 778), "A09"),
    **{918: "A10"},
}

# a category's default CWE when the scanner named none: the most specific common weakness for that family
_CATEGORY_CWE = {
    "secret": "CWE-798", "injection": "CWE-74", "sql-injection": "CWE-89", "command-injection": "CWE-78", "xss": "CWE-79",
    "path-traversal": "CWE-22", "ssrf": "CWE-918", "deserialization": "CWE-502", "crypto": "CWE-327", "authentication": "CWE-287",
    "authorization": "CWE-862", "configuration": "CWE-16", "dependency": "CWE-1357", "error-handling": "CWE-703", "dos": "CWE-400",
}

# narrower defaults keyed on words in the rule id or title, checked before the category default
_RULE_CWE = (
    (r"debug[-_ ]?(mode|true|enabled|console)|flask[-_ ]debug", "CWE-489"), (r"bind[-_ ]?all|0\.0\.0\.0", "CWE-668"), (r"cors", "CWE-942"), (r"csrf|xsrf", "CWE-352"),
    (r"curl[-_ ]?(pipe|bash|sh)|remote[-_ ]script", "CWE-494"), (r"unpinned|mutable[-_ ]action|pin[-_ ]to[-_ ]sha", "CWE-829"),
    (r"history|committed|tracked", "CWE-540"), (r"missing[-_ ]user|run[-_ ]as[-_ ]root|root[-_ ]user", "CWE-250"),
    (r"privileged", "CWE-250"), (r"ssrf|host[-_ ]header", "CWE-918"), (r"redirect", "CWE-601"), (r"yaml\.load|pickle|marshal", "CWE-502"),
    (r"md5|sha1|weak[-_ ]hash", "CWE-328"), (r"random", "CWE-330"), (r"jwt", "CWE-347"), (r"rate[-_ ]?limit", "CWE-770"),
    (r"idor", "CWE-639"), (r"upload", "CWE-434"), (r"\bsafe\b|autoescape|innerhtml", "CWE-79"), (r"tls|ssl|verify", "CWE-295"),
)

# the category's default OWASP when the CWE does not resolve to one
_CATEGORY_OWASP = {
    "secret": "A07", "injection": "A03", "sql-injection": "A03", "command-injection": "A03", "xss": "A03", "path-traversal": "A01",
    "ssrf": "A10", "deserialization": "A08", "crypto": "A02", "authentication": "A07", "authorization": "A01", "configuration": "A05",
    "dependency": "A06", "error-handling": "A09", "dos": "A04", "other": "A04",
}

REMEDIATION_BY_CATEGORY = {
    "secret": "Treat the credential as disclosed: rotate or revoke it first (deleting it from the source or history does not un-disclose it), "
              "then load it from a secret store or the environment and add a secret-scanning check to CI.",
    "injection": "Never build the interpreted string from user input. Use the API's parameterised or structured form, and validate against an allow-list.",
    "sql-injection": "Use parameterised queries or the ORM's bound parameters; never concatenate or format user input into SQL.",
    "command-injection": "Avoid the shell: pass an argument list to subprocess without shell=True, validate input against an allow-list, "
                         "and never put user input in a command string.",
    "xss": "Escape output for its context. Remove `| safe`, `innerHTML`, `dangerouslySetInnerHTML` and `autoescape=False` on untrusted data, "
           "or sanitise it with a maintained library; add a Content-Security-Policy.",
    "path-traversal": "Resolve the final path and check it stays inside the intended base directory; reject `..` and absolute paths; "
                      "prefer an identifier-to-file lookup over user-supplied names.",
    "ssrf": "Validate the destination against an allow-list of hosts, resolve and block private, loopback and link-local addresses, "
            "disable redirects, and never derive the target from a request header such as Host.",
    "deserialization": "Do not deserialize untrusted data with pickle, marshal or yaml.load. Use a data-only format (JSON) or yaml.safe_load.",
    "crypto": "Use a current algorithm and a vetted library: SHA-256 or better for hashing, bcrypt/scrypt/argon2 for passwords, "
              "AES-GCM or ChaCha20-Poly1305 for encryption, and `secrets` for security-sensitive random values.",
    "authentication": "Enforce authentication on the route, verify tokens' signature, expiry and audience, and protect state-changing "
                      "requests with CSRF tokens or SameSite cookies.",
    "authorization": "Check on the server that the caller owns or may act on the object (deny by default), rather than trusting an id from the request.",
    "configuration": "Apply the secure setting for production: no debug mode, bind to localhost or a specific interface behind a proxy, "
                     "run as a non-root user, and set explicit security headers and CORS origins.",
    "dependency": "Pin to a fixed, reviewed version (a commit SHA for CI actions), upgrade out of the affected range, "
                  "and verify installs with a lockfile and hashes; never pipe a download into a shell.",
    "error-handling": "Handle the specific exception and log it; do not swallow errors silently or expose stack traces to users.",
    "dos": "Bound the work an attacker controls: cap input size, set timeouts, rate-limit the endpoint, and replace backtracking regexes with linear-time ones.",
    "other": "Review the flagged lines, remove the unsafe behaviour or constrain its input, and add a regression test that exercises it.",
}

_CWE_RE = re.compile(r"cwe[-_: ]*(\d{1,5})", re.I)


def _cwe_number(text) -> int | None:
    m = _CWE_RE.search(str(text or ""))
    if m:
        return int(m.group(1))
    return int(text) if str(text or "").strip().isdigit() else None


def _flatten(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [x for v in value for x in _flatten(v)]
    return [value]


def cwe_ids(finding) -> list[str]:
    """Every CWE the scanner reported for the finding, as 'CWE-n', in order, without duplicates."""
    seen: list[str] = []
    for raw in (finding.cwe, *_flatten((finding.metadata or {}).get("cwe"))):
        n = _cwe_number(raw)
        if n is not None and f"CWE-{n}" not in seen:
            seen.append(f"CWE-{n}")
    return seen


def standards(finding) -> dict:
    """{cwe, cwe_all, cwe_source, owasp, owasp_source}. `source` says whether the scanner reported the value or this module chose it
    from the category, so a reader can tell a reported mapping from a default one."""
    ids = cwe_ids(finding)
    cwe_source = "scanner" if ids else "default"
    if not ids:
        hay = f"{finding.rule_id} {finding.title}".lower()
        pick = next((c for pat, c in _RULE_CWE if re.search(pat, hay)), None) or _CATEGORY_CWE.get(finding.category)
        ids = [pick] if pick else []
    owasp = ""
    owasp_source = ""
    for raw in (finding.owasp, *_flatten((finding.metadata or {}).get("owasp"))):
        m = re.search(r"A(\d{2})", str(raw or ""))
        if m and f"A{m.group(1)}" in OWASP_2021:
            owasp, owasp_source = OWASP_2021[f"A{m.group(1)}"], "scanner"
            break
    if not owasp:
        for c in ids:
            key = _CWE_TO_OWASP.get(_cwe_number(c))
            if key:
                owasp, owasp_source = OWASP_2021[key], "cwe"
                break
    if not owasp:
        owasp, owasp_source = OWASP_2021[_CATEGORY_OWASP.get(finding.category, "A04")], "default"
    return {"cwe": ids[0] if ids else "", "cwe_all": ids, "cwe_source": cwe_source if ids else "", "owasp": owasp, "owasp_source": owasp_source}


# fixes specific to a rule, checked before the category's: a generic category text would be wrong or useless for these
_RULE_FIX = (
    (r"security[-_ ]headers|\bcsp\b|helmet", "Set Content-Security-Policy, X-Content-Type-Options, X-Frame-Options and Strict-Transport-Security: `helmet()` for Express, "
                                               "`flask-talisman` for Flask, or the equivalent middleware."),
    (r"without[-_ ]timeout|missing[-_ ]request[-_ ]timeout|\bb113\b", "Pass an explicit timeout to every outbound request (for example `requests.get(url, timeout=5)`) so a slow or hostile server cannot hold the worker."),
    (r"debug[-_ ]?(mode|true|enabled|console)|flask[-_ ]debug", "Turn debug mode off outside local development (read it from an environment variable that defaults to false) and never expose the Werkzeug/Flask debugger."),
    (r"bind[-_ ]?all|0\.0\.0\.0|all[-_ ]interfaces", "Bind to 127.0.0.1 (or a specific interface) and put a reverse proxy in front, or publish the port on localhost only in Compose."),
    (r"curl[-_ ]?(pipe|bash|sh)|remote[-_ ]script", "Download to a file, verify a pinned checksum or signature, then run it; never pipe a download into a shell."),
    (r"unpinned|mutable[-_ ]action|pin[-_ ]to[-_ ]sha", "Pin the action to a full commit SHA (add the tag as a comment) and let Dependabot update it."),
    (r"missing[-_ ]user|run[-_ ]as[-_ ]root|root[-_ ]user", "Add a non-root `USER` to the Dockerfile after installing packages, and drop capabilities in the runtime."),
    (r"committed|tracked|\.pyc|database[-_ ]file|backup", "Remove the file from version control (`git rm --cached`), add it to .gitignore, and rotate anything it contained."),
    (r"secret[-_ ]?key|hard-?coded[-_ ](config|secret|password|credential)|avoid[-_ ]hardcoded", REMEDIATION_BY_CATEGORY["secret"]),
    (r"idor|ownership", "Look the object up with the caller's identity (for example `Order.query.filter_by(id=id, owner_id=current_user.id)`) and return 404/403 when it is not theirs."),
    (r"csrf", "Add a CSRF token to every state-changing form and verify it server-side (Flask-WTF `CSRFProtect`, Django's middleware), or use SameSite=Lax/Strict cookies."),
    (r"rate[-_ ]?limit", "Add rate limiting on the endpoint (for example Flask-Limiter or `express-rate-limit`) and lock out repeated failures."),
    (r"\bsafe\b|autoescape|innerhtml", "Remove `| safe`, `autoescape=False` and `innerHTML` on untrusted data; let the template engine escape, or sanitise with a maintained library."),
)


def remediation_for(category: str, rule: str = "") -> str:
    """The fix for a finding: a rule-specific one when the rule id or title names a known problem, otherwise the category's."""
    hay = (rule or "").lower()
    for pat, text in _RULE_FIX:
        if hay and re.search(pat, hay):
            return text
    return REMEDIATION_BY_CATEGORY.get(category) or REMEDIATION_BY_CATEGORY["other"]


def confidence(state: str, status: str, verifier_confidence: float | None, clef: float | None, direct: bool,
               facts_established: bool, scanner_confidence: str | None = None) -> dict:
    """How sure the report is, in words and a number, and what the number rests on.

    A deterministic fact or a direct report (git history, a known-vulnerable dependency) is high: the program established it, no model
    guessed. A confirmed finding takes the verifier's own confidence. A finding without a verdict is never above medium, and says so,
    because nobody has checked it."""
    state = (state or "").lower()
    if direct or state == "direct_report" or (facts_established and state == "confirmed"):
        return {"label": "High", "score": 1.0, "basis": "established by a deterministic check of the repository, no model judgement"}
    score = verifier_confidence if verifier_confidence is not None else clef
    basis = "verifier's confidence" if verifier_confidence is not None else ("Clef P(exploitable), unverified" if clef is not None else "")
    if state == "confirmed":
        s = score if score is not None else 0.6
        return {"label": "High" if s >= 0.8 else "Medium" if s >= 0.5 else "Low", "score": round(s, 2),
                "basis": basis or "a verifier confirmed it from the repository's files"}
    if state in ("needs_review", "inconclusive"):
        s = min(score if score is not None else 0.4, 0.6)
        return {"label": "Medium" if s >= 0.5 else "Low", "score": round(s, 2),
                "basis": "not cleared: " + (basis or "the evidence did not settle it") + "; a person should decide"}
    s = min(score if score is not None else 0.3, 0.5)
    label = {"high": "Medium", "medium": "Low"}.get((scanner_confidence or "").lower(), "Low")
    return {"label": label, "score": round(s, 2), "basis": "scanner lead only; no verdict was obtained, so nothing has checked it"}
