"""Security-*relevant* location tagging.

This is repository intelligence, NOT vulnerability detection. It marks places a
future SAST rule would want to look at — taint sources and sensitive sinks — by
matching call expressions against per-language pattern tables. It never asserts
that a bug exists.
"""
from __future__ import annotations

import re

from .model import Call, Endpoint, SecurityLocation

# subcategory -> list of regexes matched (case-insensitive) against callee_expr
# "*" applies to every language; a language key adds to it.
_SINKS: dict[str, dict[str, list[str]]] = {
    "*": {
        "sql-execution": [r"cursor\.execute", r"\.executemany\b", r"\.executescript\b",
                          r"\brawQuery\b", r"createQuery\b", r"prepareStatement\b",
                          r"\bSqlCommand\b", r"\bnamedParameterJdbcTemplate\b"],
        "command-execution": [r"\bos\.system\b", r"\bsubprocess\.\w+", r"\bos\.popen\b",
                              r"\bspawn(Sync)?\b", r"\bProcessBuilder\b",
                              r"Runtime\.getRuntime", r"child_process", r"shell_exec",
                              r"\bexec\.Command\b", r"\bpopen\b"],
        "code-eval": [r"\beval\b", r"\bnew Function\b", r"(?<![.\w])exec\b",
                      r"Function\.__globals__"],
        "deserialization": [r"pickle\.loads?\b", r"yaml\.load\b(?!er)", r"marshal\.loads?\b",
                            r"ObjectInputStream", r"\bunserialize\b", r"BinaryFormatter"],
        "file-write": [r"writeFile(Sync)?\b", r"WriteAll(Text|Bytes)\b", r"\bfwrite\b"],
        "network-request": [r"requests\.(get|post|put|delete|request|head|patch)\b",
                            r"urllib\.request\.urlopen", r"\.urlopen\b",
                            r"http\.(newRequest|NewRequest)\b", r"\bHttpClient\b"],
        "template-render": [r"render_template_string", r"\.from_string\b"],
        "redirect": [r"\bredirect\b", r"sendRedirect", r"HttpResponseRedirect"],
        "crypto": [r"hashlib\.(md5|sha1|sha256|sha512|new)\b", r"\bhmac\.new\b",
                   r"\bbcrypt\b", r"MessageDigest", r"\bCipher\.", r"createHash",
                   r"createCipher"],
        "auth": [r"check_password\b", r"verify_password\b", r"\bhasRole\b",
                 r"\[Authorize\]", r"authenticate\("],
        "jwt": [r"jwt\.(decode|encode|sign|verify)\b", r"jsonwebtoken", r"JwtBearer",
                r"\bdecode_token\b"],
    },
    "python": {
        # any `.execute` / `.executemany` on a DB cursor-like object
        "sql-execution": [r"\.execute\w*\b", r"\.raw\(", r"\.extra\("],
    },
    "javascript": {"sql-execution": [r"\.query\(", r"knex\("],
                   "network-request": [r"(?<![.\w])fetch\b", r"axios\.\w+"]},
    "typescript": {"sql-execution": [r"\.query\(", r"createQueryBuilder"],
                   "network-request": [r"(?<![.\w])fetch\b", r"axios\.\w+"]},
    "go": {"sql-execution": [r"\bdb\.(Query|Exec|QueryRow)\b", r"\.Raw\("]},
    "php": {"sql-execution": [r"mysqli?_query\b", r"->query\(", r"->prepare\("]},
    "c": {"command-execution": [r"(?<![.\w])system\b", r"(?<![.\w])execl", r"(?<![.\w])execv"]},
    "cpp": {"command-execution": [r"(?<![.\w])system\b", r"(?<![.\w])execl", r"(?<![.\w])execv"]},
}

# taint sources, matched against callee_expr / member text
_SOURCES: dict[str, list[str]] = {
    "http-parameter": [r"request\.(args|form|values|GET|POST|query|params|body|json)",
                       r"req\.(query|params|body|cookies|headers)",
                       r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b",
                       r"c\.(Query|Param|PostForm|FormValue)\b",
                       r"@(RequestParam|PathVariable|RequestBody|RequestHeader)\b",
                       r"HttpContext\.Request", r"\[FromBody\]|\[FromQuery\]|\[FromRoute\]"],
    "environment": [r"os\.environ", r"os\.getenv", r"process\.env", r"System\.getenv",
                    r"Environment\.GetEnvironmentVariable", r"getenv\("],
    "cli-argument": [r"sys\.argv", r"process\.argv", r"os\.Args\b", r"argparse",
                     r"flag\.(String|Int|Bool)\b"],
    "file-upload": [r"request\.files", r"MultipartFile", r"\.file\b", r"FormFile"],
    # Untrusted input that does not arrive as an HTTP parameter. generic_rules.py follows these from the entry point into queries.
    "llm-tool-argument": [r"\.function\.arguments\b", r"\btool_calls?\b", r"\btool_use\b", r"\b(block|content_block)\.input\b",
                          r"\btool_input\b", r"@?\b(mcp|server|app)\.tool\b", r"\bfunction_tool\b", r"\bStructuredTool\b", r"\bargs_schema\b",
                          r"\bregisterTool\b"],
    "queue-message": [r"\bshared_task\b", r"\bKafkaConsumer\b", r"\bconsumer\.poll\b", r"\.receive_messages?\b", r"\bbasic_consume\b",
                      r"\bbasic_get\b", r"\bon_message_callback\b", r"\bsqs_listener\b", r"\bkafka_listener\b", r"\bmsg\.value\b"],
    "webhook-body": [r"\brequest\.get_data\b", r"\bawait\s+request\.(body|json)\b", r"\bevent\[\s*['\"]body", r"constructEvent\b",
                     r"\bverify_webhook\b"],
    "graphql-argument": [r"\bstrawberry\.(field|mutation)\b", r"\b(query|mutation)\.field\b", r"\bgraphene\.(Field|Argument)\b",
                         r"\binfo\.context\b"],
}


def _compile(table: dict[str, list[str]]) -> dict[str, re.Pattern]:
    return {k: re.compile("|".join(v), re.I) for k, v in table.items()}


_SRC_RE = _compile(_SOURCES)


def scan(calls: list[Call], endpoints: list[Endpoint],
         symbol_at: dict, language_by_file: dict) -> list[SecurityLocation]:
    """Return security-relevant locations derived from calls + endpoints."""
    out: list[SecurityLocation] = []
    seen: set[str] = set()

    sink_re_cache: dict[str, dict[str, re.Pattern]] = {}

    def sinks_for(lang: str) -> dict[str, re.Pattern]:
        if lang not in sink_re_cache:
            merged: dict[str, list[str]] = {k: list(v) for k, v in _SINKS["*"].items()}
            for k, v in _SINKS.get(lang, {}).items():
                merged.setdefault(k, [])
                merged[k] = v + merged[k]
            sink_re_cache[lang] = _compile(merged)
        return sink_re_cache[lang]

    for c in calls:
        lang = c.language or language_by_file.get(c.file, "")
        expr = c.callee_expr or c.callee_name
        # sinks
        for sub, rx in sinks_for(lang).items():
            if rx.search(expr):
                loc = SecurityLocation(
                    file=c.file, language=lang, line=c.line, category="sink",
                    subcategory=sub, evidence=expr[:120], symbol=c.caller,
                ).finalize()
                if loc.id not in seen:
                    seen.add(loc.id)
                    out.append(loc)
                break
        # sources appearing as call/attribute expressions
        for sub, rx in _SRC_RE.items():
            if rx.search(expr):
                loc = SecurityLocation(
                    file=c.file, language=lang, line=c.line, category="source",
                    subcategory=sub, evidence=expr[:120], symbol=c.caller,
                ).finalize()
                if loc.id not in seen:
                    seen.add(loc.id)
                    out.append(loc)
                break

    # every endpoint handler is an entry point -> its parameters are a source
    for e in endpoints:
        loc = SecurityLocation(
            file=e.file, language=e.language, line=e.line, category="source",
            subcategory="http-request", evidence=f"{e.method} {e.path} -> {e.handler}",
            symbol=e.handler,
        ).finalize()
        if loc.id not in seen:
            seen.add(loc.id)
            out.append(loc)

    return out
