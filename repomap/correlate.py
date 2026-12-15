"""Cross-finding correlation: a defect that is not visible from any single
finding this scan already produces, only from combining two independently-
true facts.

The motivating case (a defect found in a manual review of an open-source application):
`env_templates.py` already flags `JWT_SECRET` as a secret shipped with a
literal default in `.env.example` — a real finding on its own. Separately,
`JWTSecret: process.env.JWT_SECRET || v4()` reads, in isolation, as *safe*:
"generate a fresh secret if unset." An LLM investigation asked about this
exact line reached exactly that conclusion (confirmed live — see
docs/roadmap.md). Both readings are correct on their own and both miss the
actual defect: if `JWT_SECRET` is set — which it always is once an operator
copies the public template — the `||` short-circuits and the fresh generator
never runs. Neither finding is wrong; the correlation is the finding.

Deliberately narrow: this fires only when a *specific* secret-shaped
environment variable that this same repository's own template already ships
with a literal default is the LEFT side of a `||`/`or` fallback whose right
side is a function CALL (a generator/rotation call — a literal string
fallback is already `hardcoded-secret`'s job, not this one's).
"""
from __future__ import annotations

import re

from . import rulekit as rk
from .model import Finding

_TEMPLATE_NAME = re.compile(
    r"(?i)(^|/)\.?env(\.[\w-]+)*\.(example|sample|template|dist|default)$"
    r"|(^|/)\.env\.(example|sample|template)[\w.-]*$")
_SECRET_KEY = re.compile(
    r"(?i)secret|salt|passw(or)?d|passphrase|token|private[_-]?key|signing|sig[_-]?key|"
    r"encryption[_-]?key|jwt|api[_-]?key")
_ENV_LINE = re.compile(r"(?im)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\S.*?)\s*(#.*)?$")
_HOLE = re.compile(r"\$\{|<[^>]*>|^\$[A-Za-z_]|^%.*%$")

_JS_FALLBACK = re.compile(
    r"""(?i)\b(?:[A-Za-z_$][\w$]*\s*[:=]\s*)?process\.env\.([A-Z_][A-Z0-9_]*)\s*\|\|\s*[\w.]+\s*\(""")
_PY_FALLBACK = re.compile(
    r"""(?i)os\.(?:environ\.get|getenv)\(\s*["']([A-Z_][A-Z0-9_]*)["'][^)]*\)\s*(?:or)\s+[\w.]+\s*\(""")


def _leaked_env_vars(repo, tracked: list[str]) -> dict[str, str]:
    """env-var-name -> the template file it leaked from, for every secret-
    shaped variable a .env template ships with a non-empty literal default."""
    out: dict[str, str] = {}
    for rel in tracked:
        if not _TEMPLATE_NAME.search(rel):
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        for m in _ENV_LINE.finditer(text):
            if text[:m.start()].rsplit("\n", 1)[-1].lstrip().startswith("#"):
                continue
            key, raw = m.group(1), m.group(2).strip()
            value = raw[1:-1] if raw[:1] in ("'", '"') and raw[-1:] == raw[:1] else raw
            if value and _SECRET_KEY.search(key) and not _HOLE.search(value):
                out.setdefault(key, rel)
    return out


def leaked_secret_kept_on_fallback(repo, tracked: list[str] | None = None) -> list[Finding]:
    """A secret-shaped env var this repo's own template ships with a literal
    default, read as `VAR || generator()` / `VAR or generator()` — the exact
    construct that *looks* like "rotate on first boot" but instead prefers
    whatever value is already set, which for this variable is a known public
    one."""
    tracked = tracked if tracked is not None else rk.tracked_files(repo)
    leaked = _leaked_env_vars(repo, tracked)
    if not leaked:
        return []
    out: list[Finding] = []
    for rel in tracked:
        if rk.is_non_prod(rel) or _TEMPLATE_NAME.search(rel):
            continue
        if not rel.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py")):
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        is_py = rel.lower().endswith(".py")
        for m in (_PY_FALLBACK if is_py else _JS_FALLBACK).finditer(text):
            var = m.group(1)
            template = leaked.get(var)
            if not template:
                continue
            ln = rk.line_of(text, m.start())
            out.append(rk.make(
                "leaked-secret-preferred-over-fresh",
                "A fallback meant to rotate a secret instead keeps a publicly-known one",
                "critical", 0.65, rel, ln,
                f"`{var}` is read here as `{var} || <generate>()` — but {template} already "
                f"ships `{var}` with a literal default, so on any deployment that copied that "
                f"template unchanged, `{var}` IS set and the `||`/`or` never reaches the "
                f"generator. The fallback exists but the leaked value always wins.",
                cwe="CWE-798", owasp="A07:2021-Identification and Authentication Failures",
                reasoning="Two facts, each true and each individually unremarkable, combined: "
                          "this variable is a known public default (env-template scan), and "
                          "this call site prefers 'already set' over 'freshly generated' "
                          "(source-text scan of this file). Neither scan alone sees the defect "
                          "— confirmed against a real case where an LLM asked about this exact "
                          "line, in isolation, concluded it was safe.",
                remediation="Compare the live value against the template's literal at startup "
                            "and refuse to boot (or force-regenerate) on a match, or simply "
                            "delete the leaked default from the template so it can never match.",
                impact="Every deployment that followed the setup guide unmodified authenticates "
                       "with a secret an attacker can read from the public repository.",
                nist="IA-5", mitre="T1552.001",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}",
                         f"{template} — ships `{var}` with a literal default"],
                category="hardcoded-secret", language="python" if is_py else "javascript"))
    return out
