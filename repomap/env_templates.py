"""Secret-shaped variables shipped *uncommented with a literal value* in an
environment template (`.env.example` and friends).

`secrets.py` deliberately skips `.env.example`-shaped filenames — a template
naming the variables an operator must set isn't a leaked credential, and
scanning it produced pure noise. But that skip also hides a real and common
defect, found comparing repomap against a manual review of a real repo: the
template ships `JWT_SECRET="my-random-string-for-seeding"`, `SIG_KEY='passphrase'`
and `SIG_SALT='salt'` **uncommented**, the setup guide says to copy the file
verbatim, and so every operator who does ends up running with a published,
publicly-known signing key. The repo's own Docker template comments the same
lines out, which is what made it a defect and not a design choice.

So this is a different question from `secrets.py`'s: not "is this value a real
credential" (a template's value never is) but "does this template *default* a
secret to a literal instead of leaving it for the operator to generate." A
commented-out line, an empty value, or a `${...}`/`<...>` placeholder is fine.

Never echoes the value — only the key and the value's length.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .model import Finding

_TEMPLATE_NAME = re.compile(
    r"(?i)(^|/)\.?env(\.[\w-]+)*\.(example|sample|template|dist|default)$|(^|/)\.env\.(example|sample|template)[\w.-]*$")
_SECRET_KEY = re.compile(
    r"(?i)secret|salt|passw(or)?d|passphrase|token|private[_-]?key|signing|sig[_-]?key|"
    r"encryption[_-]?key|jwt|api[_-]?key")
_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "dist", "build", "__pycache__"}
_MAX_FILES = 200


def scan(repo: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rel in _template_files(repo)[:_MAX_FILES]:
        try:
            text = (repo / rel).read_text("utf-8", "replace")
        except OSError:
            continue
        hits = []
        for i, raw in enumerate(text.splitlines(), 1):
            m = _LINE.match(raw)
            if not m or raw.lstrip().startswith("#"):
                continue
            key, value = m.group(1), _literal(m.group(2))
            if value and _SECRET_KEY.search(key) and not _is_hole(value):
                hits.append((i, key, len(value)))
        if hits:
            findings.append(_finding(rel, hits))
    return findings


def _template_files(repo: Path) -> list[str]:
    if (repo / ".git").exists():
        try:
            out = subprocess.run(["git", "ls-files"], cwd=str(repo), capture_output=True,
                                 text=True, timeout=30)
            if out.returncode == 0:
                return sorted(p for p in out.stdout.splitlines() if _TEMPLATE_NAME.search(p))
        except (subprocess.SubprocessError, OSError):
            pass
    found: list[str] = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for n in names:
            rel = os.path.relpath(os.path.join(root, n), repo).replace("\\", "/")
            if _TEMPLATE_NAME.search(rel):
                found.append(rel)
    return sorted(found)


def _literal(rhs: str) -> str:
    """The value with quotes and a trailing `# comment` removed."""
    rhs = rhs.strip()
    if rhs[:1] in ("'", '"'):
        q = rhs[0]
        end = rhs.find(q, 1)
        return rhs[1:end] if end != -1 else rhs[1:]
    return rhs.split(" #", 1)[0].strip()


def _is_hole(value: str) -> bool:
    return bool(re.search(r"\$\{|<[^>]*>|^\$[A-Za-z_]|^%.*%$", value))


def _finding(rel: str, hits: list[tuple[int, str, int]]) -> Finding:
    first = hits[0][0]
    keys = ", ".join(f"`{k}` (line {n}, {ln}-char literal)" for n, k, ln in hits[:8])
    return Finding(
        rule_id="secret-default-in-env-template", category="hardcoded-secret",
        title="Environment template ships a secret with a literal default",
        severity="medium", confidence=0.55, cwe="CWE-1188",
        owasp="A05:2021-Security Misconfiguration",
        file=rel, line=first, language="",
        message=f"{rel} sets {len(hits)} secret-shaped variable(s) uncommented with a literal "
                f"value: {keys}.",
        reasoning="An environment template that defaults a secret to a literal is copied "
                 "verbatim by operators who follow a setup guide, so the published default "
                 "becomes their live secret. A commented-out line, an empty value or a "
                 "`${...}`/`<...>` placeholder would not be flagged. Values are never echoed.",
        remediation="Comment these variables out (or leave them empty) in the template so the "
                   "application generates a random value at first boot, and refuse to start "
                   "when a secret still equals a known template literal.",
        impact="Anyone who has read the public template can compute or reuse the signing/"
              "encryption key of every deployment that copied it unchanged — forged session "
              "tokens and decryptable stored credentials.",
        nist="IA-5", mitre="T1552",
        evidence=[f"{rel}:{n} — {k}=<{ln}-char literal, not echoed>" for n, k, ln in hits[:12]],
    ).finalize()
