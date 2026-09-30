"""Shared plumbing for the text-based rule modules (`web_rules.py`,
`iac_rules.py`): listing tracked files, reading them safely, mapping an
offset to a line, matching balanced brackets, and building a `Finding`.

These rules match **source text**, not the IR: much of what a manual security
review reports is a *missing control* or an *unsafe default in a config file*
(no rate limiter, a listener bound to 0.0.0.0, a secret literal in a k8s
manifest), and neither is a source->sink flow, nor is a `.yaml`/`Dockerfile`/
`.sh` file part of the parsed IR. Each rule states what it matches, why that
is a defect, and what it deliberately does not claim.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .model import Finding

MAX_FILE_BYTES = 1_500_000
_SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "dist", "build",
              "__pycache__", ".next", "coverage", "target"}

_NON_PROD_DIR = re.compile(
    r"(?i)(^|/)(__tests__|tests?|specs?|fixtures?|__mocks__|mocks?|e2e|cypress|"
    r"examples?|samples?|docs?)(/|$)")
_NON_PROD_FILE = re.compile(
    r"(?i)(\.(test|spec)\.[a-z]+$|_test\.(py|go)$|(^|/)test_[^/]+\.py$|"
    r"\.(md|mdx|rst)$)")
_NON_PROD_BASENAME = re.compile(
    r"(?i)(^|[._-])(tests?|mocks?|fixtures?|examples?|samples?|demo)([._-]|$)")


def is_non_prod(path: str) -> bool:
    """A test, fixture, mock, example or docs path (or a basename saying so)."""
    p = path.replace("\\", "/")
    return bool(_NON_PROD_DIR.search(p) or _NON_PROD_FILE.search(p)
                or _NON_PROD_BASENAME.search(p.rsplit("/", 1)[-1]))


def tracked_files(repo: Path) -> list[str]:
    """Repo-relative POSIX paths: `git ls-files` when there is a `.git`,
    otherwise a walk that skips vendor/build directories."""
    if (repo / ".git").exists():
        try:
            out = subprocess.run(["git", "ls-files"], cwd=str(repo), capture_output=True,
                                 text=True, timeout=60)
            if out.returncode == 0:
                return sorted(p for p in out.stdout.splitlines() if p)
        except (subprocess.SubprocessError, OSError):
            pass
    found: list[str] = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for n in names:
            found.append(os.path.relpath(os.path.join(root, n), repo).replace("\\", "/"))
    return sorted(found)


def read_text(repo: Path, rel: str) -> str | None:
    p = repo / rel
    try:
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        return p.read_text("utf-8", "replace")
    except OSError:
        return None


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def matching_close(text: str, open_idx: int, open_ch: str = "(", close_ch: str = ")") -> int:
    """Index of the bracket closing the one at `open_idx` (string-literal aware
    enough for source text), or -1 when unbalanced."""
    depth = 0
    quote: str | None = None
    i = open_idx
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def make(rule_id: str, title: str, severity: str, confidence: float, file: str, line: int,
         message: str, *, cwe: str | None, owasp: str | None, reasoning: str,
         remediation: str, impact: str, nist: str | None = None, mitre: str | None = None,
         evidence: list[str] | None = None, category: str | None = None,
         language: str = "") -> Finding:
    return Finding(
        rule_id=rule_id, category=category, title=title, severity=severity,
        confidence=confidence, cwe=cwe, owasp=owasp, file=file, line=line,
        language=language, message=message, reasoning=reasoning,
        remediation=remediation, impact=impact, nist=nist, mitre=mitre,
        evidence=evidence or [f"{file}:{line}"],
    ).finalize()


# A broad, deliberately generic "does *some* guard-shaped call happen here"
# signal — not a fixed catalog of known sanitizers (that's catalog.py's job),
# a population-comparison / adversarial-review heuristic. Used by siblings.py
# (is this call site an outlier among its guarded siblings) and
# agent/adversary.py (does a compensating control exist near a confirmed
# hypothesis that the specific deterministic check for its kind didn't look
# for). Shared in one place so a widened definition (e.g. adding "within"/
# "contain"/"normaliz" after a real false positive) benefits every caller at
# once instead of drifting across independent copies.
GUARD_VERB = re.compile(
    r"(?i)\b(validat\w*|sanitiz\w*|escap\w*|authoriz\w*|permission\w*|approv\w*|"
    r"allow(ed|list)?\w*|scop\w*|restrict\w*|verif(y|ied)\w*|guard\w*|check\w*|"
    r"ensure\w*|confirm\w*|assert\w*|privateip|is_?internal\w*|ssrf\w*|"
    r"blocklist\w*|denylist\w*|whitelist\w*|blacklist\w*|within\w*|contain\w*|"
    r"normaliz\w*)\b"
)


def snippet(text: str, index: int, width: int = 140) -> str:
    """The source line containing `index`, trimmed — evidence, never a value."""
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return re.sub(r"\s+", " ", text[start: end if end != -1 else len(text)]).strip()[:width]
