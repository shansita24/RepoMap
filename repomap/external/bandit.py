"""Bandit adapter — Python-specific pattern-based security linter.

Fully local, no network. Bandit exits non-zero when it finds issues (that is
not a failure) so success is judged by "did stdout parse as Bandit JSON",
never by exit code.

Bandit is given RepoMap's own **discovered file list**, never `-r <repo>`
directly. `bandit -r` walks the raw filesystem and does not honour
`.gitignore` — a repo with a committed-but-gitignored virtualenv
(`env/`, `venv/`, `.venv/`) makes it recurse into tens of thousands of
installed-package files and time out without reporting anything. RepoMap's
own `discovery.discover_files()` is git-aware (or, outside a git repo, skips
the same vendor/venv directory names — see `discovery.VENDOR`/`plan.py`), so
handing it that exact file list keeps Bandit's scope identical to every other
analyzer here and makes it fast and deterministic regardless of what's sitting
un-ignored on disk.
"""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from ..discovery import discover_files
from ..languages import detect_language
from ..model import Finding
from .base import ExternalScanner, rel
from .normalize import make_finding

#: keep well under Windows' ~8K default / ~32K hard command-line limit
#: regardless of path length, and avoid one pathological repo making a single
#: subprocess call run forever.
_CHUNK = 400

# Bandit test_id -> shared correlation category (repomap rule-id vocabulary).
# Unmapped ids fall back to "other" — still reported, just not correlated.
_CATEGORY = {
    "B102": "code-injection", "B307": "code-injection", "B322": "code-injection",
    "B602": "command-injection", "B603": "command-injection",
    "B604": "command-injection", "B605": "command-injection",
    "B606": "command-injection", "B607": "command-injection",
    "B609": "command-injection",
    "B301": "insecure-deserialization", "B302": "insecure-deserialization",
    "B403": "insecure-deserialization", "B506": "insecure-deserialization",
    "B614": "insecure-deserialization",
    "B303": "weak-crypto", "B304": "weak-crypto", "B305": "weak-crypto",
    "B324": "weak-crypto", "B413": "weak-crypto",
    "B105": "hardcoded-secret", "B106": "hardcoded-secret", "B107": "hardcoded-secret",
    "B608": "sqli",
    "B310": "ssrf", "B410": "ssrf",
    "B108": "path-traversal", "B306": "path-traversal",
    "B701": "template-injection",
}

_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
#: Bandit's own confidence word -> scanner-only confidence float (see
#: normalize.CONFIDENCE_WORD for the shared scale this mirrors).
_CONF = {"HIGH": 0.75, "MEDIUM": 0.55, "LOW": 0.35}


class BanditScanner(ExternalScanner):
    name = "bandit"
    binary = "bandit"

    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None, int | None]:
        targets = _python_files(repo)
        if not targets:
            # nothing for bandit to even attempt -- a legitimate "not
            # applicable" (e.g. a non-Python repo), not a silent failure,
            # so this must never trip `suspicious`.
            return [], 0, None
        findings: list[Finding] = []
        code = 0
        scanned = 0
        remaining = float(timeout)
        for i in range(0, len(targets), _CHUNK):
            chunk = targets[i:i + _CHUNK]
            cmd = [self.binary, "-f", "json", "-q"]
            if config:
                cmd += ["-c", config]
            cmd += chunk
            started = time.time()
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=max(1, remaining))
            remaining = max(1.0, remaining - (time.time() - started))
            try:
                data = json.loads(proc.stdout)
            except ValueError:
                raise RuntimeError(f"bandit produced no JSON (exit {proc.returncode}): {(proc.stderr or 'no output').strip()[-300:]}")
            code = proc.returncode
            for r in data.get("results", []):
                findings.append(_suppress_if_inert(repo, _to_finding(repo, r)))
            # data["metrics"] is bandit's own per-file confirmation (plus a
            # "_totals" key to exclude) -- confirmed live, a real
            # tool-reported count, not an echo of what we handed it.
            scanned += sum(1 for k in data.get("metrics", {}) if k != "_totals")
        # we know targets exist (checked above); if bandit confirms
        # touching none of them despite being handed real files, that's
        # the unambiguous "ran but did nothing" signature.
        return findings, code, scanned


_SHAPE_ONLY_RULES = {"bandit:B603", "bandit:B607"}       # fire on any subprocess call, whatever reaches it


def _suppress_if_inert(repo: Path, f: Finding) -> Finding:
    """B603/B607 are shape rules. When the code itself proves the call inert (see noise.inert_subprocess_call) the finding is kept for audit
    but marked suppressed, with the proof as its reasoning."""
    if f.rule_id not in _SHAPE_ONLY_RULES:
        return f
    from ..noise import inert_subprocess_call
    try:
        lines = (repo / f.file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return f
    why = inert_subprocess_call(lines, f.line)
    if why:
        f.status = "suppressed"
        f.reasoning = f"{f.reasoning} Suppressed: {why}".strip()
    return f


def _python_files(repo: Path) -> list[str]:
    """RepoMap's own (git-aware, vendor-excluding) file list, filtered to
    Python — the same set the native `python-ast` analyzer sees."""
    out = []
    for relpath in discover_files(repo):
        posix = relpath.as_posix()
        if detect_language(posix) == "python":
            out.append(str(repo / relpath))
    return out


def _to_finding(repo: Path, r: dict) -> Finding:
    test_id = r.get("test_id", "B000")
    file = rel(repo, r.get("filename", ""))
    line = int(r.get("line_number") or (r.get("line_range") or [1])[0])
    cwe = r.get("issue_cwe") or {}
    return make_finding(
        engine="bandit", rule_id=test_id, category=_CATEGORY.get(test_id, "other"),
        title=r.get("test_name", test_id).replace("_", " "),
        severity=_SEV.get(r.get("issue_severity", "MEDIUM"), "medium"),
        confidence=_CONF.get(r.get("issue_confidence", "MEDIUM"), 0.5),
        file=file, line=line, language="python",
        message=r.get("issue_text", ""),
        cwe=f"CWE-{cwe['id']}" if cwe.get("id") else None,
        evidence=[f"{file}:{line} — {r.get('issue_text','')[:120]}"],
        reasoning=f"Bandit {test_id} ({r.get('issue_confidence','?')} confidence pattern match).",
        remediation=r.get("more_info", ""),
    )
