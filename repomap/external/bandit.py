"""Bandit adapter — Python-specific pattern-based security linter.

Fully local, no network. Bandit exits non-zero when it finds issues (that is
not a failure) so success is judged by "did stdout parse as Bandit JSON",
never by exit code.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ..model import Finding
from .base import ExternalScanner, rel
from .normalize import make_finding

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
               config: str | None) -> tuple[list[Finding], int | None]:
        cmd = [self.binary, "-r", str(repo), "-f", "json", "-q"]
        if config:
            cmd += ["-c", config]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            if proc.returncode not in (0, 1):
                raise RuntimeError((proc.stderr or "no output")[:300])
            return [], proc.returncode
        return [_to_finding(repo, r) for r in data.get("results", [])], proc.returncode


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
