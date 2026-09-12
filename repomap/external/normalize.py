"""Shared helpers for turning one engine's native output into
:class:`repomap.model.Finding` — kept out of each adapter so the mapping
tables are easy to audit and extend in one place."""
from __future__ import annotations

from ..model import Finding, SEVERITY

#: engine confidence word -> a scanner-only confidence float. Pattern-based
#: external findings never claim the certainty of a proven RepoMap taint path
#: (see rules.py `score()` for that scale) — this is deliberately capped.
CONFIDENCE_WORD = {"critical": 0.85, "high": 0.75, "error": 0.7,
                   "medium": 0.55, "warning": 0.5,
                   "low": 0.35, "info": 0.2}

SEVERITY_WORD = {
    "critical": "critical", "error": "high", "high": "high",
    "warning": "medium", "medium": "medium",
    "info": "low", "note": "low", "low": "low",
}


def severity_of(word: str | None, default: str = "medium") -> str:
    s = SEVERITY_WORD.get((word or "").lower(), default)
    return s if s in SEVERITY else default


def confidence_of(word: str | None, default: float = 0.5) -> float:
    return CONFIDENCE_WORD.get((word or "").lower(), default)


def make_finding(
    *, engine: str, rule_id: str, category: str, title: str, severity: str,
    confidence: float, file: str, line: int, language: str, message: str,
    cwe: str | None = None, owasp: str | None = None, evidence: list[str] | None = None,
    reasoning: str = "", remediation: str = "",
) -> Finding:
    """One call site every adapter uses — guarantees the `<engine>:<rule>`
    namespacing and the `engines=[engine]` attribution."""
    return Finding(
        rule_id=f"{engine}:{rule_id}", title=title, severity=severity,
        confidence=round(confidence, 3), cwe=cwe, owasp=owasp,
        file=file, line=max(1, line), language=language, message=message,
        evidence=evidence or [f"{file}:{line}"], reasoning=reasoning,
        remediation=remediation, category=category, engines=[engine],
    ).finalize()
