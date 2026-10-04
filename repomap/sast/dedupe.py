"""Merging findings that several investigators reported about the same vulnerability.

"Missing authorization on /admin/export", "authenticated user can export another user's data" and "IDOR in
the export endpoint" are one vulnerability. Similarity combines where the evidence is (overlapping file/line
ranges), the symbols named, the endpoint in the attack path, and the wording; a borderline pair can be
adjudicated by a model (`judge`), and a pair that shares no location is never merged on wording alone unless
the wording is very close.
"""
from __future__ import annotations

import re
from typing import Callable

from .schema import AgentFinding, Evidence, rank

_STOP = {"the", "and", "for", "with", "that", "this", "from", "into", "without", "when", "which", "are", "can", "not",
         "any", "all", "via", "has", "have", "does", "its", "their", "than", "then", "also", "only", "but", "may"}
_ENDPOINT = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|ALL)\s+(/[\w/{}:.<>*-]*)")


def tokens(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z][a-z0-9_]{3,}", (text or "").lower()) if w not in _STOP}


def _jacc(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def _overlap(a: Evidence, b: Evidence, slack: int = 20) -> bool:
    if a.file != b.file:
        return False
    if not (a.start_line and b.start_line):
        return True
    return a.start_line - slack <= (b.end_line or b.start_line) and b.start_line - slack <= (a.end_line or a.start_line)


def endpoints(f: AgentFinding) -> set[str]:
    return {f"{m} {p}" for m, p in _ENDPOINT.findall(" ".join([f.title, f.description, *f.attack_path]))}


def similarity(a: AgentFinding, b: AgentFinding) -> float:
    loc = 1.0 if any(_overlap(x, y) for x in a.evidence for y in b.evidence) else 0.0
    files = _jacc({e.file for e in a.evidence}, {e.file for e in b.evidence})
    sym = _jacc({e.symbol for e in a.evidence if e.symbol}, {e.symbol for e in b.evidence if e.symbol})
    ep = 1.0 if endpoints(a) & endpoints(b) else 0.0
    words = _jacc(tokens(a.title + " " + a.description), tokens(b.title + " " + b.description))
    cat = 1.0 if a.category and a.category == b.category else 0.0
    return round(0.35 * loc + 0.1 * files + 0.15 * sym + 0.15 * ep + 0.2 * words + 0.05 * cat, 3)


def same_vulnerability(a: AgentFinding, b: AgentFinding, judge: Callable[[AgentFinding, AgentFinding], bool] | None = None,
                       threshold: float = 0.55, borderline: float = 0.35) -> bool:
    s = similarity(a, b)
    shares_location = any(_overlap(x, y) for x in a.evidence for y in b.evidence)
    if s >= threshold and (shares_location or endpoints(a) & endpoints(b)):
        return True
    if shares_location and a.category and a.category == b.category and s >= 0.4:
        return True                      # same defect class on the same code: different words, same vulnerability
    if s >= 0.75:                                           # near-identical wording without a shared location
        return True
    if borderline <= s < threshold and judge is not None:
        return bool(judge(a, b))
    return False


def _best(items: list[AgentFinding]) -> AgentFinding:
    return max(items, key=lambda f: (rank(f.verdict), f.confidence, len(f.evidence), len(f.attack_path)))


def merge_group(items: list[AgentFinding]) -> AgentFinding:
    base = _best(items)
    merged = AgentFinding(**{**base.__dict__})
    seen = {(e.file, e.start_line, e.end_line) for e in merged.evidence}
    merged.evidence = list(base.evidence)
    sources = set(base.sources)
    for f in items:
        sources |= set(f.sources)
        for e in f.evidence:
            k = (e.file, e.start_line, e.end_line)
            if k not in seen:
                seen.add(k)
                merged.evidence.append(e)
        if len(f.description) > len(merged.description) * 1.4:
            merged.description = f.description
        if not merged.impact and f.impact:
            merged.impact = f.impact
        if not merged.recommendation and f.recommendation:
            merged.recommendation = f.recommendation
    merged.sources = sorted(sources)
    merged.related = sorted({r for f in items for r in f.related})
    merged.origin = "candidate" if any(f.origin == "candidate" for f in items) else merged.origin
    merged.confidence = max(f.confidence for f in items)
    return merged.finalize()


def merge(findings: list[AgentFinding], judge: Callable[[AgentFinding, AgentFinding], bool] | None = None
          ) -> tuple[list[AgentFinding], int]:
    """(merged findings, how many duplicates were folded in). Order is stable."""
    n = len(findings)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(n):
        for j in range(i + 1, n):
            if find(i) != find(j) and same_vulnerability(findings[i], findings[j], judge):
                parent[find(j)] = find(i)
    groups: dict[int, list[AgentFinding]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(find(i), []).append(f)
    out = [merge_group(g) if len(g) > 1 else g[0] for g in groups.values()]
    return out, n - len(out)
