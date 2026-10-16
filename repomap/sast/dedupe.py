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


def explain_same(a: AgentFinding, b: AgentFinding, judge: Callable[[AgentFinding, AgentFinding], bool] | None = None,
                 threshold: float = 0.55, borderline: float = 0.35) -> tuple[bool, str]:
    """(same underlying defect?, why). Related is not the same: findings of different security families are never
    merged, and sharing a file, endpoint or category is not by itself enough."""
    if a.family and b.family and a.family != b.family:
        return False, f"different security families ({a.family} / {b.family})"
    s = similarity(a, b)
    shares_location = any(_overlap(x, y) for x, y in ((x, y) for x in a.evidence for y in b.evidence))
    shares_endpoint = bool(endpoints(a) & endpoints(b))
    words = _jacc(tokens(a.title + " " + a.description), tokens(b.title + " " + b.description))
    if s >= 0.75:
        return True, f"near-identical (similarity {s})"
    if s >= threshold and (shares_location or shares_endpoint):
        if judge is not None and words < 0.3:
            return bool(judge(a, b)), f"judge decided (similarity {s}, thin wording overlap {words:.2f})"
        return True, f"same place and same wording (similarity {s})"
    if shares_location and a.category and a.category == b.category and s >= 0.4:
        if judge is not None:
            return bool(judge(a, b)), f"judge decided (same class on same code, similarity {s})"
        return words >= 0.2, f"same class on same code, wording overlap {words:.2f}"
    if borderline <= s < threshold and judge is not None:
        return bool(judge(a, b)), f"judge decided (borderline similarity {s})"
    return False, f"different defects (similarity {s})"


def same_vulnerability(a: AgentFinding, b: AgentFinding, judge: Callable[[AgentFinding, AgentFinding], bool] | None = None,
                       threshold: float = 0.55, borderline: float = 0.35) -> bool:
    return explain_same(a, b, judge, threshold, borderline)[0]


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


def merge(findings: list[AgentFinding], judge: Callable[[AgentFinding, AgentFinding], bool] | None = None,
          log: list | None = None) -> tuple[list[AgentFinding], int]:
    """(merged findings, how many duplicates were folded in). Order is stable. Every pair decision that touched a
    shared location or endpoint is appended to `log` (merged or kept apart), for audit."""
    n = len(findings)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(n):
        for j in range(i + 1, n):
            if find(i) == find(j):
                continue
            same, why = explain_same(findings[i], findings[j], judge)
            if log is not None and (same or similarity(findings[i], findings[j]) >= 0.3):
                log.append({"a": findings[i].title[:90], "b": findings[j].title[:90], "same": same, "why": why})
            if same:
                parent[find(j)] = find(i)
    groups: dict[int, list[AgentFinding]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(find(i), []).append(f)
    out = [merge_group(g) if len(g) > 1 else g[0] for g in groups.values()]
    return out, n - len(out)
