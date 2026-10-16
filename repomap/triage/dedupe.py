"""Deterministic deduplication of findings that report the SAME logical issue, without losing any of them.

Two findings are one logical issue only when ALL of these hold:
  * same file,
  * same rule family (`families.rule_family`: the class of defect, the same whichever engine reported it),
  * overlapping line ranges (within `SLACK` lines, because engines disagree about which line of a statement is "the" line),
  * the same history status (a secret in a past commit and the same text still in the working tree are two facts).

Same file plus nearby line is NOT enough: two different defects on neighbouring lines have different families and stay apart. Anything this
module declines to merge is left to the later, model-assisted step in the pre-filter, which can only merge findings the families do not
already separate by rule.

The absorbed findings are never discarded: each is kept on the primary as provenance (scanner, rule, severity, line, message), the primary's
`engines` list grows, and missing CWE/OWASP/evidence are filled in from the absorbed reports. So "Semgrep + Bandit + RepoMap" is one finding
with three sources.
"""
from __future__ import annotations

from .families import rule_family
from .schema import ORIGIN_SCANNER, Finding

SLACK = 2
_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CONF = {"high": 2, "medium": 1, "low": 0}
#: which engine's report to keep as the primary when several agree: the one with the richest evidence first (a taint path beats a pattern)
_ENGINE = {"repomap": 4, "semgrep": 3, "checkov": 2, "bandit": 2, "gitleaks": 1, "attack_surface": 0}


def family_of(f: Finding) -> str:
    return rule_family(f.scanner, f.rule_id, f.category)


def _key(f: Finding) -> tuple:
    hist = f.metadata.get("history")
    return (f.file, family_of(f), bool(hist), (f.metadata.get("commit") or "") if hist else "")


def _overlap(a: Finding, b: Finding) -> bool:
    return a.line_start - SLACK <= b.line_end and b.line_start - SLACK <= a.line_end


def primary_of(group: list[Finding]) -> Finding:
    """The report that represents the group. A scanner's report outranks an attack-surface nomination (which says only "look here"), so
    a finding both discovered keeps the scanner's evidence and gains the nomination as provenance; among equals the existing order holds."""
    return max(group, key=lambda f: (1 if ORIGIN_SCANNER in f.origins else 0, _SEV.get(f.severity, 0), _CONF.get(f.confidence, 0), _ENGINE.get(f.scanner, 0),
                                     1 if "tainted" in f.rule_id or f.metadata.get("sink") else 0))


def cluster_duplicates(findings: list[Finding]) -> list[list[Finding]]:
    """Groups of findings that are one logical issue (singletons included), each group in a stable order."""
    buckets: dict[tuple, list[Finding]] = {}
    for f in findings:
        buckets.setdefault(_key(f), []).append(f)
    groups: list[list[Finding]] = []
    for members in buckets.values():
        members = sorted(members, key=lambda f: (f.line_start, f.line_end, f.scanner, f.rule_id))
        parent = list(range(len(members)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                if _overlap(members[i], members[j]):
                    parent[find(j)] = find(i)
        by_root: dict[int, list[Finding]] = {}
        for i, f in enumerate(members):
            by_root.setdefault(find(i), []).append(f)
        groups.extend(by_root.values())
    return groups


def absorb(primary: Finding, other: Finding) -> None:
    """Fold `other` into `primary` as provenance, without losing anything it knew."""
    primary.provenance.append({"scanner": other.scanner, "rule_id": other.rule_id, "id": other.id, "severity": other.severity,
                               "line": other.line_start, "message": other.message[:200], "family": family_of(other),
                               "engines": list(other.engines), "origins": list(other.origins)})
    for o in other.origins:                                    # scanner-only / agent-only / both is a property of the merged finding
        if o not in primary.origins:
            primary.origins.append(o)
    for e in other.engines:
        if e not in primary.engines:
            primary.engines.append(e)
    primary.cwe = primary.cwe or other.cwe
    primary.owasp = primary.owasp or other.owasp
    for ev in other.evidence:
        if ev not in primary.evidence and len(primary.evidence) < 12:
            primary.evidence.append(ev)
    for k, v in other.metadata.items():                        # keep a detector's structured facts (source, sink, flow) if the primary lacks them
        primary.metadata.setdefault(k, v)
    for p in other.provenance:
        primary.provenance.append(p)
    other_score = other.confidence_score
    if other_score is not None and (primary.confidence_score is None or other_score > primary.confidence_score):
        primary.confidence_score = other_score
