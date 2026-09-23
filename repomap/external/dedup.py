"""Cross-engine deduplication: fold external findings into RepoMap's native
list, or attribute them as engines agreeing with each other, rather than
reporting the same vulnerability two or three times.

Match key: same file + same correlation `category` + lines within `WINDOW` of
each other, **and the incoming finding's engine isn't already represented on
the candidate target**. `category` is `finding.category` if set (external) else
`finding.rule_id` (native — the rule id already *is* the category there).

    native flow + external match  -> native finding stays primary, confidence
                                      bumped, `engines` gains the external name
    two external engines agree    -> the first becomes primary, same bump
    external-only                 -> reported standalone at the engine's own
                                      (uncorroborated) confidence — never
                                      boosted, per the "scanner confidence only"
                                      rule.

The same-engine exclusion matters because `category` falls back to the
engine's own rule id being absent from its correlation table (e.g. Bandit's
B104 "bind all interfaces" and B201 "flask debug true" both fall back to
category "other" — two genuinely different issues, not two reports of one).
Without it, two distinct findings from one engine landing on the same or a
nearby line silently collapse into one and the second is lost outright —
confirmed live against Checkov, which reports both CKV_DOCKER_2 (missing
HEALTHCHECK) and CKV_DOCKER_3 (runs as root) on the same Dockerfile line
range; before this guard, CKV_DOCKER_3 vanished from the report entirely.
This function's job is cross-engine corroboration ("two tools agree"), never
same-engine consolidation ("this tool said two things here").
"""
from __future__ import annotations

from ..model import Finding

#: line-number tolerance for "the same location" across engines that count
#: lines slightly differently (e.g. decorator line vs. call line).
WINDOW = 2

#: confidence bump when a second independent engine corroborates a finding.
#: Capped so agreement nudges confidence, it never manufactures certainty.
CORROBORATION_BONUS = 0.15
_CAP = 0.97


def _category(f: Finding) -> str:
    return f.category or f.rule_id


def merge(native: list[Finding], external: list[Finding]) -> list[Finding]:
    merged: list[Finding] = list(native)
    standalone: list[Finding] = []

    for ext in external:
        ext_engine = ext.engines[0]
        target = next((m for m in merged
                       if m.file == ext.file and _category(m) == _category(ext)
                       and abs(m.line - ext.line) <= WINDOW
                       and ext_engine not in m.engines), None)
        if target is None:
            target = next((s for s in standalone
                           if s.file == ext.file and _category(s) == _category(ext)
                           and abs(s.line - ext.line) <= WINDOW
                           and ext_engine not in s.engines), None)
        if target is None:
            standalone.append(ext)
            continue
        _corroborate(target, ext)

    merged.extend(standalone)
    from .. import rules as _rules
    merged.sort(key=lambda f: (-_rules.SEV_ORDER.index(f.severity), -f.confidence))
    return merged


def _corroborate(primary: Finding, other: Finding) -> None:
    new_engines = [e for e in other.engines if e not in primary.engines]
    if new_engines:
        primary.engines = primary.engines + new_engines
        primary.confidence = round(min(_CAP, primary.confidence + CORROBORATION_BONUS), 3)
    for ev in other.evidence:
        if ev not in primary.evidence:
            primary.evidence.append(ev)
    if not primary.cwe and other.cwe:
        primary.cwe = other.cwe
    if not primary.owasp and other.owasp:
        primary.owasp = other.owasp
