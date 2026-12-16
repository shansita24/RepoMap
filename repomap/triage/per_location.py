"""Per-location verification of a grouped root-cause finding (Gap G1).

A GROUPABLE family collapses N same-severity findings of one defect class into a single representative that the
hypothesis + adversarial verifier investigate in full (`precision.group_repeatable`). Before this module the other
locations were dropped `GROUPED` and the report said they were "NOT individually verified": a real variation at a
non-representative location went unseen.

This module gives every affected location its own evidence and verification status *cheaply*, without re-running a
full independent investigation per sibling:

  * the representative's own verdict and evidence are recorded as the first affected location (`verified`);
  * each sibling's flagged code is re-read from disk as a verbatim quote and checked like any other evidence
    (`sast.schema.verify_evidence`, the same machinery the hypothesis and verifier stages use);
  * a sibling whose flagged code is structurally identical to the representative INHERITS its verdict, marked
    `validated_by_pattern` (never silently "confirmed") with its evidence attached — one root cause, verified once;
  * a sibling that MATERIALLY differs (different code, so possibly a different guard context) gets at most one
    bounded model call, when a checker and budget are supplied, and is marked `verified_individually`; with no
    budget it stays `unverified` with the reason — it is never silently folded into the representative's verdict.

The module is deterministic except for the optional `model_check` callback, which the pipeline wires to a single
bounded verifier pass and which tests inject directly. It reads the repository read-only and decides nothing about
severity or family here; it only records status and evidence the report layer renders.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..sast.schema import Evidence, safe_path, verify_evidence
from .schema import Finding, FindingAnalysis

#: the representative, carrying its own full verification_status (confirmed | refuted | inconclusive | ...)
STATUS_REPRESENTATIVE = "verified"
#: structurally identical to the representative: inherits its verdict, evidence attached
STATUS_INHERITED = "validated_by_pattern"
#: materially differs from the representative and was checked on its own with a bounded model call
STATUS_INDIVIDUAL = "verified_individually"
#: differs from the representative and could not be checked (no checker, no budget, or unreadable code)
STATUS_UNVERIFIED = "unverified"

_WS = re.compile(r"\s+")


def _norm(s: str) -> str:
    return _WS.sub(" ", (s or "")).strip()


def _flagged_text(repo: Path, file: str, start: int, end: int) -> str | None:
    """The code at `file:start-end`, read from disk, or None when the file or lines do not exist."""
    p = safe_path(repo, file)
    if p is None:
        return None
    try:
        lines = p.read_text("utf-8", "replace").splitlines()
    except OSError:
        return None
    s = max(int(start or 0), 1)
    e = max(int(end or s), s)
    if s > len(lines):
        return None
    return "\n".join(lines[s - 1:min(e, len(lines))])


def _evidence(repo: Path, file: str, start: int, end: int, quote: str, reason: str) -> dict:
    """One evidence item for a location, verified against disk the same way every other stage verifies evidence."""
    ev = Evidence(file, int(start or 0), int(end or start or 0), reason=reason, quote=(quote or "")[:200])
    verify_evidence(repo, ev)
    return {"file": ev.file, "start_line": ev.start_line, "end_line": ev.end_line, "quote": ev.quote,
            "reason": ev.reason, "verified": ev.verified, "problem": ev.problem}


def _loc_parts(location: str) -> tuple[str, int, int]:
    """`path/to/file.py:12-15` -> (path, 12, 15); tolerant of a missing range."""
    file, _, rng = (location or "").rpartition(":")
    if not file:
        return location or "", 0, 0
    a, _, b = rng.partition("-")
    try:
        start = int(a)
        end = int(b) if b else start
    except ValueError:
        return location, 0, 0
    return file, start, end


def affected_locations(rep: Finding, a: FindingAnalysis, repo: Path, by_id: dict,
                       *, model_check=None, max_model_checks: int = 0) -> list[dict]:
    """Build the per-location record for a grouped representative `rep` with analysis `a`.

    `by_id` maps finding id -> Finding (so a sibling's exact lines and snippet are available). `model_check(finding)`
    is the optional bounded check for a materially-different location; at most `max_model_checks` of them are made,
    and each must return a dict `{status, reason, evidence?}` or a falsey value (no verdict). Returns a list of
    location records, the representative first.
    """
    group = rep.metadata.get("group") or []
    rep_text = _flagged_text(repo, rep.file, rep.line_start, rep.line_end)
    rep_norm = _norm(rep_text if rep_text is not None else rep.snippet)
    rep_status = a.verification_status or (a.state or "").lower()
    checks_left = max_model_checks if model_check is not None else 0
    out: list[dict] = []
    for g in group:
        fid = g.get("id")
        sib = by_id.get(fid)
        location = g.get("location") or (sib.normalized_location if sib else "")
        if sib is not None:
            file, start, end = sib.file, sib.line_start, sib.line_end
        else:
            file, start, end = _loc_parts(location)
        text = _flagged_text(repo, file, start, end)
        quote = _norm(text if text is not None else (sib.snippet if sib else "")).split("\n", 1)[0]
        entry = {"location": location, "finding_id": fid, "scanner": g.get("scanner"), "rule_id": g.get("rule_id"),
                 "severity": g.get("severity"), "verification_status": "", "note": "",
                 "evidence": [_evidence(repo, file, start, end, quote, "the flagged code at this location")] if quote else []}
        if fid == rep.id:
            entry["verification_status"] = STATUS_REPRESENTATIVE
            entry["verdict"] = rep_status
            entry["note"] = "the representative location, investigated in full"
            out.insert(0, entry)
            continue
        if text is None:
            entry["verification_status"] = STATUS_UNVERIFIED
            entry["note"] = "the flagged code could not be read at this location"
        elif _norm(text) == rep_norm:
            entry["verification_status"] = STATUS_INHERITED
            entry["inherits"] = rep_status
            entry["note"] = f"structurally identical to the representative ({rep.normalized_location}); inherits its verdict"
        elif checks_left > 0 and sib is not None:
            checks_left -= 1
            res = None
            try:
                res = model_check(sib)
            except Exception:                              # a bounded check must never lose the run; the location stays unverified with the reason
                res = None
            if res:
                entry["verification_status"] = STATUS_INDIVIDUAL
                entry["verdict"] = res.get("status") or ""
                entry["note"] = (res.get("reason") or "individually verified")[:400]
                entry["evidence"].extend(res.get("evidence") or [])
            else:
                entry["verification_status"] = STATUS_UNVERIFIED
                entry["note"] = "differs from the representative; the bounded check produced no verdict"
        else:
            entry["verification_status"] = STATUS_UNVERIFIED
            entry["note"] = ("differs from the representative and was not individually verified "
                             "(the bounded per-location check budget was spent)" if model_check is not None
                             else "differs from the representative and was not individually verified")
        out.append(entry)
    return out


def location_status_counts(locations: list[dict]) -> dict:
    """How many affected locations fell into each status, for the report's per-location breakdown."""
    counts: dict[str, int] = {}
    for loc in locations or []:
        s = loc.get("verification_status") or "unknown"
        counts[s] = counts.get(s, 0) + 1
    return counts
