"""Adversarial verification: run AFTER a hypothesis is deterministically
`confirmed`, whose only job is to actively look for a reason it's WRONG.

`validator.py` answers "does the evidence this hypothesis already cites still
exist" — an existence check. It was never asked "is there a compensating
control this specific check doesn't know to look for." That gap is exactly
the shape of every false positive found comparing RepoMap's output against
independent manual reviews this project has done: a value correctly reduced
to a bare filename via `path.basename` still read as unsanitised; a
containment check applied as `if (!isWithin(...)) throw`, not a value
transform, was invisible to the taint engine by construction. Those were
fixed one at a time, for one rule each, after a human found them by hand.
This module is the general version: before a hypothesis is allowed to stay
`confirmed`, actively search for the same *class* of thing near it.

Two tiers, in order:

1. **Deterministic** (`deterministic_challenge`) — always runs, no LLM
   needed. Searches a window of source text near the hypothesis's own
   location for a guard-shaped call (`rulekit.GUARD_VERB`) — broader than any
   fixed sanitizer catalog on purpose, so it catches a repo's own oddly-named
   validator, not just the ones already in `catalog.py`.
2. **LLM-driven** (`llm_challenge`) — only when a real provider is
   configured, and only after the deterministic pass found nothing. The
   model is explicitly instructed to argue AGAINST the claim using only the
   facts given, and told not to manufacture a concern to seem thorough. Its
   verdict can downgrade a hypothesis only when it names a specific
   file:line that a DETERMINISTIC re-check (`validator.check_location`)
   confirms exists — an ungrounded "I have a concern" with no checkable
   claim is recorded for transparency but changes nothing. Same trust
   boundary as `_finalize_ai_lead` in investigator.py and every other
   LLM-touching path in this project: the LLM proposes, disk facts decide.

A hypothesis this downgrades moves from `confirmed` to `insufficient` (a
plausible counter-signal was found, not proof of innocence) with
`rejected_reason` naming what was found — never silently dropped, so a human
reading the record sees exactly why a lead didn't make it to the end.
"""
from __future__ import annotations

import json

from . import validator
from .hypotheses import Hypothesis
from .llm import LLM, NullLLM
from ..query import Query
from ..rulekit import GUARD_VERB

_WINDOW = 15   # lines of context searched around the challenged location

_ADVERSARY_SYSTEM = (
    "You are an adversarial verifier reviewing a security finding before it is reported to a "
    "developer. Your ONLY job is to find a concrete, specific reason this claim might be "
    "WRONG — a compensating control, a misread flow, a check performed elsewhere in the code "
    "shown. Use ONLY the facts given below; never invent a file, line, function name or "
    "control that is not visible in what you were given. If you genuinely see no reason to "
    "doubt the claim, say so plainly — manufacturing a concern to look thorough is worse than "
    "finding nothing. Reply with ONLY a JSON object, no prose, no markdown fences: "
    '{"verdict": "survives" | "concern", "reason": "one sentence", '
    '"check_file": "path or null", "check_line": integer or null}. '
    'If verdict is "concern", check_file and check_line MUST point at a specific place in the '
    "facts given below — a concern with no location will be ignored, so only raise one you can "
    "point at.")


def _target_location(q: Query, h: Hypothesis) -> tuple[str, int] | None:
    """Best-effort file:line for this hypothesis, however its `kind` encodes
    it — a raw location, an endpoint key resolved to its handler, or a
    finding_id resolved via the store."""
    if ":" in h.target:
        path, _, ln = h.target.rpartition(":")
        if ln.isdigit() and path:
            return path, int(ln)
    if h.kind == "missing-authorization":
        for e in q.get_endpoints():
            if f"{e['method']} {e['path']}" == h.target:
                return e["file"], e["line"]
    if h.finding_id:
        d = q.explain_finding(h.finding_id)
        if d and d.get("file") and d.get("line"):
            return d["file"], d["line"]
    return None


def deterministic_challenge(q: Query, h: Hypothesis) -> tuple[bool, str] | None:
    """None when there's nothing to challenge (no resolvable location) —
    distinct from `(False, ...)`, which means "challenged and survived"."""
    loc = _target_location(q, h)
    if loc is None:
        return None
    file, line = loc
    snip = q.snippet(file, line, context=_WINDOW)
    if "error" in snip or not snip.get("lines"):
        return None
    body = "\n".join(l["text"] for l in snip["lines"])
    m = GUARD_VERB.search(body)
    if m:
        return True, (f"a guard-shaped term ('{m.group(0)}') appears within {_WINDOW} lines "
                      f"of {file}:{line} that this hypothesis's own check didn't look for")
    return False, f"no guard-shaped term found within {_WINDOW} lines of {file}:{line}"


def llm_challenge(q: Query, llm: LLM, h: Hypothesis) -> dict | None:
    """None when no real LLM is configured, or the call/parse failed (never
    raises, same convention as every other LLM path). Otherwise a dict with
    at least `verdict`; `grounded` is set True only when a cited concern's
    location was independently re-verified on disk."""
    if isinstance(llm, NullLLM) or getattr(llm, "name", "null") == "null":
        return None
    loc = _target_location(q, h)
    snippet_text = ""
    if loc:
        snip = q.snippet(loc[0], loc[1], context=_WINDOW)
        if "lines" in snip:
            snippet_text = "\n".join(f"{l['n']}: {l['text']}" for l in snip["lines"])
    payload = (f"Claim: {h.statement}\nTarget: {h.target}\nKind: {h.kind}\n\n"
              f"Evidence already collected:\n" + "\n".join(f"- {e}" for e in h.evidence[:20]) +
              (f"\n\nSource near the target:\n{snippet_text}" if snippet_text else ""))
    try:
        raw = llm.converse(_ADVERSARY_SYSTEM, payload)
        if not raw:
            return None
        verdict = json.loads(raw.strip().removeprefix("```json").removeprefix("```")
                             .removesuffix("```").strip())
        if not isinstance(verdict, dict) or verdict.get("verdict") not in ("survives", "concern"):
            return None
    except Exception:
        return None
    verdict["grounded"] = False
    if verdict["verdict"] == "concern":
        cf, cl = verdict.get("check_file"), verdict.get("check_line")
        if isinstance(cf, str) and isinstance(cl, int) and validator.check_location(q, cf, cl):
            verdict["grounded"] = True
    return verdict


def deterministic_only(q: Query, h: Hypothesis) -> None:
    """Just the deterministic tier — no LLM call, so safe to run inline,
    mid-loop, without touching a caller's own conversational turn budget
    (the dynamic ReAct loop uses this for exactly that reason; see
    `llm_only` for the second tier it runs separately, once, at the end).
    No-op unless `h.status == "confirmed"`."""
    if h.status != "confirmed":
        return
    det = deterministic_challenge(q, h)
    if det is None:
        return
    found, why = det
    h.evidence.append(f"adversarial check (deterministic): {why}")
    if found:
        h.status, h.rejected_reason = "insufficient", f"adversarial check: {why}"
        h.confidence = round(h.confidence * 0.4, 3)


def llm_only(q: Query, llm: LLM, h: Hypothesis) -> None:
    """Just the LLM tier. No-op unless `h.status == "confirmed"` — including
    when `deterministic_only` already downgraded it, so calling both in
    sequence (what `challenge` does) never double-spends an LLM call on a
    hypothesis the free tier already caught."""
    if h.status != "confirmed":
        return
    verdict = llm_challenge(q, llm, h)
    if verdict is None:
        return
    if verdict["verdict"] == "survives":
        h.evidence.append(f"adversarial check (LLM, {llm.name}): survives — "
                          f"{verdict.get('reason', '')}"[:200])
        return
    reason = str(verdict.get("reason", ""))[:200]
    if verdict["grounded"]:
        h.evidence.append(f"adversarial check (LLM, {llm.name}): concern, grounded on disk at "
                          f"{verdict.get('check_file')}:{verdict.get('check_line')} — {reason}")
        h.status, h.rejected_reason = "insufficient", f"adversarial concern (LLM): {reason}"
        h.confidence = round(h.confidence * 0.4, 3)
    else:
        # ungrounded: recorded for a human to see, status is NOT changed —
        # the LLM never gets to downgrade a finding on its say-so alone.
        h.evidence.append(f"adversarial check (LLM, {llm.name}): concern raised but not "
                          f"grounded in a checkable location, ignored — {reason}")


def challenge(q: Query, llm: LLM, h: Hypothesis) -> None:
    """Both tiers, in order. Mutates `h` in place."""
    deterministic_only(q, h)
    llm_only(q, llm, h)
