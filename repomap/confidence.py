"""Evidence-based confidence scoring — shared by the rule engine and the agent.

Confidence reflects *how much deterministic evidence supports a finding*, not how
sure a language model is. Factors are additive with caps; the result is clamped
to [0, 1] and can be turned into a band via :pyattr:`repomap.model.Finding.band`.
"""
from __future__ import annotations

_WEIGHTS = {
    "source_identified": 0.20,
    "sink_identified": 0.20,
    "complete_path": 0.25,        # source→…→sink with connecting assignments
    "no_sanitizer": 0.15,         # no sanitiser detected on the path
    "no_authorization": 0.10,     # endpoint/handler has no detected authz
    "reaches_endpoint": 0.05,     # sink is reachable from an HTTP entry point
    "test_present": -0.05,        # an existing test touches this code (slightly lowers urgency)
    "cross_function_penalty": -0.08,  # per inter-procedural hop beyond the first
}

_CERTAINTY_FLOOR = {"proven": 0.9, "likely": 0.6, "possible": 0.35}


def score(
    *,
    source_identified: bool = False,
    sink_identified: bool = False,
    complete_path: bool = False,
    no_sanitizer: bool = False,
    no_authorization: bool = False,
    reaches_endpoint: bool = False,
    test_present: bool = False,
    hops: int = 0,
    certainty: str = "possible",
    base: float = 0.0,
) -> float:
    v = base
    if source_identified:
        v += _WEIGHTS["source_identified"]
    if sink_identified:
        v += _WEIGHTS["sink_identified"]
    if complete_path:
        v += _WEIGHTS["complete_path"]
    if no_sanitizer:
        v += _WEIGHTS["no_sanitizer"]
    if no_authorization:
        v += _WEIGHTS["no_authorization"]
    if reaches_endpoint:
        v += _WEIGHTS["reaches_endpoint"]
    if test_present:
        v += _WEIGHTS["test_present"]
    if hops > 1:
        v += _WEIGHTS["cross_function_penalty"] * (hops - 1)
    # a flow can never score above its static certainty ceiling
    ceil = _CERTAINTY_FLOOR.get(certainty, 0.5) + 0.1
    return round(max(0.0, min(1.0, min(v, ceil if not source_identified or not sink_identified
                                       else 1.0))), 3)


def band(conf: float) -> str:
    return ("very-high" if conf >= 0.81 else "high" if conf >= 0.61
            else "medium" if conf >= 0.31 else "low")
