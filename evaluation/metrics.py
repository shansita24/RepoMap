"""Precision/recall/FP-rate/FN-rate over labelled fixtures -- implements
the metric table `docs/evaluation.md` already specified. Pure functions
over (labels, predicted findings) so they're testable without a real scan.
"""
from __future__ import annotations

from dataclasses import dataclass, field

#: a labelled/predicted location matches within this many lines -- the same
#: tolerance concept external/dedup.py already uses for cross-engine merges.
LINE_WINDOW = 2


@dataclass
class FixtureResult:
    fixture: str
    true_positives: list[dict] = field(default_factory=list)
    false_positives: list[dict] = field(default_factory=list)
    false_negatives: list[dict] = field(default_factory=list)
    forbidden_present: list[dict] = field(default_factory=list)
    unexpected_secrets: list[dict] = field(default_factory=list)


def _matches(a: dict, b: dict) -> bool:
    return (a["file"] == b["file"] and a["rule_id"] == b["rule_id"]
            and abs(a["line"] - b["line"]) <= LINE_WINDOW)


def score_fixture(fixture: str, labels: dict, reported: list[dict],
                  secrets: list[dict]) -> FixtureResult:
    """`reported`: status=='reported' findings, as [{file, line, rule_id}].
    `secrets`: the separate secrets list, as [{file, line, kind}]."""
    res = FixtureResult(fixture=fixture)
    expected = list(labels.get("expect_present", []))
    matched: set[int] = set()

    for r in reported:
        hit = next((i for i, e in enumerate(expected)
                   if i not in matched and _matches(r, e)), None)
        if hit is not None:
            matched.add(hit)
            res.true_positives.append(r)
            continue
        if r["rule_id"] in labels.get("expect_absent_rules", []):
            res.forbidden_present.append(r)
        # reported but not a confirmed true positive (matched an expected
        # entry) and not explicitly forbidden either -- still counts
        # against precision: "confirmed-true findings / all reported
        # findings" (docs/evaluation.md) means unlabelled is not free.
        res.false_positives.append(r)

    res.false_negatives = [e for i, e in enumerate(expected) if i not in matched]

    expected_secret_locs = {(s["file"], s["line"]) for s in labels.get("expect_secrets", [])}
    res.unexpected_secrets = [s for s in secrets
                              if (s["file"], s["line"]) not in expected_secret_locs]

    return res


@dataclass
class Totals:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        d = self.tp + self.fp
        return round(self.tp / d, 3) if d else None

    @property
    def recall(self) -> float | None:
        d = self.tp + self.fn
        return round(self.tp / d, 3) if d else None

    @property
    def fp_rate(self) -> float | None:
        """Pooled false-discovery rate (FP / all reported) -- a companion
        number, not a substitute for a per-class ("safe fixtures only")
        rate, which `run.py` reports separately per fixture."""
        d = self.tp + self.fp
        return round(self.fp / d, 3) if d else None

    @property
    def fn_rate(self) -> float | None:
        r = self.recall
        return round(1 - r, 3) if r is not None else None


def summarize(results: list[FixtureResult]) -> Totals:
    t = Totals()
    for r in results:
        t.tp += len(r.true_positives)
        t.fp += len(r.false_positives)
        t.fn += len(r.false_negatives)
    return t
