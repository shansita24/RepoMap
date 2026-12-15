"""The evaluation harness (evaluation/), wired into the normal pytest gate --
this project's CI *is* pytest, so "wired into CI" (docs/evaluation.md) means
a regression in precision/recall fails a test, not a separate pipeline.
"""
from __future__ import annotations

from evaluation.metrics import score_fixture, summarize
from evaluation.run import scan_all

#: floors, not targets -- current measured values are precision=1.0,
#: recall=1.0 (see docs/evaluation.md); these floors leave room for the
#: fixture corpus to grow without every new edge case needing to be
#: perfectly labelled on day one, while still catching a real regression.
_MIN_PRECISION = 0.9
_MIN_RECALL = 0.9


def test_evaluation_harness_finds_labelled_fixtures():
    results = scan_all()
    assert len(results) >= 8, "expected at least the fixtures labelled this session"


def test_precision_and_recall_stay_above_the_floor():
    results = scan_all()
    totals = summarize(results)
    assert totals.precision is not None and totals.precision >= _MIN_PRECISION, (
        f"precision {totals.precision} dropped below the floor -- see per-fixture "
        f"breakdown: {[(r.fixture, r.false_positives) for r in results if r.false_positives]}")
    assert totals.recall is not None and totals.recall >= _MIN_RECALL, (
        f"recall {totals.recall} dropped below the floor -- see per-fixture "
        f"breakdown: {[(r.fixture, r.false_negatives) for r in results if r.false_negatives]}")


def test_ambiguous_fixture_produces_zero_unexpected_secrets():
    # the specific regression test for a real-repository false-positive fix:
    # a .env.example template and an i18n locale label must not be flagged
    results = scan_all()
    amb = next(r for r in results if r.fixture == "python/ambiguous")
    assert amb.unexpected_secrets == []


def test_safe_fixtures_never_report_a_forbidden_rule():
    results = scan_all()
    for r in results:
        assert r.forbidden_present == [], (
            f"{r.fixture} reported a rule its labels.json says must never appear: "
            f"{r.forbidden_present}")


# -- metrics.py unit tests (no scan needed) --------------------------------

def test_score_fixture_true_positive_within_line_window():
    labels = {"expect_present": [{"file": "a.py", "line": 10, "rule_id": "sqli"}]}
    reported = [{"file": "a.py", "line": 11, "rule_id": "sqli"}]   # off by one, within window
    r = score_fixture("x", labels, reported, [])
    assert len(r.true_positives) == 1 and not r.false_positives and not r.false_negatives


def test_score_fixture_unlabelled_finding_counts_as_false_positive():
    labels = {"expect_present": []}
    reported = [{"file": "a.py", "line": 1, "rule_id": "sqli"}]
    r = score_fixture("x", labels, reported, [])
    assert len(r.false_positives) == 1 and not r.true_positives


def test_score_fixture_forbidden_rule_is_a_false_positive_too():
    labels = {"expect_present": [], "expect_absent_rules": ["sqli"]}
    reported = [{"file": "a.py", "line": 1, "rule_id": "sqli"}]
    r = score_fixture("x", labels, reported, [])
    assert r.forbidden_present == reported and r.false_positives == reported


def test_score_fixture_missing_expected_finding_is_a_false_negative():
    labels = {"expect_present": [{"file": "a.py", "line": 1, "rule_id": "sqli"}]}
    r = score_fixture("x", labels, [], [])
    assert len(r.false_negatives) == 1 and not r.true_positives


def test_totals_handle_zero_reported_without_dividing_by_zero():
    from evaluation.metrics import Totals
    t = Totals()
    assert t.precision is None and t.recall is None
    assert t.fp_rate is None and t.fn_rate is None
