"""Business-logic guard-pattern leads: ownership-check, sensitive-mutation
idempotency, and account-recovery verification (see agent/investigator.py's
`_hypothesise_business_logic` / `_business_logic_guard_gaps`).

Each is a heuristic text-pattern lead, not a proof — every hypothesis this
family produces must stay `open`, never `confirmed`/`rejected`, since there
is no deterministic ground truth for "is this business rule correct."
"""
from __future__ import annotations

from pathlib import Path

from repomap.agent.investigator import Investigation
from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "business_logic"


def _flows(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    rec = Investigation(FX, cache, "business logic flaws").run()
    return {h["target"]: h for h in rec["hypotheses"] if h["kind"] == "business-flow"}


def test_endpoint_with_id_param_and_no_ownership_check_flagged(tmp_path):
    flows = _flows(tmp_path)
    h = flows["GET /orders/<order_id>"]
    assert "own identity" in h["statement"]
    assert "IDOR" in h["statement"]


def test_endpoint_with_ownership_check_not_flagged_for_idor(tmp_path):
    flows = _flows(tmp_path)
    h = flows["GET /orders/<order_id>/mine"]
    assert "own identity" not in h["statement"]


def test_mutation_without_idempotency_guard_flagged(tmp_path):
    flows = _flows(tmp_path)
    h = flows["POST /orders/<order_id>/apply-coupon"]
    assert "idempotency guard" in h["statement"]


def test_mutation_with_idempotency_guard_not_flagged(tmp_path):
    flows = _flows(tmp_path)
    h = flows["POST /orders/<order_id>/apply-coupon-safe"]
    assert "idempotency guard" not in h["statement"]


def test_recovery_endpoint_without_verification_guard_flagged(tmp_path):
    flows = _flows(tmp_path)
    h = flows["POST /account/reset-password"]
    assert "verification-state check" in h["statement"]


def test_recovery_endpoint_with_verification_guard_not_flagged(tmp_path):
    flows = _flows(tmp_path)
    h = flows["POST /account/reset-password-safe"]
    assert "verification-state check" not in h["statement"]


def test_endpoint_with_no_authz_at_all_gets_generic_gap_not_specific_ones(tmp_path):
    flows = _flows(tmp_path)
    h = flows["POST /orders/<order_id>/delete"]
    assert "no authorization/ownership check detected" in h["statement"]
    assert "own identity" not in h["statement"]


def test_business_flow_hypotheses_never_leave_open(tmp_path):
    flows = _flows(tmp_path)
    assert flows    # sanity: the fixture actually produced leads
    assert all(h["status"] == "open" for h in flows.values())
