"""Deterministic investigation-order scoring (agent/priority.py) — no LLM
involved. Answers "where should an investigator start," never "how
vulnerable is this" — no status/confidence field, nothing resembling a
verdict.
"""
from __future__ import annotations

from pathlib import Path

from repomap.agent.priority import score_endpoints
from repomap.core import analyze_repo
from repomap.query import Query

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "business_logic"


def _scored(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    with Query(cache, FX) as q:
        return score_endpoints(q)


def test_scores_are_sorted_descending(tmp_path):
    scored = _scored(tmp_path)
    assert scored
    scores = [s["score"] for s in scored]
    assert scores == sorted(scores, reverse=True)


def test_endpoint_with_no_authz_outscores_a_guarded_one(tmp_path):
    scored = {s["endpoint"]: s for s in _scored(tmp_path)}
    no_authz = scored["POST /orders/<order_id>/delete"]
    guarded = scored["POST /account/reset-password-safe"]
    assert no_authz["score"] > guarded["score"]
    assert "no authorization check found" in no_authz["signals"]


def test_id_param_and_missing_ownership_signals_present(tmp_path):
    scored = {s["endpoint"]: s for s in _scored(tmp_path)}
    idor = scored["GET /orders/<order_id>"]
    assert "id-shaped path parameter" in idor["signals"]
    assert "authorization present but no ownership-check" in idor["signals"]


def test_ownership_checked_endpoint_scores_lower_than_unchecked_sibling(tmp_path):
    scored = {s["endpoint"]: s for s in _scored(tmp_path)}
    unchecked = scored["GET /orders/<order_id>"]
    checked = scored["GET /orders/<order_id>/mine"]
    assert unchecked["score"] > checked["score"]


def test_never_produces_a_verdict(tmp_path):
    # a pure scoring/ranking function — no status or confidence field
    for s in _scored(tmp_path):
        assert "status" not in s
        assert "confidence" not in s
        assert isinstance(s["signals"], list)
