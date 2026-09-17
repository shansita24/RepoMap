"""The `ai-lead` hypothesis kind — a real LLM may propose a lead the
deterministic rules missed, but only ever reaches `open` (never `confirmed`),
and only when it cites a real, on-disk `file:line`. A hallucinated location
is rejected outright, not downgraded.

A scripted fake LLM drives this deterministically — no real network/Ollama.
"""
from __future__ import annotations

import json
from pathlib import Path

from repomap.agent.investigator import Investigation
from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "vulnerable"


class _FakeLLM:
    name = "fake:model"
    last_usage = {}

    def __init__(self, converse_reply):
        self._reply = converse_reply
        self.converse_calls = 0

    def rank(self, objective, items, k):
        return list(range(min(k, len(items))))

    def summarise(self, objective, evidence):
        return "n/a"

    def converse(self, system, user):
        self.converse_calls += 1
        return self._reply


def _run(tmp_path, converse_reply, objective="find sql injection"):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    fake = _FakeLLM(converse_reply)
    import repomap.agent.investigator as inv_mod
    orig = inv_mod.get_llm
    inv_mod.get_llm = lambda *a, **kw: fake
    try:
        rec = Investigation(FX, cache, objective, llm="fake:model").run()
    finally:
        inv_mod.get_llm = orig
    return rec, fake


def test_ai_lead_with_real_location_reaches_open(tmp_path):
    reply = json.dumps([{"statement": "possible race condition here",
                        "file": "app.py", "line": 10, "kind": "race-condition"}])
    rec, fake = _run(tmp_path, reply)
    assert fake.converse_calls >= 1
    leads = [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]
    assert len(leads) == 1
    assert leads[0]["status"] == "open"
    assert leads[0]["confidence"] < 0.5           # a lead, not a proof
    assert "[AI lead, unverified" in leads[0]["statement"]
    assert "fake:model" in leads[0]["statement"]  # attributed to the model, not anonymous


def test_ai_lead_with_fake_location_is_rejected(tmp_path):
    reply = json.dumps([{"statement": "totally made up", "file": "nonexistent_file.py",
                        "line": 9999, "kind": "made-up"}])
    rec, _ = _run(tmp_path, reply)
    leads = [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]
    assert len(leads) == 1
    assert leads[0]["status"] == "rejected"


def test_ai_lead_never_reaches_confirmed(tmp_path):
    # even if the model tries to sneak in a status/confidence field, only the
    # code path decides the outcome, never the LLM's own claim
    reply = json.dumps([{"statement": "x", "file": "app.py", "line": 10,
                        "kind": "y", "status": "confirmed", "confidence": 1.0}])
    rec, _ = _run(tmp_path, reply)
    leads = [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]
    assert leads[0]["status"] == "open"
    assert leads[0]["confidence"] < 1.0


def test_ai_lead_empty_array_adds_nothing(tmp_path):
    rec, fake = _run(tmp_path, "[]")
    assert fake.converse_calls >= 1
    assert not [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]


def test_ai_lead_malformed_response_never_crashes(tmp_path):
    rec, _ = _run(tmp_path, "I don't see anything additional, just prose here.")
    assert not [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]


def test_ai_lead_skipped_entirely_without_a_real_llm(tmp_path):
    # default NullLLM path — no converse call, no ai-lead hypotheses
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    rec = Investigation(FX, cache, "find sql injection").run()   # llm=None
    assert not [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]


def test_ai_lead_capped_at_five(tmp_path):
    reply = json.dumps([{"statement": f"lead {i}", "file": "app.py", "line": 10,
                        "kind": "x"} for i in range(9)])
    rec, _ = _run(tmp_path, reply)
    leads = [h for h in rec["hypotheses"] if h["kind"] == "ai-lead"]
    assert len(leads) == 5
