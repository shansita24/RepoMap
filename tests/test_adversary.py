"""Adversarial verification (agent/adversary.py): a confirmed hypothesis is
actively challenged before it's allowed to stay confirmed — a deterministic
guard-shaped-term search, then (only if that finds nothing) an LLM asked to
argue against the claim, whose verdict can only take effect when it names a
location that re-verifies on disk. Exercised here both as unit tests against
`adversary.py` directly and end-to-end through `Investigation`.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from repomap.agent import adversary
from repomap.agent.hypotheses import Hypothesis
from repomap.agent.investigator import Investigation
from repomap.agent.llm import NullLLM
from repomap.core import analyze_repo
from repomap.query import Query

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "vulnerable"


# -- unit tests against adversary.py directly --------------------------------

def test_deterministic_challenge_finds_a_guard_verb_nearby(tmp_path):
    (tmp_path / "app.py").write_text(
        "def h():\n    validate_it(x)\n    sink(x)\n", encoding="utf-8")
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    with Query(cache, tmp_path) as q:
        found, why = adversary.deterministic_challenge(
            q, Hypothesis(statement="s", target="app.py:3", kind="x", status="confirmed"))
    assert found and "validate_it" in why


def test_deterministic_challenge_finds_nothing_when_no_guard_verb_nearby(tmp_path):
    (tmp_path / "app.py").write_text("def h():\n    sink(x)\n", encoding="utf-8")
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    with Query(cache, tmp_path) as q:
        found, why = adversary.deterministic_challenge(
            q, Hypothesis(statement="s", target="app.py:2", kind="x", status="confirmed"))
    assert not found


def test_deterministic_challenge_none_for_an_unresolvable_target(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    with Query(cache, tmp_path) as q:
        assert adversary.deterministic_challenge(
            q, Hypothesis(statement="s", target="unknown", kind="x", status="confirmed")) is None


def test_challenge_is_a_noop_on_a_non_confirmed_hypothesis(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    h = Hypothesis(statement="s", target="app.py:1", kind="x", status="open")
    with Query(cache, tmp_path) as q:
        adversary.challenge(q, NullLLM(), h)
    assert h.status == "open" and h.evidence == []


def test_llm_challenge_returns_none_without_a_real_provider(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    with Query(cache, tmp_path) as q:
        assert adversary.llm_challenge(
            q, NullLLM(), Hypothesis(statement="s", target="x", kind="y",
                                     status="confirmed")) is None


class _FakeLLM:
    def __init__(self, reply):
        self.name = "fake:model"
        self.last_usage = {}
        self._reply = reply
        self.converse_calls = 0

    def rank(self, objective, items, k):
        return list(range(min(k, len(items))))

    def summarise(self, objective, evidence):
        return "n/a"

    def converse(self, system, user):
        self.converse_calls += 1
        return self._reply


def test_llm_challenge_parses_a_survives_verdict(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    cache = tmp_path / "cache"
    analyze_repo(tmp_path, cache, security=False)
    llm = _FakeLLM(json.dumps({"verdict": "survives", "reason": "looks fine"}))
    with Query(cache, tmp_path) as q:
        v = adversary.llm_challenge(
            q, llm, Hypothesis(statement="s", target="app.py:1", kind="x", status="confirmed"))
    assert v["verdict"] == "survives"


def test_llm_challenge_ignores_malformed_json():
    llm = _FakeLLM("not json at all")
    assert adversary.llm_challenge(
        None, llm, Hypothesis(statement="s", target="x", kind="y", status="confirmed")) is None


def test_llm_challenge_ignores_a_reply_with_no_recognised_verdict():
    llm = _FakeLLM(json.dumps({"foo": "bar"}))
    assert adversary.llm_challenge(
        None, llm, Hypothesis(statement="s", target="x", kind="y", status="confirmed")) is None


def test_llm_challenge_never_raises_on_a_none_reply():
    llm = _FakeLLM(None)
    assert adversary.llm_challenge(
        None, llm, Hypothesis(statement="s", target="x", kind="y", status="confirmed")) is None


# -- end-to-end through Investigation -----------------------------------------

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


def test_end_to_end_llm_survives_verdict_leaves_confirmed_findings_alone(tmp_path):
    # every converse() call (the ai-lead proposal AND every adversarial
    # challenge) gets the same reply here; a "survives"-shaped JSON is
    # harmless to the ai-lead parser (it just finds no list -> proposes
    # nothing) and correctly read as "survives" by the adversarial tier.
    reply = json.dumps({"verdict": "survives", "reason": "no compensating control found"})
    rec, fake = _run(tmp_path, reply)
    confirmed = [h for h in rec["hypotheses"] if h["kind"] != "ai-lead"
                and h["status"] == "confirmed"]
    assert confirmed, "fixture must yield at least one confirmed non-ai-lead hypothesis"
    assert any("adversarial check (LLM" in e and "survives" in e
              for h in confirmed for e in h["evidence"])
    assert fake.converse_calls >= 1


def test_end_to_end_grounded_llm_concern_downgrades_a_confirmed_finding(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    with Query(cache, FX) as q:
        findings = q.get_findings()
    f = findings[0]
    reply = json.dumps({"verdict": "concern", "reason": "sanitised upstream",
                        "check_file": f["file"], "check_line": f["line"]})
    fake = _FakeLLM(reply)
    import repomap.agent.investigator as inv_mod
    orig = inv_mod.get_llm
    inv_mod.get_llm = lambda *a, **kw: fake
    try:
        rec = Investigation(FX, cache, "find sql injection", llm="fake:model").run()
    finally:
        inv_mod.get_llm = orig
    non_ai = [h for h in rec["hypotheses"] if h["kind"] != "ai-lead"]
    assert non_ai and all(h["status"] != "confirmed" for h in non_ai)
    assert any("adversarial concern" in (h["rejected_reason"] or "") for h in non_ai)
