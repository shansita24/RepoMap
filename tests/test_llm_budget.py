"""Token-budget cutoff and response caching for the LLM seam
(:mod:`repomap.agent.llm`'s ``BudgetedLLM`` / ``CachingLLM`` wrappers) — the
brief's "token budgets" and "caching, reuse of previous findings" cost
controls. Each wrapper is tested directly against a fake provider so these
stay fast, deterministic unit tests with no network/Ollama dependency.
"""
from __future__ import annotations

from repomap.agent.llm import BudgetedLLM, CachingLLM, NullLLM, get_llm


class _FakeLLM:
    """Reports a fixed token cost per call and counts real invocations."""
    name = "fake"

    def __init__(self, tokens_per_call: int = 100):
        self.calls = 0
        self.last_usage: dict = {}
        self._tokens = tokens_per_call

    def rank(self, objective, items, k):
        self.calls += 1
        self.last_usage = {"prompt_tokens": self._tokens, "completion_tokens": 0}
        return list(range(min(k, len(items))))

    def summarise(self, objective, evidence):
        self.calls += 1
        self.last_usage = {"prompt_tokens": self._tokens, "completion_tokens": 0}
        return f"summary #{self.calls}"


# -- BudgetedLLM ----------------------------------------------------------

def test_budgeted_llm_falls_back_once_budget_exhausted():
    fake = _FakeLLM(tokens_per_call=100)
    llm = BudgetedLLM(fake, token_budget=150)

    out1 = llm.summarise("obj", ["e1"])
    assert out1 == "summary #1" and fake.calls == 1 and llm.total_tokens == 100

    # this call crosses the 150 budget (100 + 100 = 200) — it still goes
    # through (the cap is checked *after* each call, not pre-empted mid-way)
    out2 = llm.summarise("obj", ["e2"])
    assert out2 == "summary #2" and fake.calls == 2 and llm.total_tokens == 200

    # now exhausted: falls back to deterministic output, spends nothing more
    out3 = llm.summarise("obj", ["e3"])
    assert fake.calls == 2
    assert "Deterministic" in out3

    idx = llm.rank("obj", [{"a": 1}, {"a": 2}], k=2)
    assert fake.calls == 2                  # rank() also stays deterministic
    assert idx == [0, 1]


def test_budgeted_llm_tracks_usage_even_when_uncapped():
    fake = _FakeLLM(tokens_per_call=42)
    llm = BudgetedLLM(fake, token_budget=10**9)
    llm.rank("obj", [{"a": 1}], 1)
    llm.summarise("obj", ["e"])
    assert llm.total_tokens == 84
    assert fake.calls == 2


# -- CachingLLM -------------------------------------------------------------

def test_caching_llm_hits_cache_on_identical_evidence_regardless_of_order():
    fake = _FakeLLM(tokens_per_call=50)
    backing: dict[str, str] = {}
    llm = CachingLLM(fake, backing.get, backing.__setitem__)

    out1 = llm.summarise("objective", ["fact a", "fact b"])
    assert fake.calls == 1
    assert llm.last_usage.get("prompt_tokens") == 50

    out2 = llm.summarise("objective", ["fact b", "fact a"])   # order-insensitive key
    assert out2 == out1
    assert fake.calls == 1                  # no second provider call: cache hit
    assert llm.last_usage == {}             # zero cost reported on a hit


def test_caching_llm_misses_on_different_evidence():
    fake = _FakeLLM()
    backing: dict[str, str] = {}
    llm = CachingLLM(fake, backing.get, backing.__setitem__)
    llm.summarise("objective", ["fact a"])
    llm.summarise("objective", ["fact a", "fact c"])
    assert fake.calls == 2


def test_caching_llm_rank_always_calls_through():
    fake = _FakeLLM()
    backing: dict[str, str] = {}
    llm = CachingLLM(fake, backing.get, backing.__setitem__)
    llm.rank("objective", [{"a": 1}], 1)
    llm.rank("objective", [{"a": 1}], 1)
    assert fake.calls == 2                  # rank() is never cached


# -- get_llm() wiring --------------------------------------------------------

def test_get_llm_null_spec_is_never_wrapped():
    # NullLLM is returned as-is: nothing to budget or cache when no LLM is
    # configured, and wrapping it would be pure overhead.
    llm = get_llm(None, token_budget=100, cache=(lambda k: None, lambda k, v: None))
    assert isinstance(llm, NullLLM)
