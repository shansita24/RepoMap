"""Shared test setup."""
import pytest


@pytest.fixture(autouse=True)
def _no_real_backoff(monkeypatch):
    """The triage LLM client sleeps between attempts at a transient provider error (2 s, 6 s, 18 s). A test that simulates such an
    error must not really wait; tests that care about the delays pass their own `sleep` and record it."""
    try:
        import repomap.triage.llm as L
    except ImportError:                                  # a partial install: nothing to silence
        return
    monkeypatch.setattr(L, "_sleep", lambda seconds: None)
