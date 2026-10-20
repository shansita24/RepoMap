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


@pytest.fixture(autouse=True)
def _no_real_scanner_preflight(request, monkeypatch):
    """`pr-check` runs the scanner preflight (it starts every scanner, about ten seconds). Tests of pr-check use a healthy stand-in; the preflight's own tests mark
    themselves `real_preflight` and pass their own runner."""
    if request.node.get_closest_marker("real_preflight"):
        return
    import repomap.preflight as P
    monkeypatch.setattr(P, "run_preflight", lambda *a, **k: [P.Health(n, True, n in P.REQUIRED, "test", "stand-in", 0.0, "probe") for n in P.ALL])
