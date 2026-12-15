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


@pytest.fixture(autouse=True)
def _no_semgrep_registry(request, monkeypatch, tmp_path_factory):
    """Registry mode is Semgrep's default, and it downloads rule packs. Tests never reach the network: each test gets an empty pack cache and
    offline mode, so registry mode falls back to the bundled pack. Tests of the pack cache pass their own fetcher and environment."""
    monkeypatch.setenv("REPOMAP_SEMGREP_CACHE", str(tmp_path_factory.mktemp("semgrep-cache")))
    monkeypatch.setenv("REPOMAP_SEMGREP_OFFLINE", "1")
    monkeypatch.setenv("REPOMAP_USAGE_STATE", str(tmp_path_factory.mktemp("usage") / "usage-window.json"))   # never the real ~/.repomap state
    monkeypatch.setenv("REPOMAP_DISCOVERY_CACHE", str(tmp_path_factory.mktemp("discovery-cache")))   # AI discovery answers never leak between tests
