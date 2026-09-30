"""Real LLM providers (Ollama local, OpenAI-compatible API) for the agent
layer. Every test mocks `urllib.request.urlopen` directly — none of this
makes a real network call, and a real provider must never raise regardless
of what the network does.
"""
from __future__ import annotations

import json
import urllib.error

import pytest

from repomap.agent.llm import (NullLLM, OllamaLLM, OpenAICompatLLM, PortkeyLLM,
                               _parse_index_list, get_llm)


class _FakeResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _mock_urlopen(monkeypatch, payload=None, raises=None):
    def fake(req, timeout=None):
        if raises:
            raise raises
        return _FakeResponse(payload)
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)


# -- get_llm() provider selection ----------------------------------------

def test_get_llm_default_and_off_switches_are_null():
    for spec in (None, "null", "none", "off", "echo:x"):
        assert get_llm(spec).name == "null"


def test_get_llm_ollama():
    # get_llm always wraps a real provider in BudgetedLLM (for usage
    # accounting, even uncapped) — the underlying provider is `.inner`.
    llm = get_llm("ollama:llama3.1")
    assert isinstance(llm.inner, OllamaLLM) and llm.name == "ollama:llama3.1"


def test_get_llm_api_without_env_is_null(monkeypatch):
    monkeypatch.delenv("REPOMAP_LLM_BASE_URL", raising=False)
    assert get_llm("api:mixtral-8x7b").name == "null"


def test_get_llm_api_with_env(monkeypatch):
    monkeypatch.setenv("REPOMAP_LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("REPOMAP_LLM_API_KEY", "sk-test")
    llm = get_llm("api:llama-3.3-70b-versatile")
    assert isinstance(llm.inner, OpenAICompatLLM)
    assert llm.inner.base_url == "https://api.groq.com/openai/v1"
    assert llm.inner.api_key == "sk-test"


def test_get_llm_unknown_provider_is_null():
    assert get_llm("madeup:whatever").name == "null"


# -- summarise() / rank() over a mocked HTTP layer -----------------------

def test_ollama_summarise_calls_chat_endpoint(monkeypatch):
    seen = {}

    def fake(req, timeout=None):
        seen["url"] = req.full_url
        seen["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse({"message": {"content": "The SQL sink at db.py:10 is reachable."}})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = OllamaLLM("llama3.1")
    out = llm.summarise("find sqli", ["db.py:10 - tainted query"])
    assert out == "The SQL sink at db.py:10 is reachable."
    assert seen["url"].endswith("/api/chat")
    assert seen["body"]["model"] == "llama3.1" and seen["body"]["stream"] is False


def test_openai_compat_summarise_calls_chat_completions(monkeypatch):
    seen = {}

    def fake(req, timeout=None):
        seen["url"] = req.full_url
        seen["auth"] = req.headers.get("Authorization")
        return _FakeResponse({"choices": [{"message": {"content": "Narrated chain."}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = OpenAICompatLLM("llama-3.3-70b", "https://api.groq.com/openai/v1", "sk-test")
    out = llm.summarise("attack chain", ["fact one", "fact two"])
    assert out == "Narrated chain."
    assert seen["url"].endswith("/chat/completions")
    assert seen["auth"] == "Bearer sk-test"


def test_summarise_falls_back_deterministically_on_network_failure(monkeypatch):
    _mock_urlopen(monkeypatch, raises=urllib.error.URLError("no network"))
    llm = OllamaLLM("llama3.1")
    out = llm.summarise("find sqli", ["ev1"])
    assert "ollama:llama3.1" in out and "falling back to a deterministic summary" in out


def test_summarise_with_no_evidence_never_calls_the_network(monkeypatch):
    called = []
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen",
                        lambda *a, **k: called.append(1))
    llm = OllamaLLM("llama3.1")
    out = llm.summarise("find sqli", [])
    assert not called
    assert "No evidence collected" in out


def test_rank_parses_json_array_and_filters_bad_indices(monkeypatch):
    _mock_urlopen(monkeypatch, payload={"message": {"content": "sure, here: [2, 0, 99, 0]"}})
    llm = OllamaLLM("llama3.1")
    items = [{"a": 1}, {"a": 2}, {"a": 3}]
    idx = llm.rank("obj", items, k=2)
    assert idx == [2, 0]                 # dedup'd, out-of-range 99 dropped, capped at k


def test_rank_falls_back_to_identity_order_on_unparseable_response(monkeypatch):
    _mock_urlopen(monkeypatch, payload={"message": {"content": "not json at all"}})
    llm = OllamaLLM("llama3.1")
    items = [{"a": 1}, {"a": 2}, {"a": 3}]
    assert llm.rank("obj", items, k=2) == [0, 1]


def test_rank_on_empty_items_never_calls_the_network(monkeypatch):
    called = []
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen",
                        lambda *a, **k: called.append(1))
    assert OllamaLLM("llama3.1").rank("obj", [], k=5) == []
    assert not called


# -- _parse_index_list --------------------------------------------------

def test_parse_index_list():
    assert _parse_index_list("[0, 1, 2]", 3) == [0, 1, 2]
    assert _parse_index_list("prefix [1, 5] suffix", 3) == [1]     # 5 out of range, dropped
    assert _parse_index_list(None, 3) is None
    assert _parse_index_list("no array here", 3) is None
    assert _parse_index_list("[]", 3) is None


# -- NullLLM stays the safe default --------------------------------------

def test_null_llm_never_touches_network(monkeypatch):
    called = []
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen",
                        lambda *a, **k: called.append(1))
    n = NullLLM()
    assert n.rank("x", [{"a": 1}], 1) == [0]
    assert "Deterministic" in n.summarise("x", ["e"])
    assert n.converse("system", "user") is None
    assert not called


# -- converse() — the dynamic (ReAct) loop's free-form chat primitive ----

def test_converse_returns_raw_text_on_success(monkeypatch):
    _mock_urlopen(monkeypatch, payload={"message": {"content": '{"action": "stop"}'}})
    llm = OllamaLLM("llama3.1")
    assert llm.converse("sys", "user") == '{"action": "stop"}'


def test_converse_returns_none_on_network_failure(monkeypatch):
    _mock_urlopen(monkeypatch, raises=urllib.error.URLError("no network"))
    llm = OllamaLLM("llama3.1")
    assert llm.converse("sys", "user") is None


def test_converse_returns_none_on_empty_response(monkeypatch):
    _mock_urlopen(monkeypatch, payload={"message": {"content": "   "}})
    llm = OllamaLLM("llama3.1")
    assert llm.converse("sys", "user") is None


def test_openai_compat_converse(monkeypatch):
    _mock_urlopen(monkeypatch, payload={"choices": [{"message": {"content": "hi"}}]})
    llm = OpenAICompatLLM("gpt-4o-mini", "https://api.example.com/v1", "sk-test")
    assert llm.converse("sys", "user") == "hi"


# -- Portkey provider -------------------------------------------------------

def test_get_llm_portkey_without_env_is_null(monkeypatch):
    monkeypatch.delenv("REPOMAP_LLM_API_KEY", raising=False)
    assert get_llm("portkey:@slug/gpt-5").name == "null"


def test_get_llm_portkey_without_model_is_null(monkeypatch):
    monkeypatch.setenv("REPOMAP_LLM_API_KEY", "pk-test")
    assert get_llm("portkey:").name == "null"


def test_get_llm_portkey_with_env_defaults_to_the_portkey_gateway(monkeypatch):
    monkeypatch.setenv("REPOMAP_LLM_API_KEY", "pk-test")
    monkeypatch.delenv("REPOMAP_LLM_BASE_URL", raising=False)
    llm = get_llm("portkey:@my-slug/gpt-5")
    assert isinstance(llm.inner, PortkeyLLM)
    assert llm.inner.base_url == "https://api.portkey.ai/v1"
    assert llm.inner.api_key == "pk-test"
    assert llm.name == "portkey:@my-slug/gpt-5"


def test_get_llm_portkey_base_url_override(monkeypatch):
    monkeypatch.setenv("REPOMAP_LLM_API_KEY", "pk-test")
    monkeypatch.setenv("REPOMAP_LLM_BASE_URL", "https://self-hosted.example.com/v1")
    llm = get_llm("portkey:@slug/model")
    assert llm.inner.base_url == "https://self-hosted.example.com/v1"


def test_portkey_uses_its_own_auth_header_not_bearer(monkeypatch):
    seen = {}

    def fake(req, timeout=None):
        seen["req"] = req
        return _FakeResponse({"choices": [{"message": {"content": "ok"}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = PortkeyLLM("@slug/model", "pk-test")
    assert llm.converse("sys", "user") == "ok"
    req = seen["req"]
    assert req.get_header("X-portkey-api-key") == "pk-test"
    assert req.get_header("Authorization") is None
    assert req.full_url == "https://api.portkey.ai/v1/chat/completions"


def test_every_request_carries_a_non_default_user_agent(monkeypatch):
    # a bare Python-urllib default User-Agent gets blocked outright by some
    # providers' WAFs (confirmed live: Cloudflare error 1010) before auth is
    # even checked — every provider must send something else.
    seen = {}

    def fake(req, timeout=None):
        seen["ua"] = req.get_header("User-agent")
        return _FakeResponse({"choices": [{"message": {"content": "ok"}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    OpenAICompatLLM("gpt-4o-mini", "https://api.example.com/v1", "sk-test").converse("s", "u")
    assert seen["ua"] and "python-urllib" not in seen["ua"].lower()


def test_temperature_unsupported_retries_once_without_it(monkeypatch):
    calls = []

    def fake(req, timeout=None):
        body = json.loads(req.data.decode("utf-8"))
        calls.append(body)
        if len(calls) == 1:
            raise urllib.error.HTTPError(
                req.full_url, 400, "Bad Request", {},
                _BytesReader(b'{"error":{"message":"temperature does not support 0"}}'))
        return _FakeResponse({"choices": [{"message": {"content": "handled"}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = PortkeyLLM("@slug/gpt-5", "pk-test")
    out = llm.converse("sys", "user")
    assert out == "handled"
    assert len(calls) == 2
    assert "temperature" in calls[0] and "temperature" not in calls[1]


def test_a_400_unrelated_to_temperature_is_not_retried_and_chat_returns_none(monkeypatch):
    calls = []

    def fake(req, timeout=None):
        calls.append(1)
        raise urllib.error.HTTPError(
            req.full_url, 400, "Bad Request", {},
            _BytesReader(b'{"error":{"message":"invalid model"}}'))
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = PortkeyLLM("@slug/does-not-exist", "pk-test")
    assert llm.converse("sys", "user") is None
    assert len(calls) == 1


class _BytesReader:
    """Minimal file-like object for constructing a fake `HTTPError` body."""

    def __init__(self, data: bytes):
        self._data = data

    def read(self):
        return self._data


# -- OpenAI provider + fallback chain ---------------------------------------

def test_get_llm_openai_without_env_is_null(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("REPOMAP_LLM_API_KEY", raising=False)
    assert get_llm("openai:gpt-4o-mini").name == "null"


def test_get_llm_openai_uses_the_standard_env_var(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real")
    monkeypatch.delenv("REPOMAP_LLM_BASE_URL", raising=False)
    llm = get_llm("openai:gpt-4o-mini")
    assert isinstance(llm.inner, OpenAICompatLLM)
    assert llm.inner.base_url == "https://api.openai.com/v1"
    assert llm.inner.api_key == "sk-real"
    assert llm.name == "openai:gpt-4o-mini"


def test_get_llm_openai_falls_back_to_the_repomap_env_var(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("REPOMAP_LLM_API_KEY", "sk-repomap")
    llm = get_llm("openai:gpt-4o-mini")
    assert llm.inner.api_key == "sk-repomap"


def test_chain_uses_the_first_provider_that_actually_succeeds(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real")

    def fake(req, timeout=None):
        if "11434" in req.full_url:                 # Ollama — force failure
            raise urllib.error.URLError("connection refused")
        return _FakeResponse({"choices": [{"message": {"content": "from openai"}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)

    llm = get_llm("ollama:llama3.1,openai:gpt-4o-mini")
    assert llm.converse("s", "u") == "from openai"
    assert llm.inner.last_used == "openai:gpt-4o-mini"


def test_chain_does_not_fall_back_when_the_first_provider_succeeds(monkeypatch):
    calls = []

    def fake(req, timeout=None):
        calls.append(req.full_url)
        return _FakeResponse({"message": {"content": "from ollama"}})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real")

    llm = get_llm("ollama:llama3.1,openai:gpt-4o-mini")
    assert llm.converse("s", "u") == "from ollama"
    assert len(calls) == 1                            # openai never called
    assert llm.inner.last_used == "ollama:llama3.1"


def test_chain_drops_unconfigured_segments_and_a_single_survivor_is_unwrapped(monkeypatch):
    monkeypatch.delenv("REPOMAP_LLM_BASE_URL", raising=False)   # "api:" segment can't build
    llm = get_llm("api:x,ollama:llama3.1")
    assert isinstance(llm.inner, OllamaLLM)            # not wrapped in FallbackLLM at all


def test_chain_of_all_unconfigured_segments_is_null(monkeypatch):
    monkeypatch.delenv("REPOMAP_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("REPOMAP_LLM_API_KEY", raising=False)
    assert get_llm("api:x,openai:y").name == "null"


def test_fallback_llm_rank_and_summarise_also_use_the_success_signal(monkeypatch):
    def fake(req, timeout=None):
        if "11434" in req.full_url:
            raise urllib.error.URLError("down")
        return _FakeResponse({"choices": [{"message": {"content": "[1,0]"}}]})
    monkeypatch.setattr("repomap.agent.llm.urllib.request.urlopen", fake)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real")

    llm = get_llm("ollama:llama3.1,openai:gpt-4o-mini")
    assert llm.rank("obj", [{"a": 1}, {"a": 2}], 2) == [1, 0]
    assert llm.inner.last_used == "openai:gpt-4o-mini"
