"""Real LLM providers (Ollama local, OpenAI-compatible API) for the agent
layer. Every test mocks `urllib.request.urlopen` directly — none of this
makes a real network call, and a real provider must never raise regardless
of what the network does.
"""
from __future__ import annotations

import json
import urllib.error

import pytest

from repomap.agent.llm import (NullLLM, OllamaLLM, OpenAICompatLLM,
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
