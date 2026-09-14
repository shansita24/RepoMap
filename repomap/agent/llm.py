"""Provider-agnostic LLM seam. Default is :class:`NullLLM` (deterministic mode).

Two real providers, both **open-source-model-first** per the project's own
design goal — "Agentic AI on top of it (open source model local or API)":

  * :class:`OllamaLLM` — a model running **locally** via Ollama
    (https://ollama.com), zero network beyond localhost, zero API key.
  * :class:`OpenAICompatLLM` — any **API** exposing an OpenAI-compatible
    `/chat/completions` endpoint. This covers Groq, Together.ai, Fireworks,
    OpenRouter, and a local vLLM/llama.cpp/text-generation-webui server with
    its OpenAI-compat mode on — i.e. the same open-source models (Llama,
    Mistral, Qwen, DeepSeek, ...) served remotely instead of on this machine.

Both use stdlib `urllib` only — no new dependency for a feature most runs
won't enable. Neither ever raises: every failure (unreachable host, timeout,
bad/unparseable response) degrades that one call to `None`/a deterministic
fallback, exactly like every other opt-in feature in RepoMap. The LLM is
*never* the source of truth — see agent/investigator.py's docstring: it may
only re-rank candidates and narrate from facts it is handed, never invent one.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Protocol


class LLM(Protocol):
    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        """Return indices of the *k* items most worth investigating first."""

    def summarise(self, objective: str, evidence: list[str]) -> str:
        """One-paragraph natural-language summary of an investigation."""


class NullLLM:
    """No LLM. Preserves input order; produces a templated summary."""

    name = "null"

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        return list(range(min(k, len(items))))

    def summarise(self, objective: str, evidence: list[str]) -> str:
        return (f"Deterministic investigation of objective '{objective}'. "
                f"{len(evidence)} evidence item(s) collected; see hypotheses and "
                f"findings for detail. No language model was used.")


# ---------------------------------------------------------------------------
# shared chat-completion plumbing
# ---------------------------------------------------------------------------

_RANK_SYSTEM = (
    "You rank candidate items for a security investigation by how likely they are to be a "
    "real, exploitable issue worth investigating first. Reply with ONLY a JSON array of item "
    "indices, most-worth-investigating first — no prose, no markdown fences. Never invent an "
    "index that wasn't listed.")
_SUMMARISE_SYSTEM = (
    "You are a security analyst narrating a code-security investigation for a developer. Use "
    "ONLY the facts given below — never invent a file, line, parameter, symbol, or claim that "
    "isn't listed. Be concrete: name the specific files/lines/mechanisms involved. 3-8 "
    "sentences. If the facts describe a multi-step chain, narrate it as ordered steps.")


class _ChatLLM:
    """Base for any provider exposing a simple (system, user) -> text call.
    Subclasses implement only `_chat`; `rank`/`summarise` are shared and never
    raise regardless of what `_chat` does."""

    name = "chat-llm"

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        raise NotImplementedError

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        if not items:
            return []
        try:
            listing = "\n".join(f"{i}: {json.dumps(it, default=str)[:200]}"
                                for i, it in enumerate(items))
            out = self._chat(_RANK_SYSTEM,
                             f"Objective: {objective}\n\nItems:\n{listing}\n\n"
                             f"Return the top {min(k, len(items))} indices as a JSON array.")
            idx = _parse_index_list(out, len(items))
        except Exception:
            idx = None
        return (idx if idx else list(range(len(items))))[:k]

    def summarise(self, objective: str, evidence: list[str]) -> str:
        fallback = (f"Deterministic investigation of objective '{objective}'. "
                   f"{len(evidence)} evidence item(s) collected; the configured LLM "
                   f"({self.name}) did not return a usable response, falling back to a "
                   f"deterministic summary.")
        if not evidence:
            return f"Deterministic investigation of objective '{objective}'. No evidence collected."
        try:
            ev = "\n".join(f"- {e}" for e in evidence[:50])
            out = self._chat(_SUMMARISE_SYSTEM, f"Objective: {objective}\n\nFacts:\n{ev}")
        except Exception:
            out = None
        return out.strip() if out and out.strip() else fallback


def _parse_index_list(text: str | None, n: int) -> list[int] | None:
    if not text:
        return None
    m = re.search(r"\[[\d,\s]*\]", text)
    if not m:
        return None
    try:
        idx = json.loads(m.group(0))
    except ValueError:
        return None
    if not isinstance(idx, list):
        return None
    seen: list[int] = []
    for i in idx:
        if isinstance(i, int) and 0 <= i < n and i not in seen:
            seen.append(i)
    return seen or None


def _post_json(url: str, body: dict, headers: dict, timeout: int) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# providers
# ---------------------------------------------------------------------------


class OllamaLLM(_ChatLLM):
    """A model running locally via Ollama — `spec` = ``"ollama:<model>"``,
    e.g. ``"ollama:llama3.1"`` / ``"ollama:qwen2.5-coder"``. No API key; talks
    only to `OLLAMA_HOST` (default ``http://localhost:11434``)."""

    def __init__(self, model: str):
        self.model = model
        self.name = f"ollama:{model}"
        self.base_url = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        try:
            data = _post_json(
                f"{self.base_url}/api/chat",
                {"model": self.model, "stream": False,
                 "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]},
                {}, timeout)
            return (data.get("message") or {}).get("content")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError):
            return None


class OpenAICompatLLM(_ChatLLM):
    """Any OpenAI-compatible `/chat/completions` API — Groq, Together.ai,
    Fireworks, OpenRouter, or a local vLLM/llama.cpp server in OpenAI-compat
    mode, serving an open-source model remotely instead of on this machine.
    `spec` = ``"api:<model>"``; needs env `REPOMAP_LLM_BASE_URL` (e.g.
    ``https://api.groq.com/openai/v1``) and `REPOMAP_LLM_API_KEY`."""

    def __init__(self, model: str, base_url: str, api_key: str):
        self.model = model
        self.name = f"api:{model}"
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        try:
            data = _post_json(
                f"{self.base_url}/chat/completions",
                {"model": self.model, "temperature": 0,
                 "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]},
                {"Authorization": f"Bearer {self.api_key}"}, timeout)
            return data["choices"][0]["message"]["content"]
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, IndexError):
            return None


def get_llm(spec: str | None) -> LLM:
    """`spec`:
        None / "null" / "none" / "off"  -> NullLLM (default; fully deterministic)
        "ollama:<model>"                -> local model via Ollama
        "api:<model>"                   -> OpenAI-compatible API (needs env vars above)
    Anything unrecognised, or a real provider that can't be constructed,
    degrades to NullLLM — an LLM is always optional, never required."""
    if not spec or spec in ("null", "none", "off"):
        return NullLLM()
    try:
        provider, _, model = spec.partition(":")
        if provider == "echo":            # tiny built-in, for tests
            return NullLLM()
        if provider == "ollama":
            return OllamaLLM(model or "llama3.1")
        if provider in ("api", "openai-compat"):
            base_url = os.environ.get("REPOMAP_LLM_BASE_URL")
            if not base_url:
                return NullLLM()          # not configured -> safe deterministic default
            return OpenAICompatLLM(model or "gpt-4o-mini", base_url,
                                   os.environ.get("REPOMAP_LLM_API_KEY", ""))
        return NullLLM()
    except Exception:
        return NullLLM()
