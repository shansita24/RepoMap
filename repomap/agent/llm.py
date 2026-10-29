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

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Protocol

from .. import __version__


class LLM(Protocol):
    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        """Return indices of the *k* items most worth investigating first."""

    def summarise(self, objective: str, evidence: list[str]) -> str:
        """One-paragraph natural-language summary of an investigation."""

    def converse(self, system: str, user: str) -> str | None:
        """Free-form chat completion for the dynamic (ReAct) tool-selection
        loop (agent/react.py). Returns `None` when no real provider is
        configured — `NullLLM` always returns `None`, which is exactly the
        signal `ReActInvestigation` uses to refuse running with nothing to
        choose, rather than silently swapping to a different algorithm."""


class NullLLM:
    """No LLM. Preserves input order; produces a templated summary."""

    name = "null"
    last_usage: dict[str, int] = {}

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        return list(range(min(k, len(items))))

    def summarise(self, objective: str, evidence: list[str]) -> str:
        return (f"Deterministic investigation of objective '{objective}'. "
                f"{len(evidence)} evidence item(s) collected; see hypotheses and "
                f"findings for detail. No language model was used.")

    def converse(self, system: str, user: str) -> str | None:
        return None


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
    #: token usage from the most recent `_chat` call, e.g.
    #: {"prompt_tokens": N, "completion_tokens": N} — {} if unavailable
    #: (call failed, or the provider's response didn't include usage).
    last_usage: dict[str, int]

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

    def converse(self, system: str, user: str) -> str | None:
        try:
            out = self._chat(system, user, timeout=90)
        except Exception:
            return None
        return out.strip() if out and out.strip() else None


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
        # A bare Python-urllib User-Agent gets blocked outright (HTTP 403, Cloudflare
        # error 1010 - "banned browser signature") by several providers' WAFs before
        # the request is even authenticated — confirmed live against Portkey's
        # gateway. Any non-default string clears it; this one just self-identifies.
        headers={"Content-Type": "application/json", "User-Agent": f"repomap/{__version__}",
                **headers},
        method="POST")
    import time
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            # a rate limit or a passing server error is retried twice, waiting what Retry-After asks (at most 30 s); anything else is raised
            if e.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            try:
                wait = float(e.headers.get("Retry-After") or 0)
            except (TypeError, ValueError):
                wait = 0.0
            time.sleep(min(30.0, max(2.0 * 3 ** attempt, wait)))
    raise RuntimeError("unreachable")


def _chat_completions(base_url: str, headers: dict, model: str, system: str, user: str,
                      timeout: int) -> dict:
    """Shared OpenAI-compatible `/chat/completions` call for `OpenAICompatLLM` and
    `PortkeyLLM`. Retries once with `temperature` dropped entirely on the specific
    "temperature does not support 0" 400 several newer reasoning-style models
    return (confirmed live against a GPT-5-class model routed through Portkey) —
    those models only accept their default temperature, and there is no way to
    know that ahead of a first call without hard-coding a model allowlist."""
    body = {"model": model, "temperature": 0,
           "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    try:
        return _post_json(f"{base_url}/chat/completions", body, headers, timeout)
    except urllib.error.HTTPError as e:
        if e.code != 400:
            raise
        detail = e.read().decode("utf-8", "replace")
        if "temperature" not in detail.lower():
            raise
        del body["temperature"]
        return _post_json(f"{base_url}/chat/completions", body, headers, timeout)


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
        self.last_usage = {}

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        try:
            data = _post_json(
                f"{self.base_url}/api/chat",
                {"model": self.model, "stream": False,
                 "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]},
                {}, timeout)
            self.last_usage = {"prompt_tokens": data.get("prompt_eval_count", 0),
                               "completion_tokens": data.get("eval_count", 0)}
            return (data.get("message") or {}).get("content")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError):
            self.last_usage = {}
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
        self.last_usage = {}

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        try:
            data = _chat_completions(self.base_url, {"Authorization": f"Bearer {self.api_key}"},
                                     self.model, system, user, timeout)
            u = data.get("usage") or {}
            self.last_usage = {"prompt_tokens": u.get("prompt_tokens", 0),
                               "completion_tokens": u.get("completion_tokens", 0)}
            return data["choices"][0]["message"]["content"]
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, IndexError):
            self.last_usage = {}
            return None


class PortkeyLLM(OpenAICompatLLM):
    """Portkey's AI gateway (https://portkey.ai) — an OpenAI-compatible
    `/chat/completions` endpoint that routes to whatever provider/model a
    saved integration slug points at. `spec` = ``"portkey:<model>"``, e.g.
    ``"portkey:@my-integration/gpt-5"`` (the `@slug/model` form Portkey's own
    dashboard gives you — passed straight through as the `model` field, this
    class never parses or validates it). Needs env `REPOMAP_LLM_API_KEY`;
    `REPOMAP_LLM_BASE_URL` overrides the default gateway host for a
    self-hosted Portkey instance. Differs from `OpenAICompatLLM` only in the
    auth header Portkey expects (`x-portkey-api-key`, not `Authorization:
    Bearer`) — everything else (budget wrapping, caching, failure handling)
    is identical, inherited unchanged."""

    def __init__(self, model: str, api_key: str, base_url: str = "https://api.portkey.ai/v1"):
        super().__init__(model, base_url, api_key)
        self.name = f"portkey:{model}"

    def _chat(self, system: str, user: str, *, timeout: int = 60) -> str | None:
        try:
            data = _chat_completions(self.base_url, {"x-portkey-api-key": self.api_key},
                                     self.model, system, user, timeout)
            u = data.get("usage") or {}
            self.last_usage = {"prompt_tokens": u.get("prompt_tokens", 0),
                               "completion_tokens": u.get("completion_tokens", 0)}
            return data["choices"][0]["message"]["content"]
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, IndexError):
            self.last_usage = {}
            return None


class FallbackLLM:
    """Tries each wrapped provider in order; the first whose call actually
    succeeds wins. "Succeeds" is `last_usage` being non-empty, not the return
    value — `_ChatLLM.rank`/`summarise` already degrade to a deterministic
    non-None fallback on failure, so the return value alone can't tell a real
    answer from a canned one; `last_usage` is set to `{}` only in each
    provider's own except block, so it's a reliable success signal.

    Exists for "local model first, hosted API as fallback": a local model
    (Ollama — private, free, no network beyond localhost) is the default not
    because it's necessarily as capable, but because a hosted API costs money
    and sends code off-machine on every call. It's used only when the local
    one is unreachable or errors, not preferred over it. Built from a
    comma-separated spec, e.g. ``"ollama:qwen2.5-coder,openai:gpt-4o-mini"``
    — see `get_llm`'s docstring."""

    def __init__(self, providers: list[LLM]):
        assert providers, "FallbackLLM needs at least one provider"
        self.providers = providers
        self.name = "fallback:" + "->".join(getattr(p, "name", "?") for p in providers)
        self.last_usage: dict[str, int] = {}
        self.last_used = providers[0].name

    def _try(self, fn_name: str, *args):
        out = None
        for i, p in enumerate(self.providers):
            out = getattr(p, fn_name)(*args)
            usage = getattr(p, "last_usage", {}) or {}
            if usage or i == len(self.providers) - 1:
                self.last_usage = usage
                self.last_used = p.name
                return out
        return out    # unreachable — providers is never empty

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        return self._try("rank", objective, items, k)

    def summarise(self, objective: str, evidence: list[str]) -> str:
        return self._try("summarise", objective, evidence)

    def converse(self, system: str, user: str) -> str | None:
        return self._try("converse", system, user)


class CachingLLM:
    """Wraps any LLM with a cache over `summarise()`, keyed on
    (model name, objective, evidence). Re-running `investigate`/`ask` on
    unchanged evidence — a repeated CI dry-run, or the same `ask` question —
    costs zero tokens on a hit. `rank()` always calls through: it's cheap and
    its output can legitimately shift as the candidate list changes.
    `get`/`put` are plain callables so this module never depends on
    :class:`~repomap.store.Store` directly (kept an optional seam, wired up
    by the CLI where a `Store` is already open)."""

    def __init__(self, inner: LLM, get: Callable[[str], str | None],
                put: Callable[[str, str], None]):
        self.inner = inner
        self.name = getattr(inner, "name", "llm")
        self.last_usage: dict[str, int] = {}
        self._get = get
        self._put = put

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        out = self.inner.rank(objective, items, k)
        self.last_usage = getattr(self.inner, "last_usage", {})
        return out

    def summarise(self, objective: str, evidence: list[str]) -> str:
        key = _cache_key(self.name, objective, evidence)
        cached = self._get(key)
        if cached is not None:
            self.last_usage = {}
            return cached
        out = self.inner.summarise(objective, evidence)
        self.last_usage = getattr(self.inner, "last_usage", {})
        self._put(key, out)
        return out

    def converse(self, system: str, user: str) -> str | None:
        # not cached: each ReAct step's prompt is unique (a growing
        # transcript), so a cache lookup would almost never hit — pass
        # through and just propagate usage like rank().
        out = self.inner.converse(system, user)
        self.last_usage = getattr(self.inner, "last_usage", {})
        return out


_UNCAPPED = 2**62  # effectively no budget; BudgetedLLM still accumulates usage


class BudgetedLLM:
    """Wraps any LLM with a hard cap on cumulative token usage: once crossed,
    remaining calls fall back to :class:`NullLLM` behaviour instead of
    spending more. A real cost cap, distinct from `investigate`'s existing
    `--budget` (a tool-call step count, not a token count)."""

    def __init__(self, inner: LLM, token_budget: int):
        self.inner = inner
        self.token_budget = token_budget
        self.name = getattr(inner, "name", "llm")
        self.total_tokens = 0
        self._fallback = NullLLM()
        self._exhausted = False

    def _record(self) -> None:
        usage = getattr(self.inner, "last_usage", {}) or {}
        self.total_tokens += usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)
        self._exhausted = self.total_tokens >= self.token_budget

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        if self._exhausted:
            return self._fallback.rank(objective, items, k)
        out = self.inner.rank(objective, items, k)
        self._record()
        return out

    def summarise(self, objective: str, evidence: list[str]) -> str:
        if self._exhausted:
            return self._fallback.summarise(objective, evidence)
        out = self.inner.summarise(objective, evidence)
        self._record()
        return out

    def converse(self, system: str, user: str) -> str | None:
        if self._exhausted:
            return self._fallback.converse(system, user)     # NullLLM.converse -> None
        out = self.inner.converse(system, user)
        self._record()
        return out


def _cache_key(model: str, objective: str, evidence: list[str]) -> str:
    h = hashlib.sha256()
    h.update(model.encode("utf-8")); h.update(b"\0")
    h.update(objective.encode("utf-8")); h.update(b"\0")
    for e in sorted(evidence):
        h.update(e.encode("utf-8")); h.update(b"\0")
    return h.hexdigest()


def get_llm(spec: str | None, *, token_budget: int | None = None,
           cache: tuple[Callable[[str], str | None], Callable[[str, str], None]] | None = None,
           ) -> LLM:
    """`spec`:
        None / "null" / "none" / "off"  -> NullLLM (default; fully deterministic)
        "ollama:<model>"                -> local model via Ollama
        "api:<model>"                   -> OpenAI-compatible API (needs env vars above)
        "portkey:<model>"               -> Portkey AI gateway (needs REPOMAP_LLM_API_KEY;
                                            model is Portkey's own "@slug/model" form)
        "openai:<model>"                -> OpenAI's own API (needs OPENAI_API_KEY, the
                                            standard env var — or REPOMAP_LLM_API_KEY)
        "<spec>,<spec>,..."             -> FallbackLLM: try each in order, first one whose
                                            call actually succeeds wins. E.g.
                                            "ollama:qwen2.5-coder,openai:gpt-4o-mini" — a
                                            local model first (private, free, no network
                                            beyond localhost), a hosted API only when the
                                            local one is unreachable or errors, not
                                            preferred over it. A segment that can't be
                                            constructed (missing env var, unrecognised
                                            provider) is silently dropped from the chain,
                                            same "never required" rule as a single spec.
    Anything unrecognised, or a real provider that can't be constructed,
    degrades to NullLLM — an LLM is always optional, never required.

    `cache` wraps a real provider with :class:`CachingLLM`; a no-op for
    `NullLLM` (nothing to cache when no LLM is configured). A real provider
    is always wrapped with :class:`BudgetedLLM` — with `token_budget` if
    given, otherwise effectively uncapped — so `.total_tokens` usage
    accounting is available on every LLM-backed run, not only capped ones."""
    llm = _build(spec)
    if isinstance(llm, NullLLM):
        return llm
    if cache is not None:
        llm = CachingLLM(llm, *cache)
    return BudgetedLLM(llm, token_budget or _UNCAPPED)


def _build(spec: str | None) -> LLM:
    if not spec or spec in ("null", "none", "off"):
        return NullLLM()
    if "," in spec:
        real = [p for s in spec.split(",") if s.strip()
               for p in [_build_one(s.strip())] if not isinstance(p, NullLLM)]
        if not real:
            return NullLLM()
        return real[0] if len(real) == 1 else FallbackLLM(real)
    return _build_one(spec)


def _build_one(spec: str) -> LLM:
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
        if provider == "portkey":
            api_key = os.environ.get("REPOMAP_LLM_API_KEY")
            if not api_key or not model:
                return NullLLM()          # not configured -> safe deterministic default
            base_url = os.environ.get("REPOMAP_LLM_BASE_URL", "https://api.portkey.ai/v1")
            return PortkeyLLM(model, api_key, base_url)
        if provider == "openai":
            # OPENAI_API_KEY first (the standard name every OpenAI tool/SDK uses, so this
            # "just works" if it's already set), REPOMAP_LLM_API_KEY as this project's own
            # override/fallback name.
            api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("REPOMAP_LLM_API_KEY")
            if not api_key:
                return NullLLM()          # not configured -> safe deterministic default
            base_url = os.environ.get("REPOMAP_LLM_BASE_URL", "https://api.openai.com/v1")
            llm = OpenAICompatLLM(model or "gpt-4o-mini", base_url, api_key)
            llm.name = f"openai:{model or 'gpt-4o-mini'}"
            return llm
        return NullLLM()
    except Exception:
        return NullLLM()
