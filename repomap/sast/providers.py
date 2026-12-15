"""AI provider abstraction for the agentic SAST engine.

The engine talks to a :class:`ChatProvider` (messages in, text + usage out) and never to a vendor API
directly. Adapters:

* :class:`OllamaProvider`     — a local model (`/api/chat`). Source code never leaves the machine.
* :class:`OpenAIProvider`     — OpenAI's `/chat/completions`; also serves Portkey (an OpenAI-compatible
                                gateway that authenticates with `x-portkey-api-key` and routes
                                `@slug/model` names).
* :class:`AnthropicProvider`  — Anthropic's `/v1/messages`.

Selection (`resolve_provider`), highest priority first: explicit arguments, then
`REPO_MAP_AI_PROVIDER` / `REPO_MAP_AI_MODEL`, then Ollama if it is reachable, then whichever cloud key
is configured. A chosen cloud provider that cannot be used falls back to Ollama when one is reachable.
If nothing is usable, :class:`ProviderUnavailable` explains why — the engine never degrades to a
non-AI scan and presents it as the same thing.

Only the standard library is used. Keys are read from the environment, are never stored on the
provider's public attributes, and are scrubbed from every error message.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

Message = dict  # {"role": "system"|"user"|"assistant", "content": str}

#: cloud models this engine is routinely run with; any other name is passed through unchanged
KNOWN_MODELS = ("gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-6-luna", "gpt-6-sol", "claude-opus")
#: alias -> the id Anthropic's API expects. Override with REPO_MAP_ANTHROPIC_MODEL_ID.
_ANTHROPIC_ALIASES = {"claude-opus": "claude-opus-5-5", "opus": "claude-opus-5-5"}


class ProviderUnavailable(RuntimeError):
    """No usable AI provider (names what was tried and why it failed)."""


class ProviderError(RuntimeError):
    """One call failed (network, auth, quota, malformed response)."""

    def __init__(self, message: str, *, retryable: bool = False, fatal: bool = False, retry_after: float | None = None,
                 quota_exhausted: bool = False, too_large: bool = False):
        super().__init__(message)
        self.retryable = retryable          # worth retrying the same provider
        self.fatal = fatal                  # this provider cannot work (bad key, unknown model)
        self.retry_after = retry_after      # seconds the provider asked us to wait (Retry-After header, or "retry in 12s" in the body)
        self.quota_exhausted = quota_exhausted   # a per-day (not per-minute) quota is spent: waiting a minute will not help
        self.too_large = too_large          # this one request exceeds a per-minute token limit: waiting cannot help, a smaller one can


@dataclass
class Usage:
    tokens_in: int = 0
    tokens_out: int = 0
    calls: int = 0
    cached_in: int | None = None        # input tokens the provider says it served from a prompt cache; None = the provider did not report it

    def add(self, other: "Usage") -> None:
        self.tokens_in += other.tokens_in
        self.tokens_out += other.tokens_out
        self.calls += other.calls
        if other.cached_in is not None:
            self.cached_in = (self.cached_in or 0) + other.cached_in


@dataclass
class Reply:
    text: str
    usage: Usage = field(default_factory=Usage)
    provider: str = ""
    model: str = ""


class ChatProvider(Protocol):
    name: str
    model: str

    def chat(self, messages: list[Message], *, max_tokens: int = 2048, temperature: float | None = 0.0,
             timeout: int = 120) -> Reply: ...


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

_KEY_LIKE = re.compile(r"(?i)(sk-[A-Za-z0-9_-]{8,}|pk-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|"
                       r"bearer\s+[A-Za-z0-9._-]{12,})")


def scrub(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Remove API keys (the configured ones and anything key-shaped) from text destined for logs or errors."""
    for s in secrets:
        if s and len(s) >= 6:
            text = text.replace(s, "<redacted>")
    return _KEY_LIKE.sub("<redacted>", text)


def _rate_limit_hints(err, raw: str) -> tuple[float | None, bool]:
    """(seconds to wait, whether a DAILY quota is the cause) from a 429. The wait comes from the Retry-After header, else from the body
    (`"retryDelay": "17s"` or "retry in 17.2s"); a quota id naming a per-day limit means waiting a minute will not help."""
    import re
    wait = None
    try:
        ra = err.headers.get("Retry-After") if getattr(err, "headers", None) else None
        wait = float(ra) if ra else None
    except (TypeError, ValueError):
        wait = None
    if wait is None:
        m = re.search(r'retryDelay"?\s*:\s*"?(\d+(?:\.\d+)?)s', raw) or re.search(r"retry in (\d+(?:\.\d+)?)s", raw, re.I)
        wait = float(m.group(1)) if m else None
    daily = bool(re.search(r"PerDay|per day|daily", raw, re.I))
    return wait, daily


def _post(url: str, body: dict, headers: dict, timeout: int, secrets: tuple[str, ...] = ()) -> dict:
    data = json.dumps(body).encode("utf-8")
    from .. import __version__
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": f"repomap-agentic-sast/{__version__}", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:                    # noqa: S310 - fixed https/http URLs
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace") if hasattr(e, "read") else ""
        detail = scrub(raw[:400], secrets)
        auth = e.code in (401, 403)
        wait, daily = _rate_limit_hints(e, raw)
        # Groq: "Request too large for model ... on tokens per minute": the request alone is over the limit, so no wait helps
        too_large = e.code in (413, 429) and "request too large" in raw.lower()
        raise ProviderError(f"HTTP {e.code}: {detail}",
                            retryable=e.code in (408, 409, 425, 429, 500, 502, 503, 504) and not (e.code == 429 and daily) and not too_large,
                            fatal=auth or e.code == 404, retry_after=wait, quota_exhausted=bool(e.code == 429 and daily), too_large=too_large)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ProviderError(f"network error: {scrub(str(e), secrets)}", retryable=True)
    except ValueError as e:
        raise ProviderError(f"unparseable response: {e}", retryable=True)


def _get(url: str, timeout: int = 3) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:                    # noqa: S310
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# adapters
# ---------------------------------------------------------------------------

class OllamaProvider:
    def __init__(self, model: str, base_url: str | None = None, num_ctx: int = 16384):
        self.model = model
        self.name = f"ollama:{model}"
        self.base_url = (base_url or os.environ.get("OLLAMA_BASE_URL") or os.environ.get("OLLAMA_HOST")
                         or "http://localhost:11434").rstrip("/")
        if not self.base_url.startswith("http"):
            self.base_url = "http://" + self.base_url
        self.num_ctx = num_ctx
        self.local = True

    @staticmethod
    def installed_models(base_url: str | None = None) -> list[dict]:
        base = (base_url or os.environ.get("OLLAMA_BASE_URL") or os.environ.get("OLLAMA_HOST")
                or "http://localhost:11434").rstrip("/")
        if not base.startswith("http"):
            base = "http://" + base
        data = _get(base + "/api/tags")
        return list((data or {}).get("models", []))

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=300) -> Reply:
        opts: dict[str, Any] = {"num_predict": max_tokens, "num_ctx": self.num_ctx}
        if temperature is not None:
            opts["temperature"] = temperature
        data = _post(f"{self.base_url}/api/chat",
                     {"model": self.model, "messages": messages, "stream": False, "options": opts}, {}, timeout)
        try:
            text = data["message"]["content"]
        except (KeyError, TypeError):
            raise ProviderError("ollama returned no message", retryable=True)
        return Reply(text, Usage(data.get("prompt_eval_count", 0), data.get("eval_count", 0), 1), self.name, self.model)


class OpenAIProvider:
    """OpenAI-compatible `/chat/completions`. `gateway="portkey"` switches the auth header and base URL."""

    def __init__(self, model: str, api_key: str, base_url: str = "https://api.openai.com/v1", gateway: str = "openai"):
        self.model = model
        self.name = f"{gateway}:{model}"
        self._key = api_key
        self.base_url = base_url.rstrip("/")
        self.gateway = gateway
        self.local = False
        self._no_temperature = False
        self._legacy_max_tokens = False

    def _headers(self) -> dict:
        if self.gateway == "portkey":
            return {"x-portkey-api-key": self._key}
        return {"Authorization": f"Bearer {self._key}"}

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        for _ in range(3):
            body: dict[str, Any] = {"model": self.model, "messages": messages}
            body["max_tokens" if self._legacy_max_tokens else "max_completion_tokens"] = max_tokens
            if temperature is not None and not self._no_temperature:
                body["temperature"] = temperature
            try:
                data = _post(f"{self.base_url}/chat/completions", body, self._headers(), timeout, (self._key,))
                break
            except ProviderError as e:
                msg = str(e).lower()
                # decide from what THIS request sent (another thread may already have flipped the flags)
                if "temperature" in msg and "temperature" in body:
                    self._no_temperature = True              # some models accept only the default
                    continue
                if "max_completion_tokens" in msg and "max_completion_tokens" in body:
                    self._legacy_max_tokens = True
                    continue
                if "max_tokens" in msg and "max_tokens" in body and "max_completion_tokens" not in body:
                    self._legacy_max_tokens = False
                    continue
                raise
        else:
            raise ProviderError("request parameters rejected", fatal=True)
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError("response had no choices", retryable=True)
        u = data.get("usage") or {}
        cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens")
        return Reply(text, Usage(u.get("prompt_tokens", 0), u.get("completion_tokens", 0), 1, cached if isinstance(cached, int) and not isinstance(cached, bool) else None),
                     self.name, self.model)


class AnthropicProvider:
    def __init__(self, model: str, api_key: str, base_url: str = "https://api.anthropic.com/v1",
                 model_id: str | None = None):
        self.requested = model
        self.model = model_id or _ANTHROPIC_ALIASES.get(model, model)
        self.name = f"anthropic:{model}"
        self._key = api_key
        self.base_url = base_url.rstrip("/")
        self.local = False

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        turns = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
        body: dict[str, Any] = {"model": self.model, "max_tokens": max_tokens, "messages": turns}
        if system:
            body["system"] = system
        if temperature is not None:
            body["temperature"] = temperature
        data = _post(f"{self.base_url}/messages", body,
                     {"x-api-key": self._key, "anthropic-version": "2023-06-01"}, timeout, (self._key,))
        try:
            text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError):
            raise ProviderError("anthropic returned no content", retryable=True)
        u = data.get("usage") or {}
        read, made = u.get("cache_read_input_tokens"), u.get("cache_creation_input_tokens")
        tin = u.get("input_tokens", 0) + (read or 0) + (made or 0)             # Anthropic reports cache reads and writes apart from input_tokens
        return Reply(text, Usage(tin, u.get("output_tokens", 0), 1, read if isinstance(read, int) and not isinstance(read, bool) else None), self.name, self.model)


class ClaudeCodeProvider:
    """The Claude Code app (`claude -p`) as a chat model, so a run can draw on a Claude subscription
    (`CLAUDE_CODE_OAUTH_TOKEN`, from `claude setup-token`) instead of a pay-per-use API key.

    Each call is one non-interactive `claude -p --output-format json` with every built-in tool, MCP server and
    slash command off: it only answers, and RepoMap's own read-only tools do the investigating. It runs in an
    empty temporary directory with project settings ignored, so the repository under review cannot supply
    CLAUDE.md instructions, hooks or settings. When a subscription token is set, ANTHROPIC_API_KEY is removed
    from the child's environment so the call is not billed to an API key instead."""

    def __init__(self, model: str, binary: str = "claude", env=None, guard=None):
        self.model = model
        self.name = f"claude-code:{model}"
        self.binary = binary
        self._env = os.environ if env is None else env
        self.local = False
        from ..usage_guard import get_guard
        self.guard = guard if guard is not None else get_guard(self._env)     # stops new calls at a share of the 5-hour / 7-day window
        # stream-json carries the subscription's usage windows (rate_limit_event); REPOMAP_CLAUDE_OUTPUT=json uses the plain reply
        self.stream = str(self._env.get("REPOMAP_CLAUDE_OUTPUT", "stream-json")).lower() != "json"

    @staticmethod
    def _prompt(turns: list[Message]) -> str:
        if len(turns) == 1 and turns[0]["role"] == "user":
            return turns[0]["content"]
        parts = [f"[{m['role']}]\n{m['content']}" for m in turns]
        return ("The conversation so far follows, one block per turn. Reply as the assistant to the last user turn, "
                "with only the reply itself.\n\n" + "\n\n".join(parts))

    def _child_env(self, max_tokens: int) -> dict:
        env = dict(self._env)
        if env.get("CLAUDE_CODE_OAUTH_TOKEN"):
            env.pop("ANTHROPIC_API_KEY", None)
        env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = str(max_tokens)
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        return env

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        import subprocess
        import tempfile
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        turns = [m for m in messages if m["role"] != "system"]
        if not turns:
            raise ProviderError("claude-code: no user message to answer", fatal=True)
        why = self.guard.blocked() if self.guard is not None else ""
        if why:                                                     # never sent: the subscription is past the configured share
            raise ProviderError(f"claude-code: {why}", quota_exhausted=True)
        secrets = (self._env.get("CLAUDE_CODE_OAUTH_TOKEN", ""), self._env.get("ANTHROPIC_API_KEY", ""))
        with tempfile.TemporaryDirectory(prefix="repomap-claude-") as work:
            cmd = [self.binary, "-p", "--output-format", "stream-json" if self.stream else "json"] + (["--verbose"] if self.stream else []) + [
                   "--model", self.model, "--tools", "",
                   "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--setting-sources", "user"]
            if system:
                sp = os.path.join(work, "system.txt")
                with open(sp, "w", encoding="utf-8") as fh:
                    fh.write(system)
                cmd += ["--system-prompt-file", sp]
            try:
                proc = subprocess.run(cmd, input=self._prompt(turns), capture_output=True, text=True, encoding="utf-8",
                                      errors="replace", timeout=timeout, cwd=work, env=self._child_env(max_tokens))
            except FileNotFoundError:
                raise ProviderError(f"claude-code: the `{self.binary}` command is not installed", fatal=True)
            except subprocess.TimeoutExpired:
                raise ProviderError(f"claude-code: no answer in {timeout}s", retryable=True)
        data = self._read(proc.stdout)
        if proc.returncode != 0 or data.get("is_error") or "result" not in data:
            raise self._error(str(data.get("result") or "") + " " + proc.stderr[-400:], proc.returncode, secrets)
        u = data.get("usage") or {}
        read, made = u.get("cache_read_input_tokens"), u.get("cache_creation_input_tokens")
        tin = (u.get("input_tokens") or 0) + (read or 0) + (made or 0)
        return Reply(str(data["result"]), Usage(tin, u.get("output_tokens") or 0, 1,
                                                read if isinstance(read, int) and not isinstance(read, bool) else None),
                     self.name, self.model)

    def _read(self, stdout: str) -> dict:
        """The result object, from `--output-format json` (one object) or `stream-json` (one event per line). Every rate_limit_event on the
        way goes to the usage guard."""
        text = stdout.strip()
        if not text:
            return {}
        try:
            one = json.loads(text)
            if isinstance(one, dict):
                return one
        except ValueError:
            pass
        result: dict = {}
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            if ev.get("type") == "rate_limit_event" and self.guard is not None:
                self.guard.observe(ev)
            elif ev.get("type") == "result":
                result = ev
        return result

    @staticmethod
    def _error(detail: str, code: int, secrets: tuple[str, ...]) -> ProviderError:
        text = scrub(detail.strip(), secrets)[:400] or f"exit code {code}"
        low = text.lower()
        if re.search(r"invalid api key|/login|authenticat|oauth|unauthori[sz]ed|\b40[13]\b", low):
            return ProviderError(f"claude-code: not signed in or the token was refused: {text}", fatal=True)
        if re.search(r"usage limit|limit reached|hit your limit|out of extra usage", low):
            return ProviderError(f"claude-code: the subscription's usage limit is reached: {text}", quota_exhausted=True)
        if re.search(r"model.*(not found|not available|invalid)|unknown model", low):
            return ProviderError(f"claude-code: {text}", fatal=True)
        if re.search(r"prompt is too long|context.*(length|window)", low):
            return ProviderError(f"claude-code: {text}")
        return ProviderError(f"claude-code: {text}", retryable=True)


# ---------------------------------------------------------------------------
# a chain with fallback, accounting and retry
# ---------------------------------------------------------------------------

class ProviderChain:
    """Tries providers in order. A provider that is *unusable* (auth failure, unknown model, repeated
    network failure) is skipped for the rest of the run; a transient error is retried with
    exponential backoff (about 80 s in all) first.
    Which provider answered is recorded on every Reply, so a report can say so."""

    def __init__(self, providers: list[ChatProvider], *, retries: int = 4, sleep: Callable[[float], None] = time.sleep):
        if not providers:
            raise ProviderUnavailable("no AI provider configured")
        self.providers = providers
        self.dead: dict[str, str] = {}
        self.retries = retries
        self._sleep = sleep
        self.usage = Usage()
        self.by_model: dict[str, Usage] = {}
        self.served: dict[str, int] = {}        # provider name -> calls it actually answered
        self.retry_count = 0                    # transient errors that were retried
        self.failure_count = 0                  # calls that ended in ProviderUnavailable
        self._lock = threading.Lock()
        self.name = "->".join(p.name for p in providers)
        self.model = providers[0].model

    @property
    def local_only(self) -> bool:
        return all(getattr(p, "local", False) for p in self.providers)

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        errors: list[str] = []
        for p in self.providers:
            if p.name in self.dead:
                errors.append(f"{p.name}: {self.dead[p.name]}")
                continue
            limit = max_tokens
            for attempt in range(self.retries + 1):
                try:
                    r = p.chat(messages, max_tokens=limit, temperature=temperature, timeout=timeout)
                    with self._lock:
                        self.usage.add(r.usage)
                        self.by_model.setdefault(r.model, Usage()).add(r.usage)
                        self.served[p.name] = self.served.get(p.name, 0) + 1
                    return r
                except ProviderError as e:
                    if e.fatal or getattr(e, "quota_exhausted", False):
                        # a daily quota will not come back within this run: skip the provider for the rest of it instead of asking again
                        # for every finding
                        self.dead[p.name] = str(e)[:160]
                        errors.append(f"{p.name}: {self.dead[p.name]}")
                        break
                    if getattr(e, "too_large", False) and limit > 512 and attempt < self.retries:
                        # ask again at once for less output; below 512 tokens the answer would be cut, so the next provider is tried
                        limit = max(512, limit // 2)
                        with self._lock:
                            self.retry_count += 1
                        continue
                    if e.retryable and attempt < self.retries:
                        with self._lock:
                            self.retry_count += 1
                        # 2, 6, 18, 54 s rides out a short outage; a rate limit's own wait (Retry-After) is honoured when longer
                        self._sleep(min(60.0, max(2.0 * 3 ** attempt, float(e.retry_after or 0))))
                        continue
                    errors.append(f"{p.name}: {str(e)[:160]}")
                    break                       # a rejected request is not a dead provider: only auth/404 are fatal
        with self._lock:
            self.failure_count += 1
        raise ProviderUnavailable("every AI provider failed: " + "; ".join(errors))


@dataclass
class ModelRouter:
    """`fast` for classification / summarising / deduplication; `reasoning` for authorization, business
    logic, multi-step attack paths and verification. Either may be the same chain (e.g. one local model)."""
    fast: ProviderChain
    reasoning: ProviderChain

    @property
    def usage(self) -> Usage:
        total = Usage()
        seen = set()
        for c in (self.fast, self.reasoning):
            if id(c) not in seen:
                seen.add(id(c))
                total.add(c.usage)
        return total

    def describe(self) -> dict:
        served: dict[str, int] = {}
        chains = [self.reasoning] if self.fast is self.reasoning else [self.fast, self.reasoning]
        for c in chains:
            for k, v in c.served.items():
                served[k] = served.get(k, 0) + v
        primary = {self.fast.providers[0].name, self.reasoning.providers[0].name}
        return {"fast": self.fast.name, "reasoning": self.reasoning.name,
                "local_only": self.fast.local_only and self.reasoning.local_only, "served_by": served,
                "fallback_calls": sum(v for k, v in served.items() if k not in primary),
                "dead_providers": {**self.fast.dead, **self.reasoning.dead},
                "provider_retries": sum(c.retry_count for c in chains), "provider_failures": sum(c.failure_count for c in chains)}


# ---------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------

_PREFERRED_LOCAL = ("qwen3", "qwen2.5-coder", "deepseek-r1", "llama3.3", "llama3.1", "gpt-oss", "mistral", "qwen2.5", "llama3")


def _size_b(model: dict) -> float:
    s = str((model.get("details") or {}).get("parameter_size", "")).upper()
    m = re.match(r"([\d.]+)\s*([BM])", s)
    if not m:
        return 0.0
    v = float(m.group(1))
    return v if m.group(2) == "B" else v / 1000


def pick_ollama_model(models: list[dict], wanted: str | None = None) -> tuple[str | None, str]:
    """(model name, warning). `wanted` is honoured when installed; otherwise the largest preferred family."""
    names = [m.get("name", "") for m in models]
    if wanted:
        for n in names:
            if n == wanted or n.split(":")[0] == wanted:
                return n, ""
        return None, f"model {wanted!r} is not installed (installed: {', '.join(names) or 'none'})"
    if not models:
        return None, "no models installed (`ollama pull <model>`)"
    ranked = sorted(models, key=lambda m: (-_rank(m.get("name", "")), -_size_b(m)))
    best = ranked[0]
    warn = ""
    if _size_b(best) and _size_b(best) < 3:
        warn = (f"{best['name']} is a {_size_b(best):g}B model: too small for reliable multi-step security "
                f"reasoning; expect missed findings and malformed tool calls")
    return best["name"], warn


def _rank(name: str) -> int:
    base = name.lower()
    for i, fam in enumerate(_PREFERRED_LOCAL):
        if base.startswith(fam):
            return len(_PREFERRED_LOCAL) - i
    return 0


def _cloud_provider(kind: str, model: str, env) -> ChatProvider | None:
    """Build a cloud adapter if its credentials exist; None otherwise."""
    if kind == "anthropic":
        key = env.get("ANTHROPIC_API_KEY")
        return (AnthropicProvider(model or "claude-opus", key, model_id=env.get("REPO_MAP_ANTHROPIC_MODEL_ID"))
                if key else None)
    if kind == "openai":
        key = env.get("OPENAI_API_KEY")
        if key:
            return OpenAIProvider(model or "gpt-5.6-sol", key, env.get("OPENAI_BASE_URL", "https://api.openai.com/v1"))
        pk = env.get("REPOMAP_LLM_API_KEY")                      # a Portkey gateway key serves the same models
        if pk:
            slug = (env.get("REPOMAP_LLM_MODEL", "") or "").rsplit("/", 1)[0] if "/" in (env.get("REPOMAP_LLM_MODEL") or "") else ""
            name = model or "gpt-5.6-sol"
            if slug and not name.startswith("@"):
                name = f"{slug}/{name}"
            return OpenAIProvider(name, pk, env.get("REPOMAP_LLM_BASE_URL", "https://api.portkey.ai/v1"), "portkey")
        return None
    if kind == "gemini":
        # Google's OpenAI-compatible endpoint. The base URL is overridable (GEMINI_BASE_URL) because some key types (for example Vertex AI express
        # keys) are served from a different host than AI Studio keys.
        key = env.get("GEMINI_API_KEY") or env.get("GOOGLE_API_KEY")
        return (OpenAIProvider(model or "gemini-2.5-pro", key, env.get("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai"), "gemini")
                if key else None)
    if kind == "groq":
        # Groq serves an OpenAI-compatible API; the key is GROQ_API_KEY and the base URL is overridable (GROQ_BASE_URL)
        key = env.get("GROQ_API_KEY")
        return (OpenAIProvider(model or "openai/gpt-oss-120b", key, env.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1"), "groq")
                if key else None)
    if kind == "portkey":
        pk = env.get("REPOMAP_LLM_API_KEY")
        name = model or env.get("REPOMAP_LLM_MODEL", "")
        return OpenAIProvider(name, pk, env.get("REPOMAP_LLM_BASE_URL", "https://api.portkey.ai/v1"), "portkey") \
            if pk and name else None
    return None


def resolve_provider(provider: str | None = None, model: str | None = None, *, env=None,
                     ollama_models: Callable[[], list[dict]] | None = None) -> tuple[ProviderChain, list[str]]:
    """Build the provider chain for one role. Returns (chain, notes). Raises ProviderUnavailable."""
    env = os.environ if env is None else env
    provider = (provider or env.get("REPO_MAP_AI_PROVIDER") or "").lower() or None
    model = model or env.get("REPO_MAP_AI_MODEL") or None
    list_models = ollama_models or OllamaProvider.installed_models
    notes: list[str] = []
    chain: list[ChatProvider] = []

    def local(wanted: str | None) -> ChatProvider | None:
        models = list_models()
        name, warn = pick_ollama_model(models, wanted)
        if warn:
            notes.append(f"ollama: {warn}")
        return OllamaProvider(name, env.get("OLLAMA_BASE_URL")) if name else None

    if provider in (None, "ollama"):
        p = local(model if provider == "ollama" else None)
        if p:
            chain.append(p)
        if provider == "ollama" and not chain:
            raise ProviderUnavailable("Ollama is selected but unavailable. " + "; ".join(notes or ["not reachable at "
                                      + (env.get("OLLAMA_BASE_URL") or "http://localhost:11434")]))
        if provider is None:
            for kind in ("anthropic", "openai"):                   # Ollama absent: use a configured cloud key
                c = _cloud_provider(kind, "", env)
                if c:
                    chain.append(c)
                    notes.append(f"Ollama not reachable; using {c.name}")
                    break
    elif provider in ("openai", "anthropic", "portkey"):
        c = _cloud_provider(provider, model or "", env)
        if c:
            chain.append(c)
        else:
            notes.append(f"{provider}: no credentials in the environment")
        # documented fallback: Ollama, if configured. REPO_MAP_AI_FALLBACK=0 turns it off (e.g. for benchmarks,
        # where a silent switch to a small local model would contaminate the result).
        fb = local(None) if env.get("REPO_MAP_AI_FALLBACK", "1") != "0" else None
        if fb:
            chain.append(fb)
            if not c:
                notes.append("falling back to Ollama")
    else:
        raise ProviderUnavailable(f"unknown provider {provider!r} (use ollama, openai or anthropic)")
    if not chain:
        raise ProviderUnavailable("no usable AI provider. " + " ".join(notes)
                                  + " Set REPO_MAP_AI_PROVIDER and the matching key (OPENAI_API_KEY / ANTHROPIC_API_KEY),"
                                    " or start Ollama and pull a model. A deterministic-only scan is a different tool:"
                                    " run `repomap security` without --agentic.")
    return ProviderChain(chain), notes


def build_router(*, provider: str | None = None, model: str | None = None, fast_provider: str | None = None,
                 fast_model: str | None = None, reasoning_provider: str | None = None,
                 reasoning_model: str | None = None, env=None,
                 ollama_models: Callable[[], list[dict]] | None = None) -> tuple[ModelRouter, list[str]]:
    """`--model` sets both roles; `fast_*` / `reasoning_*` (or REPO_MAP_AI_FAST_MODEL / _REASONING_MODEL)
    override one."""
    env = os.environ if env is None else env
    fm = fast_model or env.get("REPO_MAP_AI_FAST_MODEL")
    rm = reasoning_model or env.get("REPO_MAP_AI_REASONING_MODEL")
    reasoning, n1 = resolve_provider(reasoning_provider or provider, rm or model, env=env, ollama_models=ollama_models)
    if fm or fast_provider:
        fast, n2 = resolve_provider(fast_provider or provider, fm or model, env=env, ollama_models=ollama_models)
    else:
        fast, n2 = reasoning, []
    return ModelRouter(fast, reasoning), n1 + n2
