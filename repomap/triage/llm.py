"""One explicit model per stage, with schema-validated JSON replies.

Unlike the research engine's provider chain there is no silent fallback here: a stage is served by exactly the
(provider, model) it was configured with, and the reply records which model actually answered. An explicit
fallback (Qwen -> Luna) is pipeline logic, decided and logged by the pipeline, never by this layer.

Egress guard: a prompt bound for a non-local provider is passed through secret redaction first, whatever the caller
did, so a secret value cannot reach an API model by a missed code path.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from ..sast.providers import (AnthropicProvider, ChatProvider, ClaudeCodeProvider, OllamaProvider, ProviderError, ProviderUnavailable,
                              _cloud_provider)
from .config import ModelSpec
from .redact import redact_text

Validator = Callable[[dict], "str | None"]       # returns an error message, or None when the object is valid


@dataclass
class JsonResult:
    ok: bool
    data: dict | None = None
    error: str = ""
    model: str = ""                  # the model that actually answered ("" when no call succeeded)
    unavailable: bool = False        # the provider could not be reached (distinct from a bad answer)
    attempts: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cached_in: int | None = None     # input tokens served from the provider's prompt cache (None: the provider did not report it)
    stopped: str = ""                # "budget_run" when the request was NOT sent because it would have crossed the run's token budget
    seconds: float = 0.0             # wall-clock time spent in provider calls for this result
    raw: str = ""
    budget_exhaustions: int = 0      # replies that were empty because the model spent its whole output budget reasoning
    provider_retries: int = 0        # transient provider errors that were retried
    final_max_tokens: int = 0        # the output budget of the last request made


@dataclass
class StageStats:
    calls: int = 0
    schema_failures: int = 0
    unavailable: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cached_in: int | None = None
    seconds: float = 0.0
    budget_exhaustions: int = 0
    provider_retries: int = 0
    models_seen: dict = field(default_factory=dict)       # served model -> calls


def build_provider(spec: ModelSpec, env=None) -> ChatProvider:
    """Exactly the requested provider/model. Raises ProviderUnavailable when it cannot be built; never substitutes."""
    env = os.environ if env is None else env
    if spec.provider == "ollama":
        have = {m.get("name") for m in OllamaProvider.installed_models()}
        if spec.model not in have and f"{spec.model}:latest" not in have:
            raise ProviderUnavailable(f"Ollama model {spec.model!r} is not installed (installed: {sorted(x for x in have if x)}); "
                                      f"run `ollama pull {spec.model}`")
        return OllamaProvider(spec.model)
    if spec.provider == "cloudflare":
        from .cfchat import NEURONS_PER_USD, CloudflareChat
        from .clef import DEFAULT_DAILY_BUDGET, UsageLedger
        acct, tok = env.get("CLOUDFLARE_ACCOUNT_ID"), env.get("CLOUDFLARE_API_TOKEN")
        if not (acct and tok):
            raise ProviderUnavailable("cloudflare: CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN are required")
        ledger = UsageLedger(budget=float(env.get("CLEF_DAILY_NEURON_BUDGET", DEFAULT_DAILY_BUDGET)))
        return CloudflareChat(spec.model, acct, tok, ledger, per_usd=float(env.get("CLOUDFLARE_NEURONS_PER_USD", NEURONS_PER_USD)))
    if spec.provider == "pool":
        # model = "provider:model,provider:model": tried in order; a member that is out of quota is skipped, and every reply names the model that served it
        from .cfchat import PoolProvider
        members, skipped = [], []
        for part in [x.strip() for x in spec.model.split(",") if x.strip()]:
            prov, _, mod = part.partition(":")
            try:
                members.append(build_provider(ModelSpec(prov, mod), env))
            except ProviderUnavailable as e:
                skipped.append(f"{part}: {e}")
        if not members:
            raise ProviderUnavailable("pool: no member could be built (" + "; ".join(skipped) + ")")
        return PoolProvider(members)
    if spec.provider in ("openai", "anthropic", "gemini", "groq"):
        p = _cloud_provider(spec.provider, spec.model, env)
        if p is None:
            raise ProviderUnavailable(f"{spec.provider}: no credentials in the environment for {spec.model!r}")
        return p
    if spec.provider == "claude-code":
        import shutil
        binary = env.get("REPOMAP_CLAUDE_BIN") or "claude"
        if not shutil.which(binary):
            raise ProviderUnavailable(f"claude-code: the `{binary}` command is not on PATH (npm install -g @anthropic-ai/claude-code)")
        return ClaudeCodeProvider(spec.model, binary, env)
    if spec.provider == "none":
        raise ProviderUnavailable("turned off in the configuration (provider: none)")
    if spec.provider == "clef":
        raise ProviderUnavailable("the clef provider is not configured: see docs/triage.md (Phase C)")
    raise ProviderUnavailable(f"unknown provider {spec.provider!r}")


#: A reasoning model spends part of its output budget thinking before it writes a visible reply. When the budget is too small the
#: visible reply is EMPTY and the whole budget is reported as used (observed live: 0 characters, tokens_out == max_tokens). That is not a
#: formatting error, so the remedy is more budget, not a scolding. The budget grows by this factor up to the ceiling.
BUDGET_GROWTH = 4
MAX_TOKENS_CEILING = 16000
MAX_RATE_WAIT = 90.0                     # the longest a single rate-limit wait may be
BUDGET_RETRIES = 2                       # escalations allowed per turn
PROVIDER_BACKOFF = (2.0, 6.0, 18.0)      # seconds between attempts at a retryable provider error (HTTP 5xx, 429, network)


def _sleep(seconds: float) -> None:
    """Backoff between provider attempts. One indirection so tests can silence it without patching `time`."""
    time.sleep(seconds)


def _exhausted(reply, max_tokens: int) -> bool:
    return not (reply.text or "").strip() and reply.usage.tokens_out >= int(max_tokens * 0.9)


class StageClient:
    """A configured model for one pipeline stage."""

    def __init__(self, spec: ModelSpec, provider: ChatProvider | None = None, *, env=None, timeout: int = 180, sleep=None):
        self._sleep = sleep
        self.exhausted = ""                      # why this client can serve no more requests until a quota resets ("" while it can)
        self._rate_lock = threading.Lock()
        self._next_slot = 0.0
        self.spec = spec
        self._provider = provider
        self._env = env
        self.timeout = timeout
        self.stats = StageStats()
        self.sink: Callable[[dict], None] | None = None          # receives one event per provider call (see usage.CallLog)
        self.gate = None                                         # a usage.RunBudget: a hosted request reserves its estimated tokens before it is sent and settles the actual ones
        self._error = ""
        if provider is None:
            try:
                self._provider = build_provider(spec, env)
            except ProviderUnavailable as e:
                self._error = str(e)

    @property
    def available(self) -> bool:
        return self._provider is not None

    @property
    def error(self) -> str:
        return self._error

    @property
    def local(self) -> bool:
        return bool(getattr(self._provider, "local", False))

    def _throttle(self) -> None:
        """At most `spec.rpm` requests a minute from this client (all threads share it): the way to stay inside a free tier."""
        rpm = getattr(self.spec, "rpm", None)
        if not rpm:
            return
        gap = 60.0 / rpm
        with self._rate_lock:
            wait = self._next_slot - time.monotonic()
            self._next_slot = max(self._next_slot, time.monotonic()) + gap
        if wait > 0:
            (self._sleep or _sleep)(wait)

    def complete_json(self, system: str, user: str, validate: Validator, *, max_tokens: int = 700, retries: int = 1,
                      temperature: float | None = 0.0) -> JsonResult:
        return self.chat_json([{"role": "system", "content": system}, {"role": "user", "content": user}], validate,
                              max_tokens=max_tokens, retries=retries, temperature=temperature)

    def _emit(self, outcome: str, res: JsonResult, attempt: int, seconds: float, reply=None, error: str = "", reserved: int = 0) -> None:
        """One accounting event per provider call, retries and failures included. Nothing is estimated: a count the provider did not report is None."""
        if self.sink is None:
            return
        from .usage import current_context
        u = getattr(reply, "usage", None)
        ev = {"ts": round(time.time(), 3), **current_context(), "configured": self.spec.label, "model": (res.model or getattr(self._provider, "model", "")) if reply else "",
              "local": self.local, "attempt": attempt, "outcome": outcome, "seconds": round(seconds, 3),
              "tokens_in": u.tokens_in if u else 0, "tokens_out": u.tokens_out if u else 0, "cached_in": getattr(u, "cached_in", None) if u else None}
        if error:
            ev["error"] = error[:200]
        if self.gate is not None and not self.local:
            ev["reserved"] = reserved
            ev["run_tokens_used"], ev["run_tokens_in_flight"] = self.gate.used, self.gate.reserved
        try:
            self.sink(ev)
        except Exception:                                                # accounting must never break a run
            pass

    def _chat(self, messages: list[dict], max_tokens: int, temperature, res: JsonResult):
        """One provider call, retrying a transient error with backoff. Raises the last error when it persists."""
        for i in range(len(PROVIDER_BACKOFF) + 1):
            self._throttle()
            try:
                return self._provider.chat(messages, max_tokens=max_tokens, temperature=temperature, timeout=self.timeout)
            except ProviderError as e:
                if not getattr(e, "retryable", False) or getattr(e, "fatal", False) or i == len(PROVIDER_BACKOFF):
                    raise
                res.provider_retries += 1
                self.stats.provider_retries += 1
                # A rate limit says how long to wait; waiting less just burns another request, so honour it (bounded).
                ask = getattr(e, "retry_after", None)
                (self._sleep or _sleep)(min(max(PROVIDER_BACKOFF[i], (ask or 0) + 0.5), MAX_RATE_WAIT))

    def estimate_tokens(self, messages: list[dict], out_cap: int) -> int:
        """What a request is likely to use, for the budget reservation: the prompt at a conservative 3.5 characters per token, plus the expected reply (never above its cap)."""
        return int(sum(len(m.get("content", "")) + 12 for m in messages) / 3.5) + 20 + max(int(out_cap), 0)

    def chat_json(self, messages: list[dict], validate: Validator, *, max_tokens: int = 700, retries: int = 1,
                  temperature: float | None = 0.0, ceiling: int = MAX_TOKENS_CEILING, expect_out: int = 600) -> JsonResult:
        """One model turn over an existing conversation: the reply must be one JSON object that passes `validate`.

        Recovery, in the order it is tried:
          * a transient provider error (HTTP 5xx/429, network) is retried with backoff;
          * an EMPTY reply that used its whole output budget (a reasoning model out of room) is retried with a larger budget, up to
            `ceiling`, without a corrective message;
          * any other reply that fails validation is retried `retries` times with the problem named.
        The caller owns the conversation history."""
        from ..sast.prompts import extract_json
        if self._provider is None:
            self.stats.unavailable += 1
            return JsonResult(False, error=f"provider unavailable: {self._error}", unavailable=True)
        messages = [dict(m) for m in messages]
        if not self.local:                                                      # egress guard
            messages = [{**m, "content": redact_text(m["content"])} for m in messages]
        res = JsonResult(False)
        budget, escalations, fixes = max_tokens, 0, 0
        while True:
            held, est = 0, 0
            if self.gate is not None and not self.local:                # reserve before dispatch; the promise is settled with the provider's own count
                est = self.estimate_tokens(messages, budget if escalations else min(budget, expect_out))
                allowed, why, held = self.gate.reserve_tokens(est)
                if not allowed:
                    res.error, res.stopped = why, "budget_run"
                    self._emit("budget-denied", res, res.attempts + 1, 0.0, error=why, reserved=est)
                    return res
            res.attempts += 1
            res.final_max_tokens = budget
            t0 = time.monotonic()
            try:
                reply = self._chat(messages, budget, temperature, res)
            except (ProviderError, ProviderUnavailable) as e:
                if held:
                    self.gate.settle(held, 0)                           # nothing was served
                if getattr(e, "quota_exhausted", False) or (getattr(e, "fatal", False) and "quota" in str(e).lower()):
                    self.exhausted = str(e)[:240]                       # every model behind this client is out of quota for now
                dt = time.monotonic() - t0
                res.seconds += dt
                self.stats.seconds += dt
                self._emit("provider-error", res, res.attempts, dt, error=str(e), reserved=est)
                self.stats.unavailable += 1
                res.error, res.unavailable = f"provider error: {str(e)[:200]}", True
                return res
            if held:
                self.gate.settle(held, reply.usage.tokens_in + reply.usage.tokens_out)
            self.stats.calls += 1
            self.stats.tokens_in += reply.usage.tokens_in
            self.stats.tokens_out += reply.usage.tokens_out
            res.tokens_in += reply.usage.tokens_in
            res.tokens_out += reply.usage.tokens_out
            dt = time.monotonic() - t0
            res.seconds += dt
            self.stats.seconds += dt
            if getattr(reply.usage, "cached_in", None) is not None:
                res.cached_in = (res.cached_in or 0) + reply.usage.cached_in
                self.stats.cached_in = (self.stats.cached_in or 0) + reply.usage.cached_in
            res.model = reply.model or self._provider.model
            self.stats.models_seen[res.model] = self.stats.models_seen.get(res.model, 0) + 1
            res.raw = reply.text
            if _exhausted(reply, budget):
                self._emit("empty-budget", res, res.attempts, dt, reply, reserved=est)
                res.budget_exhaustions += 1
                self.stats.budget_exhaustions += 1
                if budget < ceiling and escalations < BUDGET_RETRIES:
                    budget, escalations = min(budget * BUDGET_GROWTH, ceiling), escalations + 1
                    continue                                                    # same messages, more room
                res.error = f"the model used its whole output budget ({budget} tokens) without producing a reply"
                return res
            data = extract_json(reply.text)
            problem = "reply was not a single JSON object" if data is None else validate(data)
            if problem is None:
                self._emit("ok", res, res.attempts, dt, reply, reserved=est)
                res.ok, res.data, res.error = True, data, ""
                return res
            self._emit("invalid", res, res.attempts, dt, reply, error=problem, reserved=est)
            self.stats.schema_failures += 1
            res.error = problem
            if fixes >= retries:
                return res
            fixes += 1
            messages = messages + [{"role": "assistant", "content": reply.text[:1500]},
                                   {"role": "user", "content": f"Your reply failed validation: {problem}. "
                                                               "Reply with ONLY the JSON object, matching the schema exactly."}]
