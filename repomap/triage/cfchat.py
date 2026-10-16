"""Cloudflare Workers AI as a chat model, and a pool that spreads one stage over several models.

Both exist for one reason: keeping the pipeline running on free allowances. A single free quota (Gemini's 20 requests a day per model, Cloudflare's
10,000 Neurons a day) is too small for a run; several of them together, used in order and skipped when spent, are not.

`CloudflareChat` calls Workers AI's OpenAI-compatible endpoint with the account's API token. Every request is charged against the same daily
`UsageLedger` the Clef stage uses (a request that would overspend is refused BEFORE it is sent, and a failed request is refunded), so Clef and the
chat models share one budget and the free allowance is never silently exceeded.

`PoolProvider` tries its members in order. A member whose daily quota is spent is skipped for the rest of the run; one that is only rate-limited is
skipped until its wait is over; any other error is raised so the caller's normal retry rules apply. Each reply carries the model that ACTUALLY served
it, so the per-finding routing record is truthful about which model produced which answer.
"""
from __future__ import annotations

import json
import threading
import time

from ..sast.providers import ProviderError, Reply, Usage, _post
from .clef import UsageLedger

#: USD per million tokens (input, output), from Cloudflare's model catalogue. An unknown model is charged at the conservative default.
PRICES = {
    "@cf/zai-org/glm-4.7-flash": (0.0605, 0.4), "@cf/zai-org/glm-5.3-flash": (0.15, 0.5), "@cf/google/gemma-4-26b-a4b-it": (0.1, 0.3),
    "@cf/openai/gpt-oss-20b": (0.2, 0.3), "@cf/openai/gpt-oss-120b": (0.35, 0.75), "@cf/qwen/qwen3-30b-a3b-fp8": (0.0509, 0.335),
    "@cf/qwen/qwen3.8-27b": (0.45, 3.2), "@cf/mistralai/mistral-small-3.1-24b-instruct": (0.351, 0.555), "@cf/meta/llama-3.3-70b-instruct-fp8-fast": (0.293, 2.253),
    "@cf/meta/llama-4-scout-17b-16e-instruct": (0.27, 0.85), "@cf/ibm-granite/granite-4.0-h-micro": (0.017, 0.112),
    "@cf/nvidia/nemotron-3-120b-a12b": (0.5, 1.5), "@cf/deepseek-ai/deepseek-v4-flash-0731": (0.44, 1.32),
}
DEFAULT_PRICE = (1.0, 4.0)
#: Extra request fields per model. The reasoning models here think at length unless told not to, and the thinking is billed as output: measured on a
#: trivial JSON reply, glm-4.7-flash produced 2,404 tokens with thinking on and 87 with it off (gemma-4: 2,143 vs 55). The agents reason in their
#: visible replies, so thinking is switched off (or set low) wherever the model accepts it.
EXTRA = {
    "@cf/zai-org/glm-4.7-flash": {"chat_template_kwargs": {"enable_thinking": False}},
    "@cf/zai-org/glm-5.3-flash": {"chat_template_kwargs": {"enable_thinking": False}},
    "@cf/google/gemma-4-26b-a4b-it": {"chat_template_kwargs": {"enable_thinking": False}},
    "@cf/qwen/qwen3-30b-a3b-fp8": {"chat_template_kwargs": {"enable_thinking": False}},
    "@cf/qwen/qwen3.8-27b": {"chat_template_kwargs": {"enable_thinking": False}},
    "@cf/openai/gpt-oss-20b": {"reasoning_effort": "low"},
    "@cf/openai/gpt-oss-120b": {"reasoning_effort": "low"},
}
#: Neurons per USD, used only to ESTIMATE a request before it is sent: Cloudflare's headline rate, $0.011 per 1,000 Neurons. Measured against the
#: `usage.neurons` every chat response reports (a 172-token-in, 78-token-out gpt-oss-120b call: 10.79 Neurons reported, 10.8 estimated), this is accurate;
#: the real, reported figure replaces the estimate after every call. Override with CLOUDFLARE_NEURONS_PER_USD.
NEURONS_PER_USD = 1000.0 / 0.011
_CHARS_PER_TOKEN = 3.0
_EXPECTED_OUT = 900                     # tokens reserved for the answer before the real usage is known (the ledger is corrected afterwards)


def neurons_for(model: str, tokens_in: float, tokens_out: float, per_usd: float = NEURONS_PER_USD) -> float:
    pin, pout = PRICES.get(model, DEFAULT_PRICE)
    return (tokens_in * pin + tokens_out * pout) / 1e6 * per_usd


class CloudflareChat:
    local = False

    def __init__(self, model: str, account_id: str, token: str, ledger: UsageLedger, *, base_url: str = "https://api.cloudflare.com/client/v4",
                 per_usd: float = NEURONS_PER_USD):
        self.model, self.name = model, f"cloudflare:{model}"
        self._account, self._token, self.ledger, self.per_usd = account_id, token, ledger, per_usd
        self.base_url = base_url.rstrip("/")

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        est = neurons_for(self.model, len(json.dumps(messages, ensure_ascii=False)) / _CHARS_PER_TOKEN, min(max_tokens, _EXPECTED_OUT), self.per_usd)
        if not self.ledger.reserve(est):
            st = self.ledger.status()
            raise ProviderError(f"Cloudflare daily Neuron budget reached ({st['neurons']:.0f} of {st['budget']:.0f} used today UTC; resets 00:00 UTC)",
                                quota_exhausted=True)
        body = {"model": self.model, "messages": messages, "max_tokens": max_tokens, **EXTRA.get(self.model, {})}
        if temperature is not None:
            body["temperature"] = temperature
        try:
            data = _post(f"{self.base_url}/accounts/{self._account}/ai/v1/chat/completions", body, {"Authorization": f"Bearer {self._token}"}, timeout,
                         (self._token, self._account))
        except ProviderError:
            self.ledger.adjust(-est)                                   # nothing was served, nothing is charged
            raise
        try:
            msg = data["choices"][0]["message"]
            text = msg.get("content") or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError("response had no choices", retryable=True)
        u = data.get("usage") or {}
        tin, tout = int(u.get("prompt_tokens", 0) or 0), int(u.get("completion_tokens", 0) or 0)
        real = u.get("neurons")                                       # Cloudflare reports what the request actually cost
        if isinstance(real, (int, float)) and not isinstance(real, bool):
            self.ledger.adjust(float(real) - est)
        elif tin or tout:
            self.ledger.adjust(neurons_for(self.model, tin, tout, self.per_usd) - est)
        cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens")
        return Reply(text, Usage(tin, tout, 1, cached if isinstance(cached, int) and not isinstance(cached, bool) else None), self.name, self.model)


class PoolProvider:
    local = False

    def __init__(self, members: list, clock=time.monotonic):
        if not members:
            raise ValueError("a pool needs at least one member")
        self.members, self._clock = list(members), clock
        self.model = members[0].model
        self.name = "pool:" + "+".join(m.name for m in members)
        self._dead: dict[int, str] = {}                      # index -> why: spent for the rest of the run
        self._cool: dict[int, float] = {}                    # index -> monotonic time its rate limit ends
        self._lock = threading.Lock()
        self.served: dict[str, int] = {}

    def status(self) -> dict:
        return {"members": [m.name for m in self.members], "exhausted": dict((self.members[i].name, why) for i, why in self._dead.items()), "served": dict(self.served)}

    def chat(self, messages, *, max_tokens=2048, temperature=0.0, timeout=180) -> Reply:
        last: ProviderError | None = None
        for i, m in enumerate(self.members):
            with self._lock:
                if i in self._dead or self._cool.get(i, 0) > self._clock():
                    continue
            try:
                r = m.chat(messages, max_tokens=max_tokens, temperature=temperature, timeout=timeout)
            except ProviderError as e:
                last = e
                with self._lock:
                    if getattr(e, "quota_exhausted", False) or getattr(e, "fatal", False):
                        self._dead[i] = str(e)[:160]
                    elif getattr(e, "retryable", False):
                        self._cool[i] = self._clock() + min(max(getattr(e, "retry_after", None) or 30.0, 1.0), 90.0)
                    else:
                        raise
                continue
            self.model = r.model or m.model
            with self._lock:
                self.served[r.model] = self.served.get(r.model, 0) + 1
            return r
        if last is not None and len(self._dead) < len(self.members):
            raise last                                            # someone is only cooling down: let the caller's retry rules wait
        raise ProviderError("every model in the pool has used its quota: " + "; ".join(f"{self.members[i].name}: {w[:60]}" for i, w in self._dead.items()),
                            fatal=True)
