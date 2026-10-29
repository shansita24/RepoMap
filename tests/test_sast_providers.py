"""Provider abstraction: selection and fallback rules, the three adapters' request shapes, key hygiene."""
import json

import pytest

from repomap.sast import providers as P
from repomap.sast.providers import (AnthropicProvider, ModelRouter, OllamaProvider, OpenAIProvider, ProviderChain,
                                    ProviderError, ProviderUnavailable, Reply, Usage, build_router, pick_ollama_model,
                                    resolve_provider, scrub)


def models(*pairs):
    return lambda: [{"name": n, "details": {"parameter_size": s}} for n, s in pairs]


NONE = models()
BIG = models(("qwen2.5-coder:32b", "32B"), ("llama3.1:8b", "8B"))


class Fake:
    local = False

    def __init__(self, name, replies=None, fail=None, model="m"):
        self.name, self.model, self.replies, self.fail, self.calls = name, model, list(replies or ["ok"]), fail, 0

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        self.calls += 1
        if self.fail:
            raise self.fail
        return Reply(self.replies.pop(0) if self.replies else "ok", Usage(10, 5, 1), self.name, self.model)


# ---------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------

def test_ollama_is_the_default_when_reachable_and_picks_the_best_installed_model():
    chain, notes = resolve_provider(env={}, ollama_models=BIG)
    assert chain.providers[0].name == "ollama:qwen2.5-coder:32b" and chain.local_only


def test_a_tiny_local_model_works_but_carries_an_explicit_warning():
    chain, notes = resolve_provider(env={}, ollama_models=models(("qwen2.5:0.5b", "494M")))
    assert chain.providers[0].model == "qwen2.5:0.5b"
    assert any("too small for reliable multi-step security reasoning" in n for n in notes)


def test_ollama_selected_but_missing_is_an_error_not_a_silent_downgrade():
    with pytest.raises(ProviderUnavailable, match="Ollama is selected but unavailable"):
        resolve_provider("ollama", env={}, ollama_models=NONE)
    with pytest.raises(ProviderUnavailable, match="not installed"):
        resolve_provider("ollama", "nope", env={}, ollama_models=BIG)


def test_explicit_ollama_model_is_honoured():
    chain, _ = resolve_provider("ollama", "llama3.1", env={}, ollama_models=BIG)
    assert chain.providers[0].model == "llama3.1:8b"


@pytest.mark.parametrize("model", ["gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-6-luna", "gpt-6-sol"])
def test_openai_models_pass_through_unchanged(model):
    chain, _ = resolve_provider("openai", model, env={"OPENAI_API_KEY": "sk-test-123456"}, ollama_models=NONE)
    p = chain.providers[0]
    assert isinstance(p, OpenAIProvider) and p.model == model and p.base_url == "https://api.openai.com/v1"


def test_claude_opus_alias_maps_to_the_api_id_and_can_be_overridden():
    chain, _ = resolve_provider("anthropic", "claude-opus", env={"ANTHROPIC_API_KEY": "k" * 20}, ollama_models=NONE)
    p = chain.providers[0]
    assert isinstance(p, AnthropicProvider) and p.model == "claude-opus-5-5"
    chain, _ = resolve_provider("anthropic", "claude-opus",
                                env={"ANTHROPIC_API_KEY": "k" * 20, "REPO_MAP_ANTHROPIC_MODEL_ID": "claude-x"},
                                ollama_models=NONE)
    assert chain.providers[0].model == "claude-x"


def test_a_portkey_gateway_key_serves_openai_model_names_under_its_slug():
    env = {"REPOMAP_LLM_API_KEY": "pk-secret-123456", "REPOMAP_LLM_MODEL": "@team-key/gpt-5.6-luna"}
    chain, _ = resolve_provider("openai", "gpt-5.6-sol", env=env, ollama_models=NONE)
    p = chain.providers[0]
    assert p.gateway == "portkey" and p.model == "@team-key/gpt-5.6-sol" and "portkey.ai" in p.base_url
    assert p._headers() == {"x-portkey-api-key": "pk-secret-123456"}


def test_env_configuration_is_read():
    env = {"REPO_MAP_AI_PROVIDER": "openai", "REPO_MAP_AI_MODEL": "gpt-6-sol", "OPENAI_API_KEY": "sk-test-123456"}
    chain, _ = resolve_provider(env=env, ollama_models=NONE)
    assert chain.providers[0].name == "openai:gpt-6-sol"
    chain, _ = resolve_provider("ollama", env={"OLLAMA_BASE_URL": "http://gpu-box:11434"}, ollama_models=BIG)
    assert chain.providers[0].base_url == "http://gpu-box:11434"


def test_cloud_without_credentials_falls_back_to_ollama_and_says_so():
    chain, notes = resolve_provider("openai", "gpt-6-sol", env={}, ollama_models=BIG)
    assert chain.providers[0].name.startswith("ollama:") and any("no credentials" in n for n in notes)


def test_cloud_with_credentials_keeps_ollama_as_the_documented_fallback():
    chain, _ = resolve_provider("anthropic", env={"ANTHROPIC_API_KEY": "k" * 20}, ollama_models=BIG)
    assert [p.name.split(":")[0] for p in chain.providers] == ["anthropic", "ollama"]


def test_nothing_usable_is_a_clear_error_that_does_not_offer_a_fake_scan():
    with pytest.raises(ProviderUnavailable) as e:
        resolve_provider(None, env={}, ollama_models=NONE)
    msg = str(e.value)
    assert "no usable AI provider" in msg and "OPENAI_API_KEY" in msg and "without --agentic" in msg
    with pytest.raises(ProviderUnavailable, match="unknown provider"):
        resolve_provider("gemini", env={}, ollama_models=NONE)


def test_unspecified_provider_uses_a_configured_cloud_key_when_ollama_is_down():
    chain, notes = resolve_provider(None, env={"ANTHROPIC_API_KEY": "k" * 20}, ollama_models=NONE)
    assert chain.providers[0].name == "anthropic:claude-opus" and any("Ollama not reachable" in n for n in notes)


def test_pick_ollama_model_edges():
    assert pick_ollama_model([], None)[0] is None
    name, warn = pick_ollama_model([{"name": "mystery:1b", "details": {"parameter_size": "1B"}}])
    assert name == "mystery:1b" and "too small" in warn


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------

def test_router_uses_separate_fast_and_reasoning_models_and_sums_usage():
    env = {"OPENAI_API_KEY": "sk-test-123456"}
    router, _ = build_router(provider="openai", model="gpt-6-sol", fast_model="gpt-5.6-luna", env=env, ollama_models=NONE)
    assert router.fast.model == "gpt-5.6-luna" and router.reasoning.model == "gpt-6-sol"
    router.fast.usage.add(Usage(1, 2, 1))
    router.reasoning.usage.add(Usage(10, 20, 1))
    assert (router.usage.tokens_in, router.usage.tokens_out) == (11, 22)


def test_router_defaults_to_one_chain_and_env_overrides_apply():
    env = {"OPENAI_API_KEY": "sk-test-123456", "REPO_MAP_AI_FAST_MODEL": "gpt-5.6-luna", "REPO_MAP_AI_REASONING_MODEL": "gpt-6-sol"}
    router, _ = build_router(provider="openai", env=env, ollama_models=NONE)
    assert (router.fast.model, router.reasoning.model) == ("gpt-5.6-luna", "gpt-6-sol")
    same, _ = build_router(provider="ollama", env={}, ollama_models=BIG)
    assert same.fast is same.reasoning
    assert same.describe()["local_only"] is True


# ---------------------------------------------------------------------------
# chain behaviour
# ---------------------------------------------------------------------------

def test_chain_falls_through_a_dead_provider_and_remembers_it():
    dead = Fake("cloud", fail=ProviderError("HTTP 401: bad key", fatal=True))
    live = Fake("local", ["answer"])
    chain = ProviderChain([dead, live], sleep=lambda s: None)
    r = chain.chat([{"role": "user", "content": "x"}])
    assert r.text == "answer" and r.provider == "local"
    chain.chat([{"role": "user", "content": "x"}])
    assert dead.calls == 1                                    # not retried once known dead
    assert chain.usage.tokens_in == 20 and chain.by_model["m"].calls == 2


def test_chain_retries_a_transient_error_once_then_gives_up_with_every_reason():
    flaky = Fake("a", fail=ProviderError("timeout", retryable=True))
    chain = ProviderChain([flaky, Fake("b", fail=ProviderError("HTTP 500", retryable=True))], retries=1, sleep=lambda s: None)
    with pytest.raises(ProviderUnavailable) as e:
        chain.chat([{"role": "user", "content": "x"}])
    assert flaky.calls == 2 and "a: timeout" in str(e.value) and "b: HTTP 500" in str(e.value)


def test_chain_waits_as_long_as_a_rate_limit_asks_capped_at_a_minute():
    waits = []
    limited = Fake("a", fail=ProviderError("HTTP 429", retryable=True, retry_after=17.0))
    chain = ProviderChain([limited], retries=2, sleep=waits.append)
    with pytest.raises(ProviderUnavailable):
        chain.chat([{"role": "user", "content": "x"}])
    assert waits == [17.0, 17.0]
    waits.clear()
    chain = ProviderChain([Fake("b", fail=ProviderError("HTTP 429", retryable=True, retry_after=600.0))], retries=1, sleep=waits.append)
    with pytest.raises(ProviderUnavailable):
        chain.chat([{"role": "user", "content": "x"}])
    assert waits == [60.0]


def test_a_spent_daily_quota_skips_the_provider_for_the_rest_of_the_run():
    spent = Fake("cloud", fail=ProviderError("HTTP 429: per-day quota", quota_exhausted=True))
    live = Fake("local", ["answer"])
    chain = ProviderChain([spent, live], sleep=lambda s: None)
    chain.chat([{"role": "user", "content": "x"}])
    chain.chat([{"role": "user", "content": "x"}])
    assert spent.calls == 1 and "cloud" in chain.dead


class _TooLarge(Fake):
    """Rejects any request asking for more than `fits` output tokens, like Groq's per-minute limit."""

    def __init__(self, name, fits):
        super().__init__(name, ["answer"])
        self.fits, self.asked = fits, []

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        self.asked.append(max_tokens)
        if max_tokens > self.fits:
            self.calls += 1
            raise ProviderError("HTTP 429: Request too large for model", too_large=True)
        return super().chat(messages, max_tokens=max_tokens)


def test_a_request_too_large_is_asked_again_at_once_for_less_output():
    waits = []
    p = _TooLarge("groq", fits=1000)
    chain = ProviderChain([p], retries=4, sleep=waits.append)
    assert chain.chat([{"role": "user", "content": "x"}], max_tokens=3200).text == "answer"
    assert p.asked == [3200, 1600, 800] and waits == []


def test_a_request_that_never_fits_moves_to_the_next_provider_without_waiting():
    waits = []
    small, live = _TooLarge("groq", fits=100), Fake("local", ["answer"])
    chain = ProviderChain([small, live], retries=4, sleep=waits.append)
    assert chain.chat([{"role": "user", "content": "x"}], max_tokens=2048).text == "answer"
    assert small.asked == [2048, 1024, 512] and waits == [] and "groq" not in chain.dead   # only this request was too large


def test_http_too_large_429_is_not_retried_as_is(monkeypatch):
    import io
    import urllib.error
    body = b'{"error":{"message":"Request too large for model qwen in organization org on tokens per minute (TPM)"}}'

    def boom(*a, **k):
        raise urllib.error.HTTPError("u", 429, "Too Many Requests", {}, io.BytesIO(body))
    monkeypatch.setattr(P.urllib.request, "urlopen", boom)
    with pytest.raises(ProviderError) as e:
        P._post("https://x.invalid", {}, {}, 5)
    assert e.value.too_large and not e.value.retryable


def test_chain_requires_a_provider():
    with pytest.raises(ProviderUnavailable):
        ProviderChain([])


# ---------------------------------------------------------------------------
# adapters: what actually goes on the wire
# ---------------------------------------------------------------------------

@pytest.fixture()
def wire(monkeypatch):
    sent = []
    responses = []

    def fake_post(url, body, headers, timeout, secrets=()):
        sent.append({"url": url, "body": body, "headers": headers})
        r = responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(P, "_post", fake_post)
    return sent, responses


def test_openai_request_shape_and_usage(wire):
    sent, responses = wire
    responses.append({"choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": 7, "completion_tokens": 3}})
    r = OpenAIProvider("gpt-6-sol", "sk-test-123456").chat([{"role": "user", "content": "q"}], max_tokens=99)
    body = sent[0]["body"]
    assert sent[0]["url"].endswith("/chat/completions") and sent[0]["headers"] == {"Authorization": "Bearer sk-test-123456"}
    assert body["model"] == "gpt-6-sol" and body["max_completion_tokens"] == 99 and body["temperature"] == 0.0
    assert (r.text, r.usage.tokens_in, r.usage.tokens_out) == ("hi", 7, 3)


def test_openai_adapts_to_models_that_reject_temperature_or_max_completion_tokens(wire):
    sent, responses = wire
    ok = {"choices": [{"message": {"content": "fine"}}]}
    responses += [ProviderError("HTTP 400: Unsupported value: 'temperature' does not support 0"), ok]
    p = OpenAIProvider("m", "sk-test-123456")
    assert p.chat([{"role": "user", "content": "q"}]).text == "fine"
    assert "temperature" not in sent[1]["body"] and p._no_temperature
    sent.clear()
    responses += [ProviderError("HTTP 400: unknown parameter max_completion_tokens"), ok]
    p2 = OpenAIProvider("m", "sk-test-123456")
    p2.chat([{"role": "user", "content": "q"}])
    assert "max_tokens" in sent[1]["body"] and "max_completion_tokens" not in sent[1]["body"]


def test_anthropic_request_shape(wire):
    sent, responses = wire
    responses.append({"content": [{"type": "text", "text": "hello"}], "usage": {"input_tokens": 4, "output_tokens": 2}})
    r = AnthropicProvider("claude-opus", "k" * 20).chat(
        [{"role": "system", "content": "SYS"}, {"role": "user", "content": "q"}], max_tokens=50)
    s = sent[0]
    assert s["url"].endswith("/messages") and s["headers"]["x-api-key"] == "k" * 20 and "anthropic-version" in s["headers"]
    assert s["body"]["system"] == "SYS" and s["body"]["messages"] == [{"role": "user", "content": "q"}]
    assert r.text == "hello" and r.usage.tokens_in == 4


def test_ollama_request_shape_and_malformed_reply(wire):
    sent, responses = wire
    responses += [{"message": {"content": "local"}, "prompt_eval_count": 12, "eval_count": 6}, {"nope": 1}]
    p = OllamaProvider("llama3.1", "localhost:11434")
    r = p.chat([{"role": "user", "content": "q"}], max_tokens=33)
    assert sent[0]["url"] == "http://localhost:11434/api/chat" and sent[0]["body"]["stream"] is False
    assert sent[0]["body"]["options"]["num_predict"] == 33 and (r.text, r.usage.tokens_in) == ("local", 12)
    with pytest.raises(ProviderError):
        p.chat([{"role": "user", "content": "q"}])


# ---------------------------------------------------------------------------
# key hygiene
# ---------------------------------------------------------------------------

def test_scrub_removes_configured_and_key_shaped_secrets():
    text = "failed with key sk-abcdefghijklmnop1234 and Bearer abcdefghijklmnopqrstuv and mine=SECRETVALUE99"
    out = scrub(text, ("SECRETVALUE99",))
    assert "sk-abcdefghijklmnop1234" not in out and "SECRETVALUE99" not in out and "abcdefghijklmnopqrstuv" not in out


def test_http_errors_never_echo_the_key(monkeypatch):
    import urllib.error
    import io

    def boom(req, timeout=0):
        raise urllib.error.HTTPError("u", 401, "no", {}, io.BytesIO(b'{"error":"invalid key sk-LEAKEDLEAKED123456"}'))
    monkeypatch.setattr(P.urllib.request, "urlopen", boom)
    with pytest.raises(ProviderError) as e:
        P._post("https://x", {}, {}, 5, ("sk-LEAKEDLEAKED123456",))
    assert "LEAKED" not in str(e.value) and e.value.fatal


def test_provider_objects_do_not_expose_the_key_in_their_public_name():
    p = OpenAIProvider("gpt-6-sol", "sk-test-123456")
    assert "sk-test" not in p.name and "sk-test" not in repr(p.name) and "sk-test" not in json.dumps(p.name)


def test_a_flag_flipped_by_another_thread_does_not_make_this_request_fail(wire):
    """With parallel investigators, a request that already carried `temperature` can be rejected after another
    thread set the flag; it must still be retried without it."""
    sent, responses = wire
    p = OpenAIProvider("gpt-5.6-sol", "sk-test-123456")
    original = p._headers

    def flip_then_headers():
        p._no_temperature = True                              # the other thread wins the race mid-request
        return original()
    p._headers = flip_then_headers
    responses += [ProviderError("HTTP 400: Unsupported value: 'temperature' does not support 0 with this model"),
                  {"choices": [{"message": {"content": "ok"}}]}]
    assert p.chat([{"role": "user", "content": "q"}]).text == "ok"


def test_one_rejected_request_does_not_kill_the_provider_for_the_rest_of_the_run():
    p = Fake("cloud", fail=ProviderError("HTTP 400: bad request shape"))
    chain = ProviderChain([p], sleep=lambda s: None)
    for _ in range(2):
        with pytest.raises(ProviderUnavailable):
            chain.chat([{"role": "user", "content": "x"}])
    assert p.calls == 2 and chain.dead == {}
