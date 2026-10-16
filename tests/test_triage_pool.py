"""Free-allowance providers: Cloudflare Workers AI chat (charged to the shared Neuron ledger) and the pool that spreads a stage over several models."""
import pytest

from repomap.sast.providers import ProviderError, Reply, Usage
from repomap.triage import cfchat as C
from repomap.triage.clef import UsageLedger
from repomap.triage.config import ModelSpec
from repomap.triage.llm import ProviderUnavailable, StageClient, build_provider


class Fake:
    local = False

    def __init__(self, name, replies=(), error=None):
        self.name, self.model, self.replies, self.error, self.calls = f"fake:{name}", name, list(replies), error, 0

    def chat(self, messages, **kw):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return Reply(self.replies.pop(0) if self.replies else '{"ok": true}', Usage(5, 2, 1), self.name, self.model)


def pool(*members, clock=None):
    return C.PoolProvider(list(members), **({"clock": clock} if clock else {}))


# ---------------------------------------------------------------------------
# the pool
# ---------------------------------------------------------------------------

def test_the_first_member_serves_until_its_daily_quota_is_spent_then_the_next_does():
    a = Fake("a", error=ProviderError("HTTP 429 PerDay", quota_exhausted=True))
    b = Fake("b")
    p = pool(a, b)
    r1, r2 = p.chat([{"role": "user", "content": "x"}]), p.chat([{"role": "user", "content": "x"}])
    assert r1.model == "b" and r2.model == "b" and a.calls == 1                      # a was tried once and is skipped for the rest of the run
    assert p.status()["exhausted"] and p.status()["served"] == {"b": 2}


def test_a_rate_limited_member_is_skipped_until_its_wait_is_over():
    t = [0.0]
    a = Fake("a", error=ProviderError("HTTP 429", retryable=True, retry_after=20.0))
    b = Fake("b")
    p = pool(a, b, clock=lambda: t[0])
    assert p.chat([]).model == "b" and a.calls == 1
    assert p.chat([]).model == "b" and a.calls == 1                                  # still cooling down
    t[0] = 25.0
    a.error = None
    assert p.chat([]).model == "a"                                                   # back in service afterwards


def test_when_everyone_is_only_rate_limited_the_error_goes_to_the_callers_retry_rules():
    a = Fake("a", error=ProviderError("HTTP 429", retryable=True, retry_after=5.0))
    b = Fake("b", error=ProviderError("HTTP 503", retryable=True))
    with pytest.raises(ProviderError) as e:
        pool(a, b).chat([])
    assert e.value.retryable and not e.value.fatal


def test_when_every_member_is_out_of_quota_the_pool_says_so_and_is_fatal():
    p = pool(Fake("a", error=ProviderError("daily", quota_exhausted=True)), Fake("b", error=ProviderError("bad key", fatal=True)))
    with pytest.raises(ProviderError) as e:
        p.chat([])
    assert e.value.fatal and "every model in the pool" in str(e.value)


def test_an_error_that_is_neither_quota_nor_transient_is_raised_not_hidden_by_the_next_member():
    b = Fake("b")
    with pytest.raises(ProviderError):
        pool(Fake("a", error=ProviderError("malformed request")), b).chat([])
    assert b.calls == 0


def test_the_stage_client_records_the_model_that_actually_served_each_reply():
    a = Fake("a", error=ProviderError("daily", quota_exhausted=True))
    b = Fake("b", replies=['{"ok": true}', '{"ok": true}'])
    c = StageClient(ModelSpec("pool", "x"), pool(a, b))
    r = c.chat_json([{"role": "user", "content": "x"}], lambda d: None)
    assert r.ok and r.model == "b" and c.stats.models_seen == {"b": 1}


def test_a_pool_is_built_from_provider_model_pairs_and_skips_members_without_credentials():
    p = build_provider(ModelSpec("pool", "gemini:gemini-3.8-flash,openai:gpt-x,gemini:gemini-3.7-flash"), {"GEMINI_API_KEY": "k"})
    assert [m.model for m in p.members] == ["gemini-3.8-flash", "gemini-3.7-flash"]
    with pytest.raises(ProviderUnavailable):
        build_provider(ModelSpec("pool", "openai:gpt-x"), {})


# ---------------------------------------------------------------------------
# Cloudflare Workers AI chat
# ---------------------------------------------------------------------------

def ledger(tmp_path, budget=1000.0):
    return UsageLedger(tmp_path / "led.json", budget=budget)


def test_cloudflare_chat_posts_to_the_account_endpoint_with_thinking_off_and_charges_the_real_usage(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(C, "_post", lambda url, body, headers, timeout, secrets: seen.update(url=url, body=body, headers=headers, secrets=secrets) or
                        {"choices": [{"message": {"content": "{}"}}], "usage": {"prompt_tokens": 1000, "completion_tokens": 100}})
    led = ledger(tmp_path)
    m = C.CloudflareChat("@cf/zai-org/glm-4.7-flash", "acct1", "tok1", led)
    r = m.chat([{"role": "user", "content": "hello"}], max_tokens=500)
    assert seen["url"].endswith("/accounts/acct1/ai/v1/chat/completions") and seen["headers"] == {"Authorization": "Bearer tok1"}
    assert seen["body"]["chat_template_kwargs"] == {"enable_thinking": False} and seen["secrets"] == ("tok1", "acct1")
    assert r.usage.tokens_in == 1000 and r.usage.tokens_out == 100 and r.model == "@cf/zai-org/glm-4.7-flash"
    assert led.status()["neurons"] == pytest.approx(C.neurons_for("@cf/zai-org/glm-4.7-flash", 1000, 100), rel=0.01)      # estimate corrected to the real usage


def test_a_request_that_would_overspend_the_daily_budget_is_refused_before_it_is_sent(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(C, "_post", lambda *a, **k: sent.append(1) or {})
    m = C.CloudflareChat("@cf/zai-org/glm-4.7-flash", "a", "t", ledger(tmp_path, budget=0.5))
    with pytest.raises(ProviderError) as e:
        m.chat([{"role": "user", "content": "x" * 20000}], max_tokens=1600)
    assert e.value.quota_exhausted and not sent and "Neuron budget" in str(e.value)


def test_a_failed_cloudflare_request_is_refunded(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise ProviderError("HTTP 500", retryable=True)
    monkeypatch.setattr(C, "_post", boom)
    led = ledger(tmp_path)
    with pytest.raises(ProviderError):
        C.CloudflareChat("@cf/zai-org/glm-4.7-flash", "a", "t", led).chat([{"role": "user", "content": "x"}])
    assert led.status()["neurons"] == pytest.approx(0.0, abs=1e-6)


def test_the_cloudflare_provider_needs_both_credentials():
    with pytest.raises(ProviderUnavailable):
        build_provider(ModelSpec("cloudflare", "@cf/zai-org/glm-4.7-flash"), {"CLOUDFLARE_ACCOUNT_ID": "a"})
    ok = build_provider(ModelSpec("cloudflare", "@cf/zai-org/glm-4.7-flash"), {"CLOUDFLARE_ACCOUNT_ID": "a", "CLOUDFLARE_API_TOKEN": "t"})
    assert ok.name == "cloudflare:@cf/zai-org/glm-4.7-flash"


def test_unknown_models_are_priced_conservatively_and_thinking_is_off_for_the_models_that_think():
    assert C.neurons_for("@cf/unknown/model", 1000, 1000) > C.neurons_for("@cf/zai-org/glm-4.7-flash", 1000, 1000) * 5
    for m in ("@cf/zai-org/glm-4.7-flash", "@cf/google/gemma-4-26b-a4b-it", "@cf/qwen/qwen3-30b-a3b-fp8"):
        assert C.EXTRA[m]["chat_template_kwargs"] == {"enable_thinking": False}
    assert C.EXTRA["@cf/openai/gpt-oss-20b"] == {"reasoning_effort": "low"}


def test_the_neurons_cloudflare_reports_replace_the_estimate(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "_post", lambda *a, **k: {"choices": [{"message": {"content": "{}"}}],
                                                      "usage": {"prompt_tokens": 172, "completion_tokens": 78, "neurons": 10.79}})
    led = ledger(tmp_path)
    C.CloudflareChat("@cf/openai/gpt-oss-120b", "a", "t", led).chat([{"role": "user", "content": "x"}])
    assert led.status()["neurons"] == pytest.approx(10.79, abs=0.01)
    assert C.neurons_for("@cf/openai/gpt-oss-120b", 172, 78) == pytest.approx(10.79, rel=0.05)         # the estimate agrees with what is reported


def test_a_client_whose_models_are_out_of_quota_says_so_and_the_pipeline_stops_starting_work(tmp_path):
    from repomap.triage import pipeline as PL
    from repomap.triage.config import Thresholds, TriageConfig
    from repomap.triage.scanners import ScanReport
    from test_triage_pipeline import FILES, HYPO_ROUND, Model, canned, clients
    from test_triage_cost_and_surface import write
    spent = Fake("a", error=ProviderError("daily", quota_exhausted=True))
    sc = StageClient(ModelSpec("pool", "x"), pool(spent))
    r = sc.chat_json([{"role": "user", "content": "x"}], lambda d: None)
    assert not r.ok and r.unavailable and "every model in the pool" in sc.exhausted
    root = write(tmp_path / "p", FILES)
    luna = Model(HYPO_ROUND() * 3, name="luna")
    cl, *_ = clients(luna=luna, sol=Model([], name="sol"))
    cl.verifier.exhausted = "Cloudflare daily Neuron budget reached"
    res = PL.Pipeline(TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False), cl, tmp_path / "runs").run(root, run_id="ex1", scan_report=canned(root))
    assert not luna.calls                                                                    # the hypothesis quota was not spent on work that could not be verified
    assert any(a.failure.startswith("budget_exhausted: the verification model has no quota left") for a in res.analyses.values())
