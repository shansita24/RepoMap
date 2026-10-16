"""The stage client's recovery from the failures seen in live runs: a reasoning model out of output budget, and transient provider errors."""
import json

import pytest

from repomap.sast.providers import ProviderError, Reply, Usage
from repomap.triage import llm as L
from repomap.triage.config import ModelSpec
from repomap.triage.llm import StageClient


class Seq:
    """A provider that answers from a list of (text, tokens_out) pairs or raises the exceptions in it; records each request."""
    local = True
    name, model = "p:seq", "seq"

    def __init__(self, items):
        self.items, self.requests = list(items), []

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        self.requests.append({"max_tokens": max_tokens, "messages": [dict(m) for m in messages]})
        it = self.items.pop(0)
        if isinstance(it, Exception):
            raise it
        text, out = it
        return Reply(text, Usage(100, out, 1), self.name, self.model)


OK = json.dumps({"action": "final"})
ok_validator = lambda d: None if d.get("action") == "final" else "bad"


def client(items, sleeps=None):
    return StageClient(ModelSpec("ollama", "seq"), Seq(items), sleep=(sleeps.append if sleeps is not None else (lambda s: None)))


def run(c, **kw):
    return c.chat_json([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], ok_validator, max_tokens=1600, **kw)


# ---------------------------------------------------------------------------
# a reasoning model that spent its whole budget thinking
# ---------------------------------------------------------------------------

def test_an_empty_reply_that_used_the_whole_budget_is_retried_with_more_room_not_scolded():
    c = client([("", 1600), (OK, 900)])
    r = run(c)
    assert r.ok and r.budget_exhaustions == 1 and r.final_max_tokens == 6400 and r.attempts == 2
    first, second = c._provider.requests
    assert first["max_tokens"] == 1600 and second["max_tokens"] == 6400
    assert second["messages"] == first["messages"]                          # the same question again: no "your reply failed validation"
    assert c.stats.budget_exhaustions == 1 and c.stats.calls == 2


def test_the_budget_grows_step_by_step_and_never_past_the_ceiling():
    c = client([("", 1600), ("", 6400), ("", 16000), (OK, 10)])
    r = run(c)
    assert not r.ok and "whole output budget" in r.error and r.budget_exhaustions == 3
    assert [q["max_tokens"] for q in c._provider.requests] == [1600, 6400, 16000]        # two escalations, capped at 16000
    assert max(q["max_tokens"] for q in c._provider.requests) == L.MAX_TOKENS_CEILING
    r2 = client([("", 1600), (OK, 10)]).chat_json([{"role": "user", "content": "u"}], ok_validator, max_tokens=1600, ceiling=2000)
    assert r2.ok and r2.final_max_tokens == 2000                                          # a caller-supplied ceiling is honoured


def test_an_empty_reply_that_did_not_use_the_budget_is_an_ordinary_format_failure():
    c = client([("", 12), (OK, 10)])
    r = run(c)
    assert r.ok and r.budget_exhaustions == 0
    assert "failed validation" in json.dumps(c._provider.requests[1]["messages"])         # here the scolding is appropriate


def test_a_nonempty_reply_at_the_token_limit_is_a_truncation_not_exhaustion():
    c = client([('{"action": "fin', 1600), (OK, 10)])
    r = run(c)
    assert r.ok and r.budget_exhaustions == 0 and c._provider.requests[1]["max_tokens"] == 1600


def test_format_retries_still_work_and_are_bounded():
    c = client([("not json", 20), ("still not", 20), (OK, 10)])
    r = run(c, retries=1)
    assert not r.ok and r.error == "reply was not a single JSON object" and len(c._provider.requests) == 2
    assert run(client([("nope", 20), (OK, 10)]), retries=1).ok


# ---------------------------------------------------------------------------
# transient provider errors
# ---------------------------------------------------------------------------

def test_a_transient_provider_error_is_retried_with_backoff_and_recovers():
    sleeps = []
    c = client([ProviderError("HTTP 500: Internal Server Error", retryable=True), ProviderError("HTTP 502", retryable=True), (OK, 10)], sleeps)
    r = run(c)
    assert r.ok and r.provider_retries == 2 and sleeps == [2.0, 6.0] and c.stats.provider_retries == 2


def test_a_persistent_provider_error_gives_up_after_the_backoff_schedule():
    sleeps = []
    c = client([ProviderError("HTTP 503", retryable=True)] * 5, sleeps)
    r = run(c)
    assert not r.ok and r.unavailable and "503" in r.error and sleeps == [2.0, 6.0, 18.0] and len(c._provider.requests) == 4


@pytest.mark.parametrize("err", [ProviderError("HTTP 401", fatal=True), ProviderError("HTTP 400: bad request", retryable=False)])
def test_errors_that_cannot_succeed_on_retry_are_not_retried(err):
    sleeps = []
    c = client([err, (OK, 10)], sleeps)
    r = run(c)
    assert not r.ok and r.unavailable and sleeps == [] and len(c._provider.requests) == 1


def test_complete_json_inherits_the_recovery():
    c = client([("", 700), (OK, 5)])
    r = c.complete_json("sys", "user", ok_validator, max_tokens=700)
    assert r.ok and c._provider.requests[1]["max_tokens"] == 2800


def test_the_default_backoff_really_sleeps_but_the_suite_silences_it():
    import time
    assert L._sleep.__name__ == "<lambda>"                                              # conftest replaced it for this test
    assert L.PROVIDER_BACKOFF == (2.0, 6.0, 18.0) and time.sleep                         # the schedule itself is unchanged


# ---------------------------------------------------------------------------
# free-tier rate limits: honour the wait the provider asks for, stop on a spent daily quota, and throttle the client side
# ---------------------------------------------------------------------------

def test_a_429_with_a_retry_delay_is_waited_out_for_that_long_not_for_the_default_backoff():
    from repomap.sast.providers import ProviderError, Reply, Usage
    slept, calls = [], []

    class P:
        local, model, name = False, "m", "p:m"

        def chat(self, messages, **kw):
            calls.append(1)
            if len(calls) == 1:
                raise ProviderError("HTTP 429: rate limited", retryable=True, retry_after=37.0)
            return Reply('{"ok": true}', Usage(1, 1, 1), "p", "m")
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import StageClient
    c = StageClient(ModelSpec("openai", "m"), P(), sleep=slept.append)
    assert c.chat_json([{"role": "user", "content": "x"}], lambda d: None).ok and slept == [37.5]


def test_a_spent_daily_quota_is_not_retried_and_a_huge_wait_is_capped():
    from repomap.sast.providers import ProviderError
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import MAX_RATE_WAIT, StageClient
    slept, calls = [], []

    class Daily:
        local, model, name = False, "m", "p:m"

        def chat(self, messages, **kw):
            calls.append(1)
            raise ProviderError("HTTP 429: quota PerDay", retryable=False, quota_exhausted=True)
    r = StageClient(ModelSpec("openai", "m"), Daily(), sleep=slept.append).chat_json([{"role": "user", "content": "x"}], lambda d: None)
    assert not r.ok and r.unavailable and len(calls) == 1 and slept == []

    class Slow:
        local, model, name = False, "m", "p:m"

        def chat(self, messages, **kw):
            raise ProviderError("HTTP 429", retryable=True, retry_after=900.0)
    slept.clear()
    StageClient(ModelSpec("openai", "m"), Slow(), sleep=slept.append).chat_json([{"role": "user", "content": "x"}], lambda d: None)
    assert slept and max(slept) == MAX_RATE_WAIT


def test_rate_limit_hints_are_read_from_the_header_and_the_body():
    from repomap.sast.providers import _rate_limit_hints

    class E:
        headers = {"Retry-After": "12"}
    assert _rate_limit_hints(E(), "") == (12.0, False)

    class N:
        headers = {}
    assert _rate_limit_hints(N(), '{"details":[{"retryDelay": "17s"}]}') == (17.0, False)
    assert _rate_limit_hints(N(), "Please retry in 4.5s.") == (4.5, False)
    assert _rate_limit_hints(N(), "quotaId: GenerateRequestsPerDayPerProjectPerModel")[1] is True


def test_rpm_spaces_requests_for_every_thread_of_a_client():
    from repomap.sast.providers import Reply, Usage
    from repomap.triage.config import ModelSpec
    from repomap.triage.llm import StageClient
    slept = []

    class P:
        local, model, name = False, "m", "p:m"

        def chat(self, messages, **kw):
            return Reply('{"ok": true}', Usage(1, 1, 1), "p", "m")
    c = StageClient(ModelSpec("gemini", "m", rpm=12), P(), sleep=slept.append)
    for _ in range(3):
        c.chat_json([{"role": "user", "content": "x"}], lambda d: None)
    assert len(slept) == 2 and abs(slept[0] - 5.0) < 0.5 and abs(slept[1] - 10.0) < 0.5    # 12 a minute = one every 5 s (the fake sleep passes no real time)
    assert StageClient(ModelSpec("gemini", "m"), P(), sleep=slept.append)._throttle() is None


def test_rpm_is_read_from_the_config(tmp_path):
    from repomap.triage.config import load_config
    f = tmp_path / "t.yaml"
    f.write_text("models:\n  hypothesis:\n    primary: {provider: gemini, model: g, rpm: 10}\n  verification: {provider: gemini, model: g2}\n", encoding="utf-8")
    c = load_config(f, env={})
    assert c.hypothesis.rpm == 10 and c.verification.rpm is None
