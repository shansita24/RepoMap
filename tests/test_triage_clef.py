"""Phase C: the Clef-flash confidence stage (schema, routing, secret sanity check, calibration log, backends)."""
import json

import pytest

from repomap.sast.providers import ProviderError
from repomap.triage import clef as K
from repomap.triage.config import Thresholds
from repomap.triage.redact import secret_shape
from repomap.triage.schema import Finding, FindingAnalysis, State

REAL_SECRET = "sk-live-9fA2kQ7zLm4Xv8Rt1Bc6"


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """The Cloudflare budget ledger lives under the user's home: a test must never touch the real one."""
    for var in ("USERPROFILE", "HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))


def sqli(line=5, **kw):
    return Finding("semgrep", "sqli", "t", "sql-injection", "high", "high", "app/db.py", line, line, "tainted query",
                   snippet="db.execute('select ' + q)", **kw)


def secret(value=REAL_SECRET, **kw):
    return Finding("gitleaks", "generic-api-key", "t", "secret", "high", "high", "app/cfg.py", 3, 3, "Possible secret",
                   snippet="KEY = [REDACTED_SECRET]", metadata={"secret_shape": secret_shape(value), "secret_type": "generic-api-key"}, **kw)


class Scripted:
    """A Clef backend that answers with fixed probabilities (or raises), and records the records it was sent."""
    name, model = "scripted:clef", "clef-test"

    def __init__(self, p=0.5, ctx=0.1, err=None, response=None):
        self.p, self.ctx, self.err, self.response, self.records = p, ctx, err, response, []

    def score(self, record):
        self.records.append(record)
        if self.err:
            raise self.err
        return self.response or {"answers": {"exploitable": self.p, "needs_context": self.ctx}}


CAL = Thresholds(clef_low=0.3, clef_high=0.85)


# ---------------------------------------------------------------------------
# the response and the record
# ---------------------------------------------------------------------------

def test_answers_are_read_from_every_documented_shape_and_anything_else_is_an_error():
    assert K.parse_answers({"answers": {"exploitable": 0.9, "needs_context": 0.2}}) == (0.9, 0.2)
    assert K.parse_answers({"answers": {"exploitable": {"probability": 0.7}, "needs_context": {"probabilities": {"true": 0.1, "false": 0.9}}}}) == (0.7, 0.1)
    for bad in ({}, {"answers": []}, {"answers": {"exploitable": 0.9}}, {"answers": {"exploitable": 1.4, "needs_context": 0.1}},
                {"answers": {"exploitable": "high", "needs_context": 0.1}}, {"answers": {"exploitable": True, "needs_context": 0.1}}):
        with pytest.raises(ValueError):
            K.parse_answers(bad)


def test_the_record_carries_context_and_never_a_secret_value():
    f = secret()
    f.snippet = f"KEY = '{REAL_SECRET}'"                                    # even if a snippet slipped through unredacted
    a = FindingAnalysis(f.id, prefilter={"classification": "production",
                                         "function_summary": {"function_summary": "loads settings", "inputs": [], "outputs": [],
                                                              "security_relevant_behavior": ""}})
    rec = K.build_record(f, a)
    blob = json.dumps(rec)
    assert REAL_SECRET not in blob and "[REDACTED_SECRET]" in blob
    assert rec["state"]["function_summary"] == "loads settings" and rec["state"]["secret_shape"]["length"] == len(REAL_SECRET)
    assert set(rec["questions"]) == {"exploitable", "needs_context"} and rec["questions"]["exploitable"]["type"] == "noul"


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------

def test_uncalibrated_thresholds_score_and_log_but_investigate_everything():
    for p in (0.01, 0.5, 0.99):
        d = K.route_for(secret(), p, 0.1, Thresholds())
        assert d.route == "hypothesis" and "uncalibrated" in d.reason


def test_below_the_low_threshold_is_low_priority_not_investigated():
    d = K.route_for(sqli(), 0.12, 0.2, CAL)
    assert d.route == "low_priority" and "below the low threshold" in d.reason


def test_between_the_thresholds_goes_to_the_hypothesis_agent():
    assert K.route_for(sqli(), 0.6, 0.2, CAL).route == "hypothesis"


def test_a_high_score_skips_investigation_only_for_an_allowed_category_after_the_sanity_check():
    d = K.route_for(secret(), 0.95, 0.1, CAL)
    assert d.route == "direct" and "sanity" in d.reason
    assert K.route_for(sqli(), 0.99, 0.05, CAL).route == "hypothesis"       # an injection is never reported on a score alone
    assert K.route_for(secret(), 0.95, 0.8, CAL).route == "hypothesis"      # it says it needs more context


def test_a_placeholder_or_low_entropy_secret_is_never_a_direct_report():
    for value, why in (("changeme", "placeholder"), ("aaaaaaaaaaaaaaaa", "entropy"), ("abc", "shorter")):
        ok, reason = K.direct_eligible(secret(value), CAL)
        assert not ok and why in reason, (value, reason)
        assert K.route_for(secret(value), 0.99, 0.0, CAL).route == "hypothesis"
    ok, _ = K.direct_eligible(secret(REAL_SECRET), CAL)
    assert ok
    no_shape = secret()
    no_shape.metadata = {}
    assert not K.direct_eligible(no_shape, CAL)[0]


def test_direct_categories_are_configurable():
    th = Thresholds(clef_low=0.3, clef_high=0.85, direct_categories=("secret", "sql-injection"))
    assert K.route_for(sqli(), 0.99, 0.05, th).route == "direct"
    assert K.route_for(sqli(), 0.99, 0.05, Thresholds(clef_low=0.3, clef_high=0.85, direct_categories=())).route == "hypothesis"


def test_no_score_means_investigate_never_skip():
    d = K.route_for(secret(), None, None, CAL, "backend down")
    assert d.route == "hypothesis" and "not skipped" in d.reason and "backend down" in d.reason


# ---------------------------------------------------------------------------
# the stage
# ---------------------------------------------------------------------------

def test_the_stage_sets_states_records_the_model_and_logs_every_decision(tmp_path):
    fs = [sqli(1), sqli(2, metadata={"x": 1}), secret()]
    fs[1].rule_id = "other"
    answers = iter([(0.1, 0.1), (0.6, 0.2), (0.95, 0.1)])

    class Seq(Scripted):
        def score(self, record):
            p, c = next(answers)
            return {"answers": {"exploitable": p, "needs_context": c}}
    analyses = {}
    log = tmp_path / "clef.jsonl"
    out = K.run_confidence(fs, analyses, Seq(), CAL, log_path=log)
    assert [f.state for f in fs] == [State.LOW_PRIORITY.value, State.HYPOTHESIS_PENDING.value, State.DIRECT_REPORT.value]
    assert [f.id for f in out.to_hypothesis] == [fs[1].id] and [f.id for f in out.direct] == [fs[2].id]
    a = analyses[fs[2].id]
    assert a.direct_report and a.exploitable is True and a.exploitability_confidence == 0.95 and a.routing.confidence_model == "clef-test"
    assert out.metrics["scored"] == 3 and out.metrics["calibrated"] is True and out.metrics["direct"] == 1
    rows = [json.loads(l) for l in log.read_text("utf-8").splitlines()]
    assert len(rows) == 3 and rows[2]["route"] == "direct" and rows[0]["p_exploitable"] == 0.1 and "record_sha" in rows[0]
    assert REAL_SECRET not in log.read_text("utf-8")


def test_a_failing_backend_sends_everything_to_investigation_and_records_no_model():
    fs = [sqli(1), secret()]
    analyses = {}
    out = K.run_confidence(fs, analyses, Scripted(err=K.ClefUnavailable("503")), CAL)
    assert len(out.to_hypothesis) == 2 and out.metrics["errors"] == 2 and out.metrics["scored"] == 0
    assert analyses[fs[0].id].routing.confidence_model == "" and analyses[fs[0].id].exploitable is None
    assert "503" in analyses[fs[0].id].clef["error"]


def test_a_malformed_response_is_an_error_not_a_score():
    out = K.run_confidence([sqli()], {}, Scripted(response={"answers": {"exploitable": "yes"}}), CAL)
    assert out.metrics["errors"] == 1 and len(out.to_hypothesis) == 1


def test_no_backend_at_all_investigates_everything():
    out = K.run_confidence([sqli()], {}, None, CAL)
    assert len(out.to_hypothesis) == 1 and "no Clef backend" in out.decisions[next(iter(out.decisions))].error


def test_the_reasoning_text_states_the_score_it_came_from_and_invents_nothing():
    analyses = {}
    f = sqli()
    K.run_confidence([f], analyses, Scripted(p=0.6, ctx=0.2), CAL)
    assert analyses[f.id].reasoning.startswith("Clef-flash P(exploitable)=0.600")


# ---------------------------------------------------------------------------
# backends
# ---------------------------------------------------------------------------

def test_cloudflare_backend_posts_the_systemone_body_with_a_bearer_token(monkeypatch):
    seen = {}

    def fake_post(url, body, headers, timeout, secrets=()):
        seen.update(url=url, body=body, headers=headers, secrets=secrets)
        return {"success": True, "result": {"answers": {"exploitable": 0.8, "needs_context": 0.3}, "usage": {}}}
    monkeypatch.setattr(K, "_post", fake_post)
    b = K.CloudflareClef("acct123", "tok-abc", "@cf/cloudflare/clef-flash")
    resp = b.score({"state": {"a": 1}, "questions": K.QUESTIONS})
    assert seen["url"].endswith("/accounts/acct123/ai/run/@cf/cloudflare/clef-flash")
    assert seen["headers"]["Authorization"] == "Bearer tok-abc" and set(seen["body"]) == {"state", "questions"}
    assert seen["secrets"] == ("tok-abc",) and K.parse_answers(resp) == (0.8, 0.3)


def test_cloudflare_failures_become_unavailable_not_exceptions_that_skip_a_finding(monkeypatch):
    def boom(*a, **k):
        raise ProviderError("HTTP 401: bad token", fatal=True)
    monkeypatch.setattr(K, "_post", boom)
    with pytest.raises(K.ClefUnavailable, match="401"):
        K.CloudflareClef("a", "t").score({"state": {}, "questions": {}})
    monkeypatch.setattr(K, "_post", lambda *a, **k: {"success": False, "errors": [{"message": "no such model"}]})
    with pytest.raises(K.ClefUnavailable, match="no such model"):
        K.CloudflareClef("a", "t").score({"state": {}, "questions": {}})


ACCT = "0123456789abcdef0123456789abcdef"


def test_cloudflare_credentials_come_from_the_environment_and_the_model_name_is_expanded():
    with pytest.raises(K.ClefUnavailable, match="CLOUDFLARE_ACCOUNT_ID"):
        K.CloudflareClef.from_env(env={})
    b = K.CloudflareClef.from_env("clef-flash", {"CLOUDFLARE_ACCOUNT_ID": ACCT, "CLOUDFLARE_API_TOKEN": "t"})
    assert b.model == "@cf/cloudflare/clef-flash" and b.name == "cloudflare:@cf/cloudflare/clef-flash"


def test_the_configuration_name_clef_flash_9b_maps_to_the_documented_workers_ai_id():
    """A live call showed `@cf/cloudflare/clef-flash-9b` is not the model's id: the documented one has no size suffix."""
    for name in ("clef-flash-9b", "clef-flash", "CLEF-FLASH-9B", "@cf/cloudflare/clef-flash"):
        assert K.workers_ai_id(name) == "@cf/cloudflare/clef-flash", name
    assert K.workers_ai_id("clef") == "@cf/cloudflare/clef"
    b = K.CloudflareClef.from_env("clef-flash-9b", {"CLOUDFLARE_ACCOUNT_ID": ACCT, "CLOUDFLARE_API_TOKEN": "t"})
    assert b.model == "@cf/cloudflare/clef-flash"


def test_a_malformed_account_id_is_a_clear_error_not_an_invalid_url():
    for bad in ("<the 32-character hex string>", "abc", "x" * 32, "0123456789abcdef0123456789abcde"):
        with pytest.raises(K.ClefUnavailable, match="32-character hexadecimal"):
            K.CloudflareClef.from_env("clef-flash", {"CLOUDFLARE_ACCOUNT_ID": bad, "CLOUDFLARE_API_TOKEN": "t"})


def test_the_local_backend_refuses_without_a_cuda_gpu_instead_of_loading_18gb_on_a_cpu(tmp_path):
    with pytest.raises(K.ClefUnavailable):
        K.LocalClef(tmp_path)


def test_build_backend_prefers_a_local_path_when_one_is_configured(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "LocalClef", lambda path: ("local", path))
    assert K.build_backend("clef", "clef-flash", {"CLEF_LOCAL_PATH": str(tmp_path)}) == ("local", str(tmp_path))
    with pytest.raises(K.ClefUnavailable):
        K.build_backend("clef", "clef-flash", {})


# ---------------------------------------------------------------------------
# the Cloudflare Neuron budget (the free plan allows 10,000 Neurons per day)
# ---------------------------------------------------------------------------

BODY = {"state": {"code": "x = 1"}, "questions": K.QUESTIONS}


def test_the_estimate_follows_the_published_rate_and_grows_with_the_request():
    small = K.estimate_neurons(BODY, "@cf/cloudflare/clef-flash")
    big = K.estimate_neurons({"state": {"code": "x" * 30000}, "questions": K.QUESTIONS}, "@cf/cloudflare/clef-flash")
    assert 0 < small < 20 and big > 50 * small / 10 and big > small
    chars = len(json.dumps(BODY, ensure_ascii=False))
    assert abs(small - chars / 3.0 * 8182 / 1e6) < 0.01                       # 8182 Neurons per million input tokens, 3 chars/token
    assert K.estimate_neurons(BODY, "@cf/cloudflare/clef") > small            # the larger model costs more per token
    assert K.DEFAULT_DAILY_BUDGET < K.FREE_DAILY_NEURONS                      # headroom under the free allowance


def test_the_ledger_persists_across_instances_and_refuses_before_the_budget_is_exceeded(tmp_path):
    p = tmp_path / "usage.json"
    a = K.UsageLedger(p, budget=10)
    assert a.reserve(6) and a.status()["remaining"] == 4
    b = K.UsageLedger(p, budget=10)                                            # a different run sees the same day's spending
    assert b.status()["neurons"] == 6 and not b.reserve(5) and b.reserve(4)
    st = b.status()
    assert st["neurons"] == 10 and st["requests"] == 2 and st["refused"] == 1 and st["free_allowance"] == 10000


def test_the_budget_resets_at_00_00_utc():
    import tempfile
    from pathlib import Path
    clock = {"t": 1_759_700_000}                                                # a fixed instant
    led = K.UsageLedger(Path(tempfile.mkdtemp()) / "u.json", budget=10, clock=lambda: clock["t"])
    assert led.reserve(9) and not led.reserve(5)
    clock["t"] += 24 * 3600                                                     # the next UTC day
    assert led.status()["neurons"] == 0 and led.reserve(9)


def test_a_corrupt_ledger_file_starts_the_day_fresh_instead_of_crashing(tmp_path):
    p = tmp_path / "usage.json"
    p.write_text("{not json", encoding="utf-8")
    assert K.UsageLedger(p, budget=10).reserve(3)


def test_parallel_reservations_never_exceed_the_budget(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    led = K.UsageLedger(tmp_path / "u.json", budget=50)
    with ThreadPoolExecutor(max_workers=8) as ex:
        ok = list(ex.map(lambda _: led.reserve(1), range(200)))
    assert sum(ok) == 50 and led.status()["neurons"] == 50


def test_the_backend_refuses_a_request_over_budget_without_calling_cloudflare(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "_post", lambda *a, **k: pytest.fail("no HTTP request may be made over budget"))
    led = K.UsageLedger(tmp_path / "u.json", budget=0.001)
    b = K.CloudflareClef("a" * 32, "tok", ledger=led)
    with pytest.raises(K.ClefUnavailable, match="daily Neuron budget reached"):
        b.score({"state": {"code": "x"}, "questions": K.QUESTIONS})
    assert led.status()["refused"] == 1 and led.status()["neurons"] == 0


def test_a_budget_refusal_sends_the_finding_to_investigation_not_to_the_floor(tmp_path):
    led = K.UsageLedger(tmp_path / "u.json", budget=0.001)
    backend = K.CloudflareClef("a" * 32, "tok", ledger=led)
    out = K.run_confidence([sqli()], {}, backend, CAL)
    assert len(out.to_hypothesis) == 1 and out.metrics["errors"] == 1 and "budget" in out.decisions[next(iter(out.decisions))].error


def test_reported_usage_replaces_the_estimate(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "_post", lambda *a, **k: {"success": True, "result": {"answers": {"exploitable": 0.5, "needs_context": 0.5},
                                                                               "usage": {"prompt_tokens": 1000}}})
    led = K.UsageLedger(tmp_path / "u.json", budget=100)
    K.CloudflareClef("a" * 32, "tok", ledger=led).score({"state": {"code": "x" * 600}, "questions": K.QUESTIONS})
    assert abs(led.status()["neurons"] - 1000 * 8182 / 1e6) < 0.01               # 8.182, what Cloudflare says it metered
    assert K.reported_input_tokens({"usage": {"input_tokens": 7}}) == 7 and K.reported_input_tokens({}) is None


def test_the_budget_comes_from_the_environment(monkeypatch):
    b = K.CloudflareClef.from_env("clef-flash", {"CLOUDFLARE_ACCOUNT_ID": ACCT, "CLOUDFLARE_API_TOKEN": "t", "CLEF_DAILY_NEURON_BUDGET": "123"})
    assert b.ledger.budget == 123.0
    assert K.CloudflareClef.from_env("clef-flash", {"CLOUDFLARE_ACCOUNT_ID": ACCT, "CLOUDFLARE_API_TOKEN": "t"}).ledger.budget == K.DEFAULT_DAILY_BUDGET
    with pytest.raises(K.ClefUnavailable, match="number of Neurons"):
        K.CloudflareClef.from_env("clef-flash", {"CLOUDFLARE_ACCOUNT_ID": ACCT, "CLOUDFLARE_API_TOKEN": "t", "CLEF_DAILY_NEURON_BUDGET": "lots"})


def test_the_real_workers_ai_response_shape_is_parsed():
    """Captured from a live call to @cf/cloudflare/clef-flash on 2026-10-05 (the probability of true is under the key `noul`)."""
    live = {"model": "clef-flash", "answers": {"exploitable": {"type": "noul", "noul": 0.1781}, "needs_context": {"type": "noul", "noul": 0.1816}},
            "usage": {"input_tokens": 358, "output_tokens": 0}}
    assert K.parse_answers(live) == (0.1781, 0.1816) and K.reported_input_tokens(live) == 358


def test_clef_reads_the_enclosing_code_because_the_guard_sits_above_the_flagged_line(tmp_path):
    """The first calibration on a deliberately vulnerable PHP application sent only the flagged line and could not tell a guarded call from an unguarded one."""
    src = "<?php\nfunction ping($t) {\n    if (!ctype_digit($t)) { return; }\n    $out = shell_exec('ping ' . $t);\n    return $out;\n}\n"
    (tmp_path / "a.php").write_text(src, encoding="utf-8")
    f = Finding("semgrep", "tainted-exec", "x", "command-injection", "high", "high", "a.php", 4, 4, "tainted", snippet="$out = shell_exec('ping ' . $t);")
    ctx = K.code_context(tmp_path, f)
    assert "ctype_digit" in ctx and "shell_exec" in ctx and ctx.startswith("1:")
    rec = K.build_record(f, None, ctx)
    assert "ctype_digit" in rec["state"]["surrounding_code"] and K.build_record(f)["state"].get("surrounding_code") is None
    f.metadata["function_span"] = [2, 6]                                       # RepoMap's span wins over the fixed window
    assert K.code_context(tmp_path, f).splitlines()[0].startswith("2:")


def test_the_context_is_redacted_and_bounded(tmp_path):
    body = "\n".join([f"line{i} = 1" for i in range(1, 300)]) + "\nAPI_KEY = 'sk-live-9fA2kQ7zLm4Xv8Rt1Bc6'\n"
    (tmp_path / "b.py").write_text(body, encoding="utf-8")
    f = Finding("gitleaks", "k", "k", "secret", "high", "high", "b.py", 300, 300, "m")
    ctx = K.code_context(tmp_path, f)
    assert "9fA2kQ7zLm4Xv8Rt1Bc6" not in ctx and len(ctx.splitlines()) <= 60 and K.code_context(tmp_path / "nope", f) == ""


def test_run_confidence_sends_the_context_when_given_the_repository(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "repo.py").write_text("def q(t):\n    check(t)\n    return db.execute(t)\n", encoding="utf-8")
    f = Finding("bandit", "B608", "sql", "sql-injection", "high", "high", "app/repo.py", 3, 3, "m", snippet="return db.execute(t)")
    spy = Scripted()
    K.run_confidence([f], {}, spy, CAL, repo=tmp_path)
    assert "check(t)" in spy.records[0]["state"]["surrounding_code"]
    spy2 = Scripted()
    K.run_confidence([f], {}, spy2, CAL)
    assert "surrounding_code" not in spy2.records[0]["state"]
