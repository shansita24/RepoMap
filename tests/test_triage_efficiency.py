"""Evidence ledger, stagnation stops, compact prompts, the reserved-token budget gate and the hypothesis cache. Scripted models, temporary repositories, no network."""
import json
import threading

from test_triage_lean import answering, by_rule, lab, lean_cfg, run_lean  # noqa: F401  (lab is a fixture)
from test_triage_pipeline import ClefStub, Model, clients
from test_triage_verification_v2 import f_curl, f_debug, scan_of

from repomap.sast.context import SecurityContext
from repomap.triage import pipeline as PL
from repomap.triage.config import Thresholds, TriageConfig, apply_profile, load_config
from repomap.triage.ledger import EvidenceLedger
from repomap.triage.llm import StageClient
from repomap.triage.tools import ToolResult
from repomap.triage.usage import RunBudget

PLAN = {"objective": "decide", "steps": ["read"]}


def read(path="app.py", a=1, b=11):
    return {"action": "tool", "plan": PLAN, "calls": [{"tool": "read_file", "args": {"path": path, "start_line": a, "end_line": b}}]}


def hypo(quote="debug=True", line=11):
    return {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "debug console", "root_cause": "debug on", "attack_path": ["x"], "confidence": 0.8,
                                              "evidence": [{"file": "app.py", "start_line": line, "end_line": line, "quote": quote, "reason": "debug"}], "counter_evidence": []}}


def deep_cfg(**th):
    th.setdefault("high_extra_rounds", 0)          # these tests pin the base round logic; the extra round for severe findings is tested apart
    t = Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=(), evidence_ledger=True, compact_prompts=True, **th)
    return TriageConfig(thresholds=t, history=False)


def run_deep(tmp_path, root, luna_replies, sol_replies, config=None, run_id="d1"):
    cl, luna, sol, _ = clients(luna=Model(luna_replies, name="luna"), sol=Model(sol_replies, name="sol"), clef=ClefStub({"configuration": (0.6, 0.3)}))
    res = PL.Pipeline(config or deep_cfg(), cl, tmp_path / "runs").run(root, run_id=run_id, scan_report=scan_of(f_debug()))
    return res, luna, sol


def tr(obj):
    return ToolResult(json.dumps(obj), evidence=True, files=(obj.get("file", ""),) if isinstance(obj, dict) else ())


# ---------------------------------------------------------------------------
# the ledger
# ---------------------------------------------------------------------------

def test_lines_already_shown_are_not_sent_again_and_line_numbers_survive():
    led = EvidenceLedger()
    led.seed("app.py", "10: if x:\n11:     app.run()")
    full = {"file": "app.py", "start_line": 9, "end_line": 13, "source": "9: import os\n10: if x:\n11:     app.run()\n12: y = 1\n13: z = 2"}
    out, fresh = led.filter("read_file", {}, tr(full))
    d = json.loads(out.text)
    assert fresh and d["source"] == "9: import os\n12: y = 1\n13: z = 2" and "2 line(s)" in d["note"] and led.omitted_chars > 0
    again, fresh2 = led.filter("read_file", {}, tr({**full, "start_line": 10, "end_line": 12, "source": "10: if x:\n11:     app.run()\n12: y = 1"}))
    assert not fresh2 and "nothing new" in json.loads(again.text)["note"] and "app.run" not in again.text


def test_search_hits_and_equal_answers_are_not_repeated():
    led = EvidenceLedger()
    g1 = {"pattern": "debug", "matches": ["a.py:1: debug", "b.py:2: debug"], "total": 2, "truncated": False}
    g2 = {"pattern": "debug", "matches": ["a.py:1: debug", "b.py:2: debug", "c.py:3: debug"], "total": 3, "truncated": False}
    assert led.filter("grep_repo", {}, tr(g1))[1] is True
    out, fresh = led.filter("grep_repo", {}, tr(g2))
    assert fresh and json.loads(out.text)["matches"] == ["c.py:3: debug"] and "2 match(es)" in json.loads(out.text)["note"]
    assert led.filter("grep_repo", {}, tr(g1))[1] is False
    d = {"name": "f", "definitions": [], "total": 0}
    assert led.filter("find_definition", {}, tr(d))[1] is True and led.filter("find_definition", {"name": "g"}, tr(d))[1] is False      # a differently spelled question, the same answer


def test_two_turns_that_only_repeat_end_the_stale_streak_logic_and_a_turn_that_learns_resets_it():
    led = EvidenceLedger()
    assert led.end_turn([False]) == 1 and led.end_turn([False, False]) == 2 and led.end_turn([False, True]) == 0 and led.end_turn([]) == 0


# ---------------------------------------------------------------------------
# the loops
# ---------------------------------------------------------------------------

def test_an_investigation_that_only_re_reads_what_it_was_given_is_told_to_answer_and_is_stopped_if_it_will_not(tmp_path, lab):
    res, luna, sol = run_deep(tmp_path, lab, [read(), read(), read(), read(), hypo()], [], config=deep_cfg(max_hypothesis_turns=8, tier_tool_calls={"0": [8, 8], "1": [8, 8], "2": [8, 8], "3": [8, 8]}))
    f, a = by_rule(res, "B201")
    second = luna.calls[1][-1]["content"]                                       # the answer to the first read: the flagged function was already in the opening
    assert "nothing new" in second and "app.run(host" not in second
    assert any("taught you nothing new" in m["content"] for m in luna.calls[2] if m["role"] == "user")
    assert f.state == "UNVERIFIED" and "stopped learning" in a.failure and len(luna.calls) == 3                 # it asked again after being told to answer: stopped
    assert res.metrics["usage"]["repeated_material_not_re_sent_chars"] > 0


def test_an_investigation_that_learns_something_each_turn_is_not_stopped(tmp_path, lab):
    other = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "Flask"}}]}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "checked", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}]}
    res, luna, sol = run_deep(tmp_path, lab, [read("app.py", 1, 4), hypo()], [other, final])
    assert by_rule(res, "B201")[0].state == "CONFIRMED"


def test_the_verifier_that_only_repeats_itself_ends_inconclusive_with_what_it_needs(tmp_path, lab):
    again = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "Flask"}}]}
    res, luna, sol = run_deep(tmp_path, lab, [read("app.py", 1, 4), hypo(), read("app.py", 1, 4)], [again, {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "Flask", "ignore_case": False}}]},
                                                                               again, again, again, again], config=deep_cfg(max_verification_rounds=1))
    f, a = by_rule(res, "B201")
    assert f.state in ("INCONCLUSIVE", "NEEDS_REVIEW") and a.hypothesis and a.evidence                         # undecided, with the evidence kept; not confirmed, not clean


# ---------------------------------------------------------------------------
# compact prompts
# ---------------------------------------------------------------------------

def test_compact_prompts_keep_every_tool_and_every_rule_and_are_much_shorter(tmp_path, lab):
    from repomap.sast.tools import ToolBox
    from repomap.triage import hypothesis as H, verifier as V
    from repomap.triage.precision import context_brief
    from repomap.triage.tools import TriageTools
    from repomap.core import analyze_repo
    ctx = SecurityContext(lab, analyze_repo(lab, tmp_path / "c", security=True))
    tools = TriageTools(ctx, ToolBox(ctx))
    full, small = tools.catalog_text(), tools.catalog_text(True)
    assert len(small) < len(full) * 0.6 and all(t in small for t in tools.names)
    rc = {"kind": "intentionally_vulnerable", "signals": ["README says: hands-on challenges", "index says: security training"]}
    assert len(context_brief(rc, True)) < len(context_brief(rc)) and "NOT by design" in context_brief(rc, True) and '"by_design": true' in context_brief(rc, True)
    for system in (V.SYSTEM_COMPACT,):                       # the refutation rules survive the compression
        assert "contradicts" in system and "why_safe" in system and "NOT counter-evidence" in system and "DETERMINISTIC CHECKS" in system
    assert "REDACTED_SECRET" in H.SYSTEM_COMPACT and "verbatim" in H.SYSTEM_COMPACT and "plan" in H.SYSTEM_COMPACT
    assert len(H.SYSTEM_COMPACT) < len(H.SYSTEM) * 0.6 and len(V.SYSTEM_COMPACT) < len(V.SYSTEM) * 0.7


# ---------------------------------------------------------------------------
# the reserved-token budget
# ---------------------------------------------------------------------------

def test_reservations_never_let_in_flight_requests_cross_the_limit_even_from_many_threads():
    b = RunBudget(10_000, reserve=0)
    granted, denied = [], []
    lock = threading.Lock()

    def worker():
        ok, _, held = b.reserve_tokens(1_500)
        with lock:
            (granted if ok else denied).append(held)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(granted) == 6 and len(denied) == 14 and b.reserved == 9_000 and b.denied == 14 and b.exhausted
    for held in granted:
        b.settle(held, 1_100)                                # the provider says the request used less than its estimate
    assert b.reserved == 0 and b.used == 6_600 and b.remaining() == 3_400 and b.as_dict()["overshoot"] == 0


def test_actual_usage_above_the_estimate_is_booked_and_reported_as_overshoot():
    b = RunBudget(1_000)
    ok, _, held = b.reserve_tokens(900)
    b.settle(held, 1_300)
    d = b.as_dict()
    assert ok and d["used"] == 1_300 and d["overshoot"] == 300 and d["actual_over_estimate_total"] == 400 and not b.can_start()[0]


def test_a_request_the_budget_cannot_cover_is_never_sent(tmp_path):
    m = Model([{"ok": True}], name="x")
    client = StageClient(type("S", (), {"label": "openai:x", "provider": "openai", "model": "x", "rpm": None})(), m)
    client.gate = RunBudget(100)
    r = client.chat_json([{"role": "user", "content": "hello " * 200}], lambda d: None, max_tokens=500)
    assert not r.ok and r.stopped == "budget_run" and not m.calls and client.gate.denied == 1 and client.gate.used == 0


def test_a_failed_request_releases_its_reservation_and_a_served_one_books_the_providers_count():
    from repomap.sast.providers import ProviderError
    spec = type("S", (), {"label": "openai:x", "provider": "openai", "model": "x", "rpm": None})()
    bad = StageClient(spec, Model([], name="x", fail=ProviderError("boom", retryable=False)))
    bad.gate = RunBudget(100_000)
    r = bad.chat_json([{"role": "user", "content": "hi"}], lambda d: None)
    assert not r.ok and r.unavailable and bad.gate.reserved == 0 and bad.gate.used == 0
    good = StageClient(spec, Model([{"ok": True}], name="x"))
    good.gate = RunBudget(100_000)
    events = []
    good.sink = events.append
    assert good.chat_json([{"role": "user", "content": "hi"}], lambda d: None).ok
    assert good.gate.used == 15 and good.gate.reserved == 0 and events[0]["reserved"] > 15 and events[0]["run_tokens_used"] == 15     # booked the provider's 10 + 5, not the estimate


def test_a_run_whose_budget_runs_out_leaves_unfinished_findings_unverified_with_their_reason(tmp_path, lab):
    cfg = lean_cfg(max_run_tokens=1200, run_token_reserve=0)
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering({"B201": {"status": "confirmed", "confidence": 0.9, "reasoning": "x", "evidence": [
        {"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "r"}]}}), config=cfg)
    states = {f.rule_id: f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")}
    assert set(states.values()) <= {"UNVERIFIED", "CONFIRMED"} and "UNVERIFIED" in states.values()
    bud = res.metrics["accounting"]["budget"]
    assert bud["limit"] == 1200 and bud["used"] <= 1200 + bud["actual_over_estimate_total"] and bud["in_flight"] == 0
    assert any("budget_exhausted" in a.failure for a in res.analyses.values())
    assert res.metrics["accounting"]["unresolved"]


# ---------------------------------------------------------------------------
# the hypothesis cache
# ---------------------------------------------------------------------------

def cached_cfg(**kw):
    cfg = deep_cfg(**kw)
    cfg.cache.enabled = True
    return cfg


def full_deep(tmp_path, root, run_id, cfg, luna_replies, sol_replies):
    return run_deep(tmp_path, root, luna_replies, sol_replies, config=cfg, run_id=run_id)


VERDICT = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "checked", "missing_information": [], "counter_evidence": [],
           "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}]}
SEARCH = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "Flask"}}]}


def test_a_changed_verification_model_reuses_the_hypothesis_and_redoes_only_the_verification(tmp_path, lab):
    res1, luna1, sol1 = full_deep(tmp_path, lab, "h1", cached_cfg(), [read("app.py", 1, 4), hypo()], [SEARCH, VERDICT])
    assert by_rule(res1, "B201")[0].state == "CONFIRMED" and len(luna1.calls) == 2
    other = cached_cfg()
    other.verification = type(other.verification)("openai", "a-different-verifier")
    res2, luna2, sol2 = full_deep(tmp_path, lab, "h2", other, [], [SEARCH, VERDICT])
    f, a = by_rule(res2, "B201")
    assert f.state == "CONFIRMED" and not luna2.calls and len(sol2.calls) == 2                      # no hypothesis call: it was reused
    assert a.hypothesis_cache_saved_tokens > 0 and res2.metrics["verdict_cache"]["hypothesis"]["hits"] == 1


def test_a_changed_hypothesis_model_prompt_or_dependency_does_not_reuse_the_hypothesis(tmp_path, lab, monkeypatch):
    full_deep(tmp_path, lab, "h1", cached_cfg(), [read("app.py", 1, 4), hypo()], [SEARCH, VERDICT])
    other = cached_cfg()
    other.hypothesis = type(other.hypothesis)("openai", "another-investigator")
    res, luna, _ = full_deep(tmp_path, lab, "h2", other, [read("app.py", 1, 4), hypo()], [SEARCH, VERDICT])
    assert luna.calls and res.metrics["verdict_cache"]["hypothesis"]["hits"] == 0
    from repomap.triage import hypothesis
    monkeypatch.setattr(hypothesis, "SYSTEM_COMPACT", hypothesis.SYSTEM_COMPACT + " (revised)")
    res3, luna3, _ = full_deep(tmp_path, lab, "h3", cached_cfg(), [read("app.py", 1, 4), hypo()], [SEARCH, VERDICT])
    assert luna3.calls and res3.metrics["verdict_cache"]["hypothesis"]["hits"] == 0
    monkeypatch.undo()
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n", encoding="utf-8")
    res4, luna4, _ = full_deep(tmp_path, lab, "h4", cached_cfg(), [read("app.py", 1, 4), hypo()], [SEARCH, VERDICT])
    assert luna4.calls and res4.metrics["verdict_cache"]["hypothesis"]["hits"] == 0


def test_the_lean_profile_turns_the_ledger_and_the_compact_prompts_on_and_a_setting_still_wins():
    cfg = apply_profile(TriageConfig(), "lean")
    assert cfg.thresholds.evidence_ledger and cfg.thresholds.compact_prompts and cfg.thresholds.stale_turns_limit == 2
    off = TriageConfig()
    off.thresholds.evidence_ledger = False
    assert not off.thresholds.evidence_ledger and not TriageConfig().thresholds.evidence_ledger
    assert load_config(None, env={"REPOMAP_PROFILE": "lean"}).thresholds.evidence_ledger
