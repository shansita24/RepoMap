"""The dynamic (ReAct) tool-selection loop (agent/react.py).

A scripted fake LLM drives the loop deterministically — no real network or
Ollama needed. Verifies: normal tool dispatch, the three hypothesis outcomes
(confirmed via a real finding_id, rejected as unanchored, insufficient on a
fake finding_id, open as a location-anchored lead), graceful handling of
malformed output and bad tool calls, the hard step ceiling, and that
`NullLLM` (no real provider) refuses to run at all.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from repomap.agent.react import ReActInvestigation, _HARD_STEP_CEILING
from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "vulnerable"


class _ScriptedLLM:
    """Returns pre-programmed `converse()` responses in order. Raises if
    asked for more turns than scripted — a test bug (infinite loop) should
    fail loudly, not hang or silently exhaust the real step budget."""
    name = "scripted"

    def __init__(self, script):
        self.script = list(script)
        self.calls = 0
        self.total_tokens = 999    # arbitrary marker: proves it flows into the record
        self.last_usage = {"prompt_tokens": 5, "completion_tokens": 5}

    def rank(self, objective, items, k):
        return list(range(min(k, len(items))))

    def summarise(self, objective, evidence):
        return "n/a"

    def converse(self, system, user):
        if self.calls >= len(self.script):
            raise AssertionError("asked for more LLM turns than scripted")
        out = self.script[self.calls]
        self.calls += 1
        return out


def _stop(hypotheses):
    return json.dumps({"thought": "done", "action": "stop", "hypotheses": hypotheses})


def _action(tool, **arguments):
    return json.dumps({"thought": f"call {tool}", "action": tool, "arguments": arguments})


def _hypothesize(statement="a lead", target="x", kind="y", finding_ids=None, locations=None,
                 update_id=None, missing_evidence=None):
    d = {"thought": "recording a lead", "action": "hypothesize",
        "statement": statement, "target": target, "kind": kind,
        "finding_ids": finding_ids or [], "locations": locations or []}
    if update_id is not None:
        d["update_id"] = update_id
    if missing_evidence is not None:
        d["missing_evidence"] = missing_evidence
    return json.dumps(d)


def _run(tmp_path, script, budget=10):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    fake = _ScriptedLLM(script)
    ri = ReActInvestigation(FX, cache, "test objective", llm="fake:whatever", budget=budget)
    import repomap.agent.react as react_mod
    orig = react_mod.get_llm
    react_mod.get_llm = lambda *a, **kw: fake
    try:
        rec = ri.run()
    finally:
        react_mod.get_llm = orig
    return rec, fake


def _real_finding_id(tmp_path) -> str:
    from repomap.query import Query
    cache = tmp_path / "cache_lookup"
    analyze_repo(FX, cache, security=True)
    with Query(cache, FX) as q:
        findings = q.get_findings()
    assert findings, "fixture must have at least one finding"
    return findings[0]["id"], findings[0]["file"], findings[0]["line"]


# -- normal dispatch + confirmed hypothesis ------------------------------

def test_tool_dispatch_and_confirmed_hypothesis(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _action("get_findings"),
        _stop([{"statement": "real vuln", "target": f"{ffile}:{fline}",
               "kind": "sqli", "finding_ids": [fid]}]),
    ]
    rec, fake = _run(tmp_path, script)

    assert rec["family"] == "dynamic"
    assert rec["budget_used"] == 2                      # get_findings + the stop decision
    assert rec["token_usage"] == 999
    assert fake.calls == 2
    assert len(rec["hypotheses"]) == 1
    h = rec["hypotheses"][0]
    assert h["status"] == "confirmed"
    assert h["confidence"] > 0                          # derived from the real finding
    assert rec["counts"]["confirmed"] == 1

    # the real tool result reached the transcript (not just a stub)
    step0 = rec["transcript"][0]
    assert step0["tool"] == "get_findings"
    assert fid in step0["observation_full"]


# -- the three non-confirmed outcomes ------------------------------------

def test_unanchored_hypothesis_is_rejected(tmp_path):
    script = [_stop([{"statement": "I just think this is bad", "target": "x", "kind": "y"}])]
    rec, _ = _run(tmp_path, script)
    assert rec["hypotheses"][0]["status"] == "rejected"
    assert "unanchored" in rec["hypotheses"][0]["rejected_reason"]


def test_fake_finding_id_is_insufficient(tmp_path):
    script = [_stop([{"statement": "claims a finding that doesn't exist", "target": "x",
                     "kind": "sqli", "finding_ids": ["not-a-real-id"]}])]
    rec, _ = _run(tmp_path, script)
    assert rec["hypotheses"][0]["status"] == "insufficient"


def test_location_anchored_hypothesis_is_open_never_confirmed(tmp_path):
    _, ffile, fline = _real_finding_id(tmp_path)
    script = [_stop([{"statement": "worth a look", "target": "business flow",
                     "kind": "business-flow", "locations": [{"file": ffile, "line": fline}]}])]
    rec, _ = _run(tmp_path, script)
    h = rec["hypotheses"][0]
    assert h["status"] == "open"          # a lead, never confirmed — no ground truth exists
    assert rec["counts"]["open"] == 1


# -- robustness: never crash on a bad LLM turn ---------------------------

def test_malformed_response_retries_once_then_stops_gracefully(tmp_path):
    # first reply is prose (unparseable), retry reply is ALSO unparseable ->
    # the loop must give up cleanly, not crash or hang
    script = ["I think I should look at the endpoints first.", "still just prose, no JSON"]
    rec, fake = _run(tmp_path, script)
    assert fake.calls == 2                # exactly one retry attempted
    assert rec["hypotheses"] == []
    assert "unparseable" in rec["transcript"][-1]["observation_full"]


def test_malformed_response_recovers_on_retry(tmp_path):
    # first reply is prose, but the retry succeeds -> loop continues normally
    script = ["not json", _stop([])]
    rec, fake = _run(tmp_path, script)
    assert fake.calls == 2
    assert rec["hypotheses"] == []
    assert rec["counts"]["hypotheses"] == 0


def test_unknown_tool_records_error_and_continues(tmp_path):
    script = [_action("delete_everything"), _stop([])]
    rec, fake = _run(tmp_path, script)
    assert fake.calls == 2
    assert "unknown tool" in rec["transcript"][0]["observation_full"]
    assert rec["budget_used"] == 2                      # the bad call + the stop decision


def test_bad_arguments_records_error_and_continues(tmp_path):
    script = [_action("get_symbol", not_a_real_kwarg="x"), _stop([])]
    rec, fake = _run(tmp_path, script)
    assert "bad arguments" in rec["transcript"][0]["observation_full"]


def test_llm_returning_none_stops_the_loop(tmp_path):
    # simulates an exhausted BudgetedLLM (converse() -> None mid-run)
    script = [_action("get_findings"), None]
    rec, fake = _run(tmp_path, script)
    assert fake.calls == 2
    assert "unavailable" in rec["transcript"][-1]["observation_full"]


# -- safety ceiling -------------------------------------------------------

def test_budget_is_clamped_to_hard_ceiling(tmp_path):
    cache = tmp_path / "cache"
    ri = ReActInvestigation(FX, cache, "x", llm="fake:whatever", budget=10_000)
    assert ri.budget == _HARD_STEP_CEILING


# -- refuses to run without a real LLM -----------------------------------

def test_null_llm_refuses_to_run(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    ri = ReActInvestigation(FX, cache, "x", llm=None)
    with pytest.raises(ValueError, match="dynamic mode needs a real --llm"):
        ri.run()


# -- mid-loop `hypothesize`: immediate feedback, not deferred to `stop` ----

def test_hypothesize_mid_loop_gives_immediate_confirmed_feedback(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="real vuln", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _stop([]),   # nothing left to add — already recorded via hypothesize
    ]
    rec, fake = _run(tmp_path, script)

    # exactly one hypothesis — no double-counting between the hypothesize
    # path and the (empty) stop payload
    assert len(rec["hypotheses"]) == 1
    assert rec["hypotheses"][0]["status"] == "confirmed"

    # the loop did NOT stop after hypothesizing — it continued to the next
    # turn and got immediate feedback in its own transcript first
    hyp_step = next(t for t in rec["transcript"] if t["tool"] == "hypothesize")
    assert "status=confirmed" in hyp_step["observation_full"]
    assert fake.calls == 2


def test_hypothesize_rejected_then_dig_deeper_then_confirmed(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="unanchored guess", target="x", kind="y"),  # -> rejected
        _action("get_findings"),                                          # dig deeper
        _hypothesize(statement="now with evidence", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),                       # -> confirmed
        _stop([]),
    ]
    rec, fake = _run(tmp_path, script)

    assert len(rec["hypotheses"]) == 2
    assert rec["hypotheses"][0]["status"] == "rejected"
    assert rec["hypotheses"][1]["status"] == "confirmed"
    assert rec["counts"]["rejected"] == 1
    assert rec["counts"]["confirmed"] == 1

    # both hypothesize turns show up in the transcript, in order, with the
    # tool-call for more evidence sandwiched between them
    tools_in_order = [t["tool"] for t in rec["transcript"]]
    assert tools_in_order == ["hypothesize", "get_findings", "hypothesize", "stop"]
    first_hyp = rec["transcript"][0]
    assert "rejected" in first_hyp["observation_full"]
    assert "unanchored" in first_hyp["observation_full"]


def test_hypothesize_open_lead_feedback(tmp_path):
    _, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="worth a look", target="business flow",
                    kind="business-flow", locations=[{"file": ffile, "line": fline}]),
        _stop([]),
    ]
    rec, _ = _run(tmp_path, script)
    assert rec["hypotheses"][0]["status"] == "open"
    hyp_step = rec["transcript"][0]
    assert "status=open" in hyp_step["observation_full"]


def test_multiple_hypotheses_across_a_longer_investigation(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _action("get_endpoints"),
        _hypothesize(statement="lead one", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _action("get_authorization_points"),
        _hypothesize(statement="lead two, no anchor", target="z", kind="w"),
        _stop([]),
    ]
    rec, fake = _run(tmp_path, script)
    assert len(rec["hypotheses"]) == 2
    assert {h["status"] for h in rec["hypotheses"]} == {"confirmed", "rejected"}
    assert fake.calls == 5
    assert rec["budget_used"] == 5   # every turn counted, including both hypothesize turns


# -- investigation-state memory: dedup, hypothesis updates, missing_evidence --

def test_repeated_identical_tool_call_is_short_circuited(tmp_path):
    script = [_action("get_findings"), _action("get_findings"), _stop([])]
    rec, fake = _run(tmp_path, script)
    assert fake.calls == 3
    assert rec["budget_used"] == 3          # still counts as a turn, just not re-dispatched
    assert "already checked" in rec["transcript"][1]["observation_full"]
    # the first call's real result is untouched
    assert "already checked" not in rec["transcript"][0]["observation_full"]


def test_different_arguments_are_not_deduped(tmp_path):
    script = [_action("get_endpoints", method="GET"), _action("get_endpoints", method="POST"),
             _stop([])]
    rec, fake = _run(tmp_path, script)
    assert "already checked" not in rec["transcript"][0]["observation_full"]
    assert "already checked" not in rec["transcript"][1]["observation_full"]


def test_hypothesize_update_id_merges_into_existing_hypothesis(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    from repomap.model import make_id
    kind, target, statement = "sqli", "orig target", "still investigating"
    hyp_id = make_id("hyp", kind, target, statement)
    script = [
        _hypothesize(statement=statement, target=target, kind=kind,
                    locations=[{"file": ffile, "line": fline}]),      # -> open
        _hypothesize(statement=statement, target=target, kind=kind,
                    finding_ids=[fid], update_id=hyp_id),             # -> merged, confirmed
        _stop([]),
    ]
    rec, fake = _run(tmp_path, script)

    assert len(rec["hypotheses"]) == 1          # merged, not a second hypothesis
    h = rec["hypotheses"][0]
    assert h["id"] == hyp_id
    assert h["status"] == "confirmed"
    assert any(e.startswith("finding:") for e in h["evidence"])
    assert any(e.startswith("location:") for e in h["evidence"])   # old evidence kept too

    update_step = rec["transcript"][1]
    assert "updated" in update_step["observation_full"]
    assert "status=confirmed" in update_step["observation_full"]


def test_hypothesize_update_id_with_unknown_id_creates_new_instead(tmp_path):
    # a stale/bogus update_id shouldn't crash or silently drop the lead —
    # falls back to recording a new hypothesis
    script = [
        _hypothesize(statement="a lead", target="x", kind="y", update_id="not-a-real-id"),
        _stop([]),
    ]
    rec, _ = _run(tmp_path, script)
    assert len(rec["hypotheses"]) == 1
    assert rec["hypotheses"][0]["status"] == "rejected"   # unanchored, as normal


def test_weak_model_sending_a_bare_string_for_a_list_field_does_not_explode_into_chars(tmp_path):
    # verified live against qwen2.5:0.5b: it sent "missing_evidence": "a plain
    # sentence" instead of an array. A naive `for x in v` walks the string
    # character by character and each char passes an isinstance(x, str)
    # filter, silently producing a list of one-letter "evidence" items.
    bad = json.dumps({
        "thought": "t", "action": "hypothesize", "statement": "s", "target": "x", "kind": "y",
        "finding_ids": "not-an-array", "missing_evidence": "also not an array",
    })
    rec, _ = _run(tmp_path, [bad, _stop([])])
    h = rec["hypotheses"][0]
    assert h["missing_evidence"] == []
    assert not any(e.startswith("finding:") for e in h["evidence"])
    assert h["status"] == "rejected"   # unanchored — the bogus string is not a real finding id


def test_missing_evidence_round_trips_into_the_record(tmp_path):
    _, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="worth a look", target="business flow", kind="business-flow",
                    locations=[{"file": ffile, "line": fline}],
                    missing_evidence=["does authorization actually check resource ownership?"]),
        _stop([]),
    ]
    rec, _ = _run(tmp_path, script)
    h = rec["hypotheses"][0]
    assert h["status"] == "open"
    assert h["missing_evidence"] == [
        "does authorization actually check resource ownership?"]


# -- adversarial verification (agent/adversary.py) ---------------------------

def _verdict(v, reason="", check_file=None, check_line=None):
    return json.dumps({"verdict": v, "reason": reason,
                       "check_file": check_file, "check_line": check_line})


def test_adversarial_llm_concern_grounded_on_disk_downgrades_a_confirmed_hypothesis(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="real vuln", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _stop([]),
        # consumed by the post-loop adversarial batch pass, not the main loop
        _verdict("concern", "a validator runs upstream", ffile, fline),
    ]
    rec, fake = _run(tmp_path, script)
    h = rec["hypotheses"][0]
    assert h["status"] == "insufficient"
    assert "adversarial concern" in h["rejected_reason"]
    assert any("grounded on disk" in e for e in h["evidence"])
    assert fake.calls == 3


def test_adversarial_llm_concern_without_a_grounded_location_is_ignored(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="real vuln", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _stop([]),
        _verdict("concern", "sounds risky", None, None),   # no checkable location
    ]
    rec, _ = _run(tmp_path, script)
    h = rec["hypotheses"][0]
    assert h["status"] == "confirmed"                       # unchanged: not grounded
    assert any("not grounded" in e and "ignored" in e for e in h["evidence"])


def test_adversarial_llm_survives_verdict_is_recorded_but_does_not_change_status(tmp_path):
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="real vuln", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _stop([]),
        _verdict("survives", "no compensating control found"),
    ]
    rec, _ = _run(tmp_path, script)
    h = rec["hypotheses"][0]
    assert h["status"] == "confirmed"
    assert any("survives" in e for e in h["evidence"])


def test_adversarial_llm_failure_degrades_gracefully_and_leaves_status_confirmed(tmp_path):
    # the scripted LLM has nothing left for the adversarial pass — represents
    # a real provider returning None on failure, never a crash
    fid, ffile, fline = _real_finding_id(tmp_path)
    script = [
        _hypothesize(statement="real vuln", target=f"{ffile}:{fline}",
                    kind="sqli", finding_ids=[fid]),
        _stop([]),
    ]
    rec, _ = _run(tmp_path, script)
    assert rec["hypotheses"][0]["status"] == "confirmed"


def test_adversarial_deterministic_tier_downgrades_before_any_extra_llm_call(tmp_path):
    # a guard-shaped term near the target short-circuits the LLM tier entirely
    from repomap.query import Query
    from repomap.core import analyze_repo as _ar
    guarded = tmp_path / "guarded_fixture"
    guarded.mkdir()
    (guarded / "app.py").write_text(
        'from flask import Flask, request\napp = Flask(__name__)\n\n'
        'def validate_input(x):\n    return x\n\n'
        '@app.route("/run")\n'
        'def handler():\n'
        '    name = request.args["name"]\n'
        '    safe = validate_input(name)\n'
        '    import subprocess\n'
        "    subprocess.run('echo ' + safe, shell=True)\n"
        '    return "ok"\n',
        encoding="utf-8")
    cache = tmp_path / "guarded_cache"
    _ar(guarded, cache, security=True)
    with Query(cache, guarded) as q:
        findings = q.get_findings()
    assert findings, "expected a command-injection finding in the guarded fixture"
    f = findings[0]
    fake = _ScriptedLLM([
        _hypothesize(statement="cmd injection", target=f"{f['file']}:{f['line']}",
                    kind="sqli", finding_ids=[f["id"]]),
        _stop([]),
    ])
    ri = ReActInvestigation(guarded, cache, "test objective", llm="fake:whatever", budget=10)
    import repomap.agent.react as react_mod
    orig = react_mod.get_llm
    react_mod.get_llm = lambda *a, **kw: fake
    try:
        rec = ri.run()
    finally:
        react_mod.get_llm = orig
    h = rec["hypotheses"][0]
    assert h["status"] == "insufficient"
    assert "adversarial check" in h["rejected_reason"]
    assert fake.calls == 2                     # no LLM call spent — deterministic caught it
