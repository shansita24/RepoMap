"""Surface enumeration, the work queues, the coverage ledger and the lead agent's coverage-driven flow.

The agent is a scripted model: these tests check the harness (what is enumerated, what the agent is shown, what
counts as covered), not the model's judgement.
"""
import json
import re
from pathlib import Path

import pytest

from _sast_support import FINISH, IDOR, PLAN, Scripted, act, build, hypo, router_for, toolbox, verdict
from repomap.core import analyze_repo
from repomap.sast import surfaces as S
from repomap.sast.agent import Budget, Investigator
from repomap.sast.context import SecurityContext
from repomap.sast.coverage import CoveragePlan, format_ledger
from repomap.sast.lead import LeadAgent, plan_analysts
from repomap.sast.schema import CONFIRMED, LIKELY, REJECTED, UNCERTAIN

HANDLERS = {
    "svc/app.py": (
        "import logging\nfrom fastapi import FastAPI, HTTPException, Request\n\napp = FastAPI()\nlog = logging.getLogger('x')\n"
        "request_counts = {}\nTOKENS = []\n\n\n"
        "@app.post('/login')\ndef login(req: Request, body: dict):\n"
        "    request_counts[req.client.host] = request_counts.get(req.client.host, 0) + 1\n"
        "    try:\n        verify_password(body['u'], body['p'])\n    except Exception:\n        pass\n    return {'ok': True}\n\n\n"
        "@app.get('/items')\ndef items():\n"
        "    try:\n        return load_items()\n    except ValueError as e:\n        raise HTTPException(400, str(e))\n\n\n"
        "def audit(event):\n    try:\n        write_audit(event)\n    except Exception as e:\n        log.error('audit failed %s', e)\n"),
    "Dockerfile": "FROM python:3.11\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
    "requirements.txt": "fastapi\n",
}


DOCKER = {"Dockerfile": HANDLERS["Dockerfile"], "app.py": "x = 1\n"}


def ctx_for(tmp: Path, files: dict, *, blind: bool = False) -> SecurityContext:
    repo = build(tmp, files)
    return SecurityContext(repo, analyze_repo(repo, tmp.parent / (tmp.name + "-c"), security=True), blind=blind)


@pytest.fixture(scope="module")
def ctx(tmp_path_factory):
    return ctx_for(tmp_path_factory.mktemp("handlers"), HANDLERS)


@pytest.fixture(scope="module")
def surfaces(ctx):
    return S.build_surfaces(ctx)


# ---------------------------------------------------------------------------
# enumeration
# ---------------------------------------------------------------------------

def test_every_exception_handler_is_enumerated_and_classified_by_what_it_does(surfaces):
    hs = {s.line: s for s in surfaces if s.kind == "exception-handler"}
    kinds = {s.facts["handler"] for s in hs.values()}
    assert {"swallow", "reraise", "log-only"} <= kinds
    swallow = next(s for s in hs.values() if s.facts["handler"] == "swallow")
    assert "pass" in swallow.snippet and swallow.risk >= 3 and swallow.category == "exception_handling"
    assert swallow.owner == "error_handling"
    assert any("verify" in t for t in swallow.facts["try_touches"])         # what the guarded block does is recorded


def test_module_state_that_is_counted_is_surfaced_as_a_limit_candidate(surfaces):
    c = [s for s in surfaces if s.kind == "counter-or-limit"]
    assert c and c[0].facts["writes"] >= 1 and "request_counts" in c[0].label and c[0].risk >= 4


def test_endpoints_are_surfaces_for_authentication_and_authorization(surfaces):
    cats = {(s.category, s.kind) for s in surfaces}
    assert ("authorization", "endpoint") in cats and ("authentication", "endpoint-family") in cats
    assert ("docker_compose", "dockerfile") in cats and ("dependencies", "dependency-manifest") in cats


def test_enumeration_does_not_count_as_an_agent_having_read_the_code(ctx, surfaces):
    fresh = ctx_for(Path(ctx.repo).parent / "second", HANDLERS)
    S.build_surfaces(fresh)
    assert not fresh.examined_files and not fresh.reads()


def test_surface_ids_are_unique_and_every_category_has_an_owner(surfaces):
    ids = [s.id for s in surfaces]
    assert len(ids) == len(set(ids))
    assert set(S.CATEGORIES) == set(S.OWNER)


def test_large_categories_are_capped_but_the_remainder_is_counted_not_dropped(tmp_path):
    files = {"a.py": "\n".join(f"def f{i}():\n    try:\n        x()\n    except Exception:\n        pass\n" for i in range(30))}
    c = ctx_for(tmp_path, files)
    rows = S.build_surfaces(c, max_per_category=10)
    ex = [s for s in rows if s.category == "exception_handling"]
    assert len(ex) == 11 and ex[-1].kind == "overflow" and ex[-1].facts["count"] == 20


def test_candidates_come_from_the_rule_engine_and_none_in_blind_mode(tmp_path):
    files = DOCKER
    open_ctx = ctx_for(tmp_path / "o", files)
    blind_ctx = ctx_for(tmp_path / "b", files, blind=True)
    cands = S.build_candidates(open_ctx)
    assert cands and all(c.id.startswith("C") for c in cands)
    assert S.build_candidates(blind_ctx) == []


def test_no_enumeration_code_names_a_benchmark():
    root = Path(S.__file__).parent
    for name in ("surfaces.py", "coverage.py", "knowledge.py", "tools.py", "agent.py", "lead.py"):
        text = (root / name).read_text(encoding="utf-8")
        from repomap.banned_names import scan_text
        assert scan_text(text, path=name) == [], name           # no repository or organisation name (repomap/banned_names.py)
        assert "sr-0" not in text.lower(), name


# ---------------------------------------------------------------------------
# the queue and the ledger
# ---------------------------------------------------------------------------

def test_plan_orders_candidates_first_and_by_risk(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    q = plan.queue_for("error_handling")
    assert q and all(q[i].priority >= q[i + 1].priority for i in range(len(q) - 1))
    assert plan.counts()["surfaces"] > 0


def test_resolving_without_having_read_the_code_is_refused_and_not_counted(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    item = plan.open_for("error_handling")[0]
    err = plan.resolve(item.id, result="safe", why="looks fine to me, nothing to see here", by="a", read_ok=False)
    assert "not opened" in err and plan.items[item.id].status == "unresolved"
    assert [r for r in plan.ledger() if r["category"] == "exception_handling"][0]["claimed_without_reading"] == 1
    assert plan.resolve(item.id, result="safe", why="the handler re-raises as a 400, so fails closed", by="a", read_ok=True) == ""
    assert plan.items[item.id].status == "investigated"


def test_ledger_status_is_complete_only_when_everything_discovered_was_investigated(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    row = lambda: next(r for r in plan.ledger() if r["category"] == "exception_handling")
    n = row()["discovered"]
    assert n >= 3 and row()["status"] == "NOT_STARTED" and row()["unresolved"] == n
    items = plan.open_for("error_handling")
    for it in items[:-1]:
        plan.resolve(it.id, result="safe", why="read the handler and it fails closed here", by="a", read_ok=True)
    assert row()["status"] == "PARTIAL" and row()["unresolved"] == 1
    plan.resolve(items[-1].id, result="safe", why="read the handler and it fails closed here", by="a", read_ok=True)
    assert row()["status"] == "COMPLETE" and row()["investigated"] == n
    assert next(r for r in plan.ledger() if r["category"] == "graphql")["status"] == "NOT_APPLICABLE"
    assert "exception_handling: discovered" in format_ledger(plan.ledger())


def test_unknown_leaves_an_item_unresolved(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    it = plan.open_for("error_handling")[0]
    assert plan.resolve(it.id, result="unknown", why="", by="a", read_ok=True) == ""
    assert plan.items[it.id].status == "unresolved"


def test_an_issue_claim_with_no_finding_behind_it_is_demoted_by_reconciliation(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    it = plan.open_for("error_handling")[0]
    plan.resolve(it.id, result="issue", why="read it: the failure is swallowed and login proceeds", by="a", read_ok=True)
    assert plan.items[it.id].status == "investigated"
    plan.reconcile([])
    assert plan.items[it.id].status == "unresolved" and "no verified finding" in plan.items[it.id].why


def test_overflow_items_count_as_discovered_and_unresolved(tmp_path):
    items = [S.Surface("S-x-1", "exception_handling", "exception-handler", "a.py", 1, "h", owner="error_handling")]
    from repomap.sast.coverage import WorkItem
    plan = CoveragePlan([WorkItem("S-x-1", "surface", "exception_handling", "error_handling", "a.py", 1, "h"),
                         WorkItem("S-x-REST", "surface", "exception_handling", "error_handling", "a.py", 1, "20 more", count=20, risk=0)])
    r = next(r for r in plan.ledger() if r["category"] == "exception_handling")
    assert r["discovered"] == 21 and r["unresolved"] == 21


# ---------------------------------------------------------------------------
# the investigator over a queue
# ---------------------------------------------------------------------------

@pytest.fixture()
def lone(tmp_path):
    return toolbox(tmp_path / "r", HANDLERS)


def _first_swallow(plan):
    return next(i for i in plan.queue_for("error_handling") if "swallow" in i.label)


def run_queue(box, model, plan, persona="error_handling", **kw):
    b = Budget(require_answers=False, max_steps=kw.pop("max_steps", 30), **kw)
    return Investigator(persona, router_for(model), box, budget=b, brief="b", cov=plan).run()


def test_the_work_queue_reaches_the_model_and_resolve_requires_reading(lone):
    plan = CoveragePlan.build(lone.contexts)
    it = _first_swallow(plan)
    file = it.file
    resolve = lambda why="read it: pass swallows the failure": {"state": "RESOLVE", "items": [{"id": it.id, "result": "issue", "why": why}]}
    model = Scripted(investigator=[PLAN, resolve(), act("get_file_context", path=file, start_line=max(it.line - 8, 1), end_line=it.line + 8),
                                   resolve(), FINISH, FINISH, FINISH, FINISH])
    inv = run_queue(lone, model, plan)
    opening = model.calls[0][1]["content"]
    assert "WORK QUEUE" in opening and it.id in opening and "swallow" in opening
    msgs = " ".join(m["content"] for m in model.calls[-1] if m["role"] == "user")
    assert "you have not opened this code" in msgs and f"Recorded {it.id}=issue" in msgs
    assert plan.items[it.id].read_ok is True and inv.resolved == 1


def test_finish_is_refused_while_high_priority_items_are_unjudged_but_not_forever(lone):
    plan = CoveragePlan.build(lone.contexts)
    model = Scripted(investigator=[PLAN, FINISH, FINISH, FINISH, FINISH])
    inv = run_queue(lone, model, plan)
    msgs = " ".join(m["content"] for m in model.calls[-1] if m["role"] == "user")
    assert "still need attention" in msgs and inv.summary == "done" and inv.metrics.steps == 5


def test_native_candidates_are_leads_and_can_only_be_dismissed_with_verified_evidence(tmp_path):
    box = toolbox(tmp_path / "c", DOCKER)
    plan = CoveragePlan.build(box.contexts)
    cand = next(i for i in plan.items.values() if i.kind == "candidate")
    good = [{"file": "Dockerfile", "start_line": 1, "end_line": 3, "quote": "COPY . /app"}]
    bad = [{"file": "Dockerfile", "start_line": 99, "end_line": 99, "quote": "USER nobody"}]
    resolve = lambda ev: {"state": "RESOLVE", "items": [{"id": cand.id, "result": "safe", "why": "I read it and a control applies",
                                                         "evidence": ev}]}
    model = Scripted(investigator=[PLAN, act("get_file_context", path="Dockerfile", start_line=1, end_line=10),
                                   resolve([]), resolve(bad), resolve(good), FINISH, FINISH, FINISH, FINISH])
    run_queue(box, model, plan, persona=cand.owner)
    msgs = " ".join(m["content"] for m in model.calls[-1] if m["role"] == "user")
    assert "needs evidence of the control" in msgs
    assert plan.items[cand.id].status == "investigated" and plan.candidate_report()[0]["status"] == "dismissed"


def test_a_hypothesis_naming_a_work_item_links_the_finding_to_it(idor_box):
    plan = CoveragePlan.build(idor_box.contexts)
    it = next(i for i in plan.queue_for("authorization") if i.kind == "surface" and i.label.startswith("PUT"))
    resolve = {"state": "RESOLVE", "items": [{"id": it.id, "result": "issue", "why": "read the handler: no ownership comparison"}]}
    model = Scripted(investigator=[PLAN, act("get_symbol_source", symbol="update_order"), act("list_endpoints"), resolve,
                                   hypo(related=[it.id]), FINISH, FINISH, FINISH, FINISH],
                     verifier=[act("search_code", pattern="owner"), verdict()])
    inv = Investigator("authorization", router_for(model), idor_box, budget=Budget(require_answers=False, max_steps=30),
                       brief="b", cov=plan).run()
    f = inv.findings[0]
    assert f.related == [it.id] and f.origin == "discovered"
    assert plan.items[it.id].finding == f.id and plan.items[it.id].finding_verdict == CONFIRMED
    plan.reconcile(inv.findings)
    assert plan.items[it.id].status == "investigated"


def test_budget_exhaustion_triggers_forced_finalization_message(lone):
    plan = CoveragePlan.build(lone.contexts)
    model = Scripted(investigator=[PLAN] + [act("repo_overview")] * 6 + [FINISH])
    inv = run_queue(lone, model, plan, max_steps=6)
    msgs = " ".join(m["content"] for m in model.calls[-1] if m["role"] == "user")
    assert "BUDGET NEARLY EXHAUSTED" in msgs and inv.limit_hit in ("steps", "")


# ---------------------------------------------------------------------------
# verifier output: gap versus exploitability
# ---------------------------------------------------------------------------

def run_one(box, verifier_replies):
    model = Scripted(investigator=[PLAN, act("list_endpoints"), act("sibling_endpoints", path="/api/orders/{order_id}", method="PUT"),
                                   hypo(), FINISH], verifier=verifier_replies)
    return Investigator("authorization", router_for(model), box, budget=Budget(require_answers=False, max_steps=30),
                        brief="b").run().findings[0]


@pytest.fixture(scope="module")
def idor_box(tmp_path_factory):
    return toolbox(tmp_path_factory.mktemp("idor2"), IDOR)


def test_verifier_gap_and_exploitability_are_recorded_separately(idor_box):
    f = run_one(idor_box, [act("search_code", pattern="owner"),
                           verdict("CONFIRMED", 0.9, security_control_missing=True, exploitability_confidence=0.4,
                                   deployment_assumptions=["attacker holds a valid session"])])
    assert f.verdict == CONFIRMED and f.security_control_missing is True
    assert f.exploitability_confidence == 0.4 and f.deployment_assumptions == ["attacker holds a valid session"]


def test_a_rejection_that_admits_the_control_is_missing_becomes_a_reported_gap(idor_box):
    f = run_one(idor_box, [act("search_code", pattern="owner"),
                           verdict("REJECTED", 0.8, security_control_missing=True, exploitability_confidence=0.1,
                                   reason="this is only a lab environment", controls_found=[])])
    assert f.verdict == LIKELY and f.severity == "medium" and "exploitability" in f.verification


def test_a_rejection_that_found_a_real_control_stays_rejected(idor_box):
    f = run_one(idor_box, [act("search_code", pattern="owner"),
                           verdict("REJECTED", 0.9, security_control_missing=False,
                                   controls_found=["app/routers/orders.py:11 owner check"])])
    assert f.verdict == REJECTED


def test_the_verifier_final_turn_asks_for_a_decision(idor_box):
    model = Scripted(investigator=[PLAN, act("list_endpoints"), act("sibling_endpoints", path="/api/orders/{order_id}", method="PUT"),
                                   hypo(), FINISH], verifier=[act("search_code", pattern="owner")] * 4)
    Investigator("authorization", router_for(model), idor_box, budget=Budget(require_answers=False, max_steps=30, verify_steps=3),
                 brief="b").run()
    vcalls = [c for c in model.calls if "independent security verifier" in c[0]["content"]]
    assert any("CONFIRMED, REJECTED or UNCERTAIN" in m["content"] for m in vcalls[-1] if m["role"] == "user")


# ---------------------------------------------------------------------------
# the lead agent: two queues, one pipeline
# ---------------------------------------------------------------------------

def _lead(box_or_ctx, model, **kw):
    return LeadAgent(router_for(model), box_or_ctx, budget=Budget(require_answers=False, max_steps=kw.pop("max_steps", 12),
                                                                  coverage_rounds=kw.pop("rounds", 1)),
                     use_fast_planner=False, **kw)


def test_lead_enumerates_before_planning_and_adds_the_error_handling_specialist(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    lead = _lead(c, Scripted())
    cov = lead.enumerate()
    assert cov is not None and "error_handling" in plan_analysts({"svc": c}, cov=cov)
    assert "error_handling" not in plan_analysts({"svc": c})              # surfaces are what warrants it


def test_normal_mode_hands_the_rule_engine_findings_to_the_agent_as_leads(tmp_path):
    files = DOCKER
    c = ctx_for(tmp_path, files)
    model = Scripted(investigator=[PLAN, FINISH] * 40)
    res = _lead(c, model).run()
    sent = json.dumps(model.calls)
    assert "[native candidate:" in sent
    assert res.metrics["native_candidates"] >= 1 and res.metrics["native_unreviewed"] >= 1
    assert all(r["status"] == "unreviewed" for r in res.candidates)         # the engine alone decided nothing


def test_blind_mode_offers_no_leads_but_still_enumerates_surfaces(tmp_path):
    files = DOCKER
    c = ctx_for(tmp_path, files, blind=True)
    model = Scripted(investigator=[PLAN, FINISH] * 40)
    res = _lead(c, model).run()
    sent = json.dumps(model.calls)
    assert "[native candidate:" not in sent and res.candidates == []
    assert res.metrics["surfaces"] > 0 and "WORK QUEUE (" in sent


def test_coverage_can_be_switched_off_to_reproduce_the_unqueued_agent(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    model = Scripted(investigator=[PLAN, FINISH] * 20, fast=[])
    res = _lead(c, model, coverage=False).run()
    assert "WORK QUEUE (" not in json.dumps(model.calls) and res.ledger == []


def test_second_pass_resumes_the_open_queue_and_names_findings_already_made(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    model = Scripted(investigator=[PLAN, FINISH] * 80)
    res = _lead(c, model, rounds=2).run()
    sent = json.dumps(model.calls)
    assert "FOLLOW-UP PASS 2" in sent
    assert any("(pass 2)" in a["analyst"] for a in res.analysts)


def test_ledger_in_the_result_reports_true_counts(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    res = _lead(c, Scripted(investigator=[PLAN, FINISH] * 40)).run()
    ex = next(r for r in res.ledger if r["category"] == "exception_handling")
    assert ex["discovered"] >= 3 and ex["investigated"] == 0 and ex["status"] == "NOT_STARTED"
    assert res.metrics["items_unresolved"] == res.metrics["surfaces"] + res.metrics["native_candidates"] - res.metrics["items_investigated"]


def test_text_report_prints_the_ledger_and_unsettled_leads(tmp_path):
    from repomap.sast.report import render_text, to_json
    c = ctx_for(tmp_path, DOCKER)
    res = _lead(c, Scripted(investigator=[PLAN, FINISH] * 40)).run()
    text = render_text(res)
    assert "Security coverage ledger" in text and "Native candidates the agent did not settle" in text
    data = json.loads(to_json(res))
    assert data["ledger"] and data["native_candidates"]


VALIDATORS = {
    "svc/validate.py": ("MAX = 100\n\n\ndef validate(text):\n    if len(text) > MAX:\n        return True, 'too long, skipped'\n"
                        "    return check_patterns(text)\n\n\ndef is_allowed(user):\n    return user in ALLOWED\n"),
    "svc/api.py": ("from fastapi import FastAPI\nfrom pydantic import BaseModel, Field\n\napp = FastAPI()\n\n\n"
                   "class ChatBody(BaseModel):\n    message: str\n    tags: list = []\n\n\n"
                   "class Bounded(BaseModel):\n    name: str = Field(..., max_length=20)\n\n\n"
                   "class Unused(BaseModel):\n    blob: str\n\n\n"
                   "@app.post('/chat')\ndef chat(body: ChatBody):\n    return {}\n\n\n"
                   "@app.post('/named')\ndef named(body: Bounded):\n    return {}\n"),
}


def test_validators_are_enumerated_with_a_note_when_they_return_early_on_a_bound(tmp_path):
    rows = S.build_surfaces(ctx_for(tmp_path, VALIDATORS))
    v = {s.label.split("`")[1]: s for s in rows if s.kind == "validator-function"}
    assert v["validate"].facts["early_return_on_bound"] and v["validate"].risk == 4 and "caller treat" in v["validate"].label
    assert "is_allowed" in v and not v["is_allowed"].facts["early_return_on_bound"]


def test_request_models_used_by_endpoints_list_their_unbounded_fields(tmp_path):
    rows = [s for s in S.build_surfaces(ctx_for(tmp_path, VALIDATORS)) if s.kind == "request-model"]
    assert [s.label.split("`")[1] for s in rows] == ["ChatBody"]          # bounded and unused models are not flagged
    assert rows[0].facts["unbounded_fields"] == ["message", "tags"]


def test_a_finding_speaks_only_for_the_work_items_its_evidence_covers(idor_box):
    plan = CoveragePlan.build(idor_box.contexts)
    near = next(i for i in plan.queue_for("authorization") if i.label.startswith("PUT"))
    far = next(i for i in plan.queue_for("authorization") if i.label.startswith("GET") or i.label.startswith("DELETE"))
    far.file = "elsewhere/other.py"                                        # an item in code the finding never cites
    model = Scripted(investigator=[PLAN, act("get_symbol_source", symbol="update_order"), act("list_endpoints"),
                                   hypo(related=[near.id, far.id]), FINISH, FINISH, FINISH, FINISH],
                     verifier=[act("search_code", pattern="owner"), verdict()])
    inv = Investigator("authorization", router_for(model), idor_box, budget=Budget(require_answers=False, max_steps=30),
                       brief="b", cov=plan).run()
    assert inv.findings[0].related == [near.id]
    assert plan.items[far.id].finding == "" and plan.items[near.id].finding == inv.findings[0].id
    msgs = " ".join(m["content"] for m in model.calls[-1] if m["role"] == "user")
    assert "NOT covered by this finding" in msgs and far.id in msgs


def test_the_work_items_and_their_resolutions_are_persisted_for_gap_analysis(tmp_path):
    from repomap.sast.report import to_json
    c = ctx_for(tmp_path, DOCKER)
    res = _lead(c, Scripted(investigator=[PLAN, FINISH] * 40)).run()
    data = json.loads(to_json(res))
    assert data["work_items"] and {"id", "status", "result", "read", "finding"} <= set(data["work_items"][0])


def test_the_protocol_tells_the_model_comments_are_claims_and_to_file_one_finding_per_root_cause():
    from repomap.sast.prompts import build_system
    s = build_system()
    assert "claims, not evidence" in s and "one per distinct root cause" in s and "WORK QUEUE" not in s


def test_an_analyst_cut_off_by_a_provider_outage_is_resumed_when_the_model_answers_again(tmp_path):
    from repomap.sast.providers import ProviderError
    c = ctx_for(tmp_path, DOCKER)
    # the first analyst's first call fails (outage); the lead pings, the model answers, and the analyst is run again
    model = Scripted(investigator=[ProviderError("HTTP 503: unavailable", retryable=False)] + [PLAN, FINISH] * 60, fast=["OK"] * 3)
    lead = LeadAgent(router_for(model), c, budget=Budget(require_answers=False, max_steps=6, coverage_rounds=1),
                     use_fast_planner=False, analysts=["configuration"])
    res = lead.run()
    names = [a["analyst"] for a in res.analysts]
    assert len(names) == 2 and res.analysts[0]["limit_hit"] == "provider" and res.analysts[1]["limit_hit"] != "provider"


def test_a_provider_that_stays_down_does_not_loop_forever(tmp_path):
    from repomap.sast.providers import ProviderError
    c = ctx_for(tmp_path, DOCKER)
    model = Scripted(investigator=[ProviderError("HTTP 503", retryable=False)] * 10,
                     fast=[ProviderError("HTTP 503", retryable=False)] * 10)
    lead = LeadAgent(router_for(model), c, budget=Budget(require_answers=False, max_steps=6, coverage_rounds=1),
                     use_fast_planner=False, analysts=["configuration"])
    lead._provider_back = lambda *a, **k: False
    res = lead.run()
    assert [a["limit_hit"] for a in res.analysts] == ["provider"]


def test_an_issue_in_another_root_cause_family_is_reopened_not_absorbed_into_the_finding(idor_box):
    plan = CoveragePlan.build(idor_box.contexts)
    put = next(i for i in plan.queue_for("authorization") if i.label.startswith("PUT"))
    other = next(i for i in plan.items.values() if i.category == "input_validation")
    other.file, other.line = put.file, put.line                     # same place, different root-cause family
    resolve = {"state": "RESOLVE", "items": [
        {"id": put.id, "result": "issue", "why": "read the handler: no ownership comparison at all"},
        {"id": other.id, "result": "issue", "why": "read the same handler: the payload is not bounded either"}]}
    model = Scripted(investigator=[PLAN, act("get_symbol_source", symbol="update_order"), act("list_endpoints"), resolve,
                                   hypo(related=[put.id, other.id]), FINISH, FINISH, FINISH, FINISH],
                     verifier=[act("search_code", pattern="owner"), verdict()])
    inv = Investigator("authorization", router_for(model), idor_box, budget=Budget(require_answers=False, max_steps=30),
                       brief="b", cov=plan).run()
    assert inv.findings[0].related == [put.id]
    assert plan.items[other.id].needs_finding and plan.items[other.id].status == "unresolved"
    assert "different root cause" in plan.items[other.id].why and plan.items[put.id].finding == inv.findings[0].id


def test_a_judged_issue_with_no_finding_is_first_in_the_queue_and_blocks_finish(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    it = plan.open_for("error_handling")[-1]
    plan.resolve(it.id, result="issue", why="read the handler and the failure is swallowed", by="X", read_ok=True)
    assert plan.items[it.id].needs_finding and plan.pending_for("X") == [plan.items[it.id]]
    plan.reopen(it.id, "n")
    assert plan.open_for("error_handling")[0].id == it.id


def test_family_keeps_an_auth_finding_from_speaking_for_a_bounds_item(tmp_path):
    from repomap.sast.coverage import family_of
    assert family_of("authorization") == family_of("session_token") == "access"
    assert family_of("input_validation") == "input" and family_of("secrets") == "data"
    assert family_of("exception_handling") == "errors"


def test_the_verifier_may_correct_a_title_instead_of_rejecting_a_real_gap(idor_box):
    f = run_one(idor_box, [act("search_code", pattern="owner"),
                           verdict("CONFIRMED", 0.8, corrections={"title": "Update endpoint never compares owner to caller",
                                                                  "severity": "medium"})])
    assert f.title == "Update endpoint never compares owner to caller" and f.severity == "medium"


def test_tool_call_and_runtime_budgets_stop_an_investigator_separately_from_turns(lone, monkeypatch):
    plan = CoveragePlan.build(lone.contexts)
    model = Scripted(investigator=[PLAN] + [{"state": "INVESTIGATE", "calls": [{"tool": "repo_overview", "args": {}},
                                                                          {"tool": "list_files", "args": {}}]}] * 10 + [FINISH])
    inv = run_queue(lone, model, plan, max_steps=30, max_tool_calls=3)
    assert inv.limit_hit == "tool_calls" and inv.metrics.steps < 30
    import repomap.sast.agent as A
    ticks = iter(range(0, 10_000, 5))                                           # a fake clock: every reading is 5 s after the last
    with monkeypatch.context() as mp:
        mp.setattr(A.time, "time", lambda: next(ticks))
        inv2 = run_queue(lone, Scripted(investigator=[PLAN, FINISH]), plan, max_seconds=3)
    assert inv2.limit_hit == "time" and inv2.metrics.steps == 0


def test_ledger_rows_carry_phase_hypothesis_counts_and_evidence_reads(tmp_path):
    c = ctx_for(tmp_path, HANDLERS)
    plan = CoveragePlan.build({"svc": c})
    rows = lambda: next(r for r in plan.ledger() if r["category"] == "exception_handling")
    assert rows()["phase"] == "ENUMERATED" and rows()["evidence_queries"] == 0
    items = plan.open_for("error_handling")
    plan.resolve(items[0].id, result="safe", why="read it and the handler re-raises as a 400", by="a", read_ok=True)
    assert rows()["phase"] == "INVESTIGATING" and rows()["evidence_queries"] == 1
    from repomap.sast.schema import AgentFinding
    f = AgentFinding(title="t", verdict=CONFIRMED, related=[items[1].id]).finalize()
    plan.resolve(items[1].id, result="issue", why="read it and the failure is swallowed", by="a", read_ok=True)
    plan.link([items[1].id], f.id, CONFIRMED)
    for it in items[2:]:
        plan.resolve(it.id, result="safe", why="read it and the handler re-raises as a 400", by="a", read_ok=True)
    row = next(r for r in plan.ledger([f]) if r["category"] == "exception_handling")
    assert row["phase"] == "VERIFIED" and row["hypotheses_created"] == 1 and row["hypotheses_confirmed"] == 1


def test_finer_categories_are_enumerated_for_sql_rate_limits_logging_and_cors(tmp_path):
    files = {"a.py": ("import logging\nfrom fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n"
                      "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['*'])\nrequest_counts = {}\n\n\n"
                      "@app.post('/q')\ndef q(body: dict):\n    request_counts['x'] = 1\n    db.execute('select ' + body['a'])\n"
                      "    logging.info('password=%s', body['p'])\n")}
    cats = {s.category for s in S.build_surfaces(ctx_for(tmp_path, files))}
    assert {"cors_csrf", "rate_limits", "sql", "logging"} <= cats
    assert {"sql", "command_injection", "xss", "deserialization", "rate_limits", "logging", "cors_csrf"} <= set(S.CATEGORIES)
