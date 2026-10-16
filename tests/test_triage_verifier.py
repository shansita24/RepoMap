"""Phase E: the adversarial verifier."""
import json

import pytest

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.sast.providers import ProviderError, Reply, Usage
from repomap.sast.tools import ToolBox
from repomap.triage import verifier as V
from repomap.triage.config import ModelSpec, Thresholds
from repomap.triage.llm import StageClient
from repomap.triage.schema import Finding, FindingAnalysis
from repomap.triage.tools import TriageTools

FILES = {
    "app/routes.py": "from app import repo\n\n\ndef search(request):\n    term = request.args['q']\n    return repo.query(term)\n",
    "app/repo.py": ("import sqlite3\n\n\ndef query(term):\n    conn = sqlite3.connect('x.db')\n"
                    "    return conn.execute(\"SELECT * FROM t WHERE n = '%s'\" % term).fetchall()\n\n\n"
                    "def safe(term):\n    return conn.execute('SELECT * FROM t WHERE n = ?', (term,))\n"),
    "app/config.py": "API_KEY = 'sk-live-9fA2kQ7zLm4Xv8Rt1Bc6'\n",
}


@pytest.fixture(scope="module")
def ctx(tmp_path_factory):
    repo = tmp_path_factory.mktemp("ver")
    for rel, body in FILES.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return SecurityContext(repo, analyze_repo(repo, repo.parent / (repo.name + "-c"), security=True))


class Model:
    def __init__(self, replies, local=False, name="sol", fail=None):
        self.replies, self.local, self.name, self.model, self.calls, self.fail = list(replies), local, f"p:{name}", name, [], fail

    def chat(self, messages, *, max_tokens=1, temperature=0.0, timeout=1):
        self.calls.append(messages)
        if self.fail:
            raise self.fail
        out = self.replies.pop(0)
        return Reply(out if isinstance(out, str) else json.dumps(out), Usage(10, 5, 1), self.name, self.model)


def agent(model, th=None):
    return V.VerificationAgent(StageClient(ModelSpec("openai", model.model), model), th or Thresholds())


def case(ctx):
    f = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app/repo.py", 6, 6, "possible SQL injection",
                snippet="conn.execute(...)", function_name="query", metadata={"function_span": [4, 6]})
    a = FindingAnalysis(f.id, clef={"p_exploitable": 0.9, "p_needs_context": 0.2},
                        hypothesis={"verdict": "hypothesis", "vulnerability_type": "SQL injection", "root_cause": "string formatting",
                                    "attack_path": ["search", "query"], "confidence": 0.9},
                        evidence=[{"file": "app/repo.py", "start_line": 6, "end_line": 6, "quote": "conn.execute", "verified": True}])
    return f, a, TriageTools(ctx, ToolBox(ctx))


def tool(*calls):
    return {"action": "tool", "calls": [{"tool": t, "args": a} for t, a in calls]}


def verdict(status="confirmed", conf=0.9, evidence=True, counter=False, **kw):
    d = {"action": "verdict", "status": status, "confidence": conf, "reasoning": "checked the flow end to end",
         "evidence": [{"file": "app/repo.py", "start_line": 6, "end_line": 6, "quote": "conn.execute", "reason": "formats input into SQL"}] if evidence else [],
         "counter_evidence": [{"file": "app/repo.py", "start_line": 10, "end_line": 10, "quote": "(term,)", "reason": "parameterised"}] if counter else [],
         "missing_information": []}
    if status == "refuted":
        d["contradicts"] = "the cited code parameterises the query, so the user value never becomes SQL text"
        d["why_safe"] = "the value is bound as a parameter by the driver, so injection is not possible here"
    d.update(kw)
    return d


SEARCH = lambda: tool(("grep_repo", {"pattern": "execute"}), ("find_callers", {"symbol": "query"}))


def run(ctx, replies, **kw):
    f, a, tl = case(ctx)
    m = Model(replies, **kw)
    return agent(m).verify(f, a, ctx, tl), m


# ---------------------------------------------------------------------------

def test_a_verifier_that_searched_and_checked_its_evidence_confirms(ctx):
    r, m = run(ctx, [SEARCH(), verdict()])
    assert r.ok and r.status == "confirmed" and r.evidence and r.evidence[0]["verified"] and r.model == "sol"
    assert r.tool_calls == 2 and r.evidence_calls == 2 and r.downgraded == ""


def test_the_prompt_tells_the_verifier_to_attack_and_shows_it_the_claim_and_its_evidence(ctx):
    r, m = run(ctx, [SEARCH(), verdict()])
    system, first = m.calls[0][0]["content"], m.calls[0][1]["content"]
    for needle in ("DISPROVE", "Can this finding be disproven", "reachable", "Does authentication prevent", "sanitized",
                   "false positive", "attacker-controlled", "another guard", "test or example", "exaggerated", "category correct",
                   "SECURITY GAP", "EXPLOITABLE"):
        assert needle in system, needle
    assert "THE CLAIM TO ATTACK" in first and "string formatting" in first and "evidence_packet" in first and "<repo_data" in first
    # a compact packet, not the investigation: no function body is resent and no transcript exists to send
    assert "SURROUNDING CODE" not in first and "Tool-call budget" in first


def test_a_refutation_with_a_verifiable_guard_is_accepted(ctx):
    r, _ = run(ctx, [SEARCH(), verdict("refuted", evidence=False, counter=True)])
    assert r.status == "refuted" and r.ok and r.counter_evidence[0]["verified"] and r.downgraded == ""


def test_a_refutation_that_cites_nothing_checkable_becomes_inconclusive(ctx):
    bogus = verdict("refuted", evidence=False, counter=True)
    bogus["counter_evidence"][0]["quote"] = "sanitize_everything()"
    r, _ = run(ctx, [SEARCH(), bogus])
    assert r.status == "inconclusive" and r.downgraded_from == "refuted" and "do not exist or do not match the repository" in r.downgraded and r.missing_information


def test_a_confirmation_with_no_checkable_evidence_becomes_inconclusive(ctx):
    bogus = verdict(evidence=True)
    bogus["evidence"][0]["quote"] = "never_called_anywhere()"
    r, _ = run(ctx, [SEARCH(), bogus])
    assert r.status == "inconclusive" and r.downgraded and "evidence" in r.downgraded


def test_a_verdict_before_any_search_is_sent_back_and_then_refused(ctx):
    r, m = run(ctx, [verdict(), SEARCH(), verdict()])
    assert r.status == "confirmed" and "You have not used any tool" in json.dumps(m.calls[1])
    r2, _ = run(ctx, [verdict(), verdict()])
    assert not r2.ok and "without searching the repository" in r2.error and r2.status == "inconclusive"


def test_a_search_that_found_nothing_real_does_not_license_a_verdict(ctx):
    r, _ = run(ctx, [tool(("read_file", {"path": "missing.py"})), verdict(), verdict()])
    assert not r.ok and r.invalid_tool_args == 1 and r.evidence_calls == 0


def test_inconclusive_must_say_what_is_missing(ctx):
    vague = verdict("inconclusive", evidence=False)
    r, m = run(ctx, [SEARCH(), vague, verdict("inconclusive", evidence=False, missing_information=["is term attacker-controlled?"])])
    assert r.status == "inconclusive" and r.ok and r.missing_information == ["is term attacker-controlled?"]
    assert "needs" in json.dumps(m.calls[-1]) and "missing_information" in json.dumps(m.calls[-1])


def test_an_unavailable_verifier_never_confirms(ctx):
    r, _ = run(ctx, [], fail=ProviderError("HTTP 503", retryable=False))
    assert not r.ok and r.status == "inconclusive" and "503" in r.error
    f, a, tl = case(ctx)
    down = V.VerificationAgent(StageClient(ModelSpec("openai", "gpt-5.6-sol"), None))      # no credentials in the environment
    out = down.verify(f, a, ctx, tl)
    assert not out.ok and out.status == "inconclusive" and "could not be reached" in out.reasoning


def test_the_turn_limit_ends_the_verification_without_a_verdict(ctx):
    f, a, tl = case(ctx)
    mm = Model([SEARCH()] * 6)
    out = V.VerificationAgent(StageClient(ModelSpec("openai", "sol"), mm), Thresholds(max_verifier_turns=3, max_verifier_tool_calls=99)).verify(f, a, ctx, tl)
    assert not out.ok and "turn limit" in out.error and out.turns == 3
    assert "FINAL TURN" in json.dumps(mm.calls[-1])


def test_earlier_rounds_are_shown_to_the_verifier(ctx):
    f, a, tl = case(ctx)
    m = Model([SEARCH(), verdict()])
    agent(m).verify(f, a, ctx, tl, round_no=2, history=[{"round": 1, "status": "inconclusive", "missing_information": ["is term attacker-controlled?"]}])
    first = m.calls[0][1]["content"]
    assert "verification round 2" in first and "earlier_rounds" in first and "attacker-controlled" in first


def test_a_secret_never_reaches_the_hosted_verifier(ctx):
    f = Finding("gitleaks", "generic-api-key", "k", "secret", "high", "high", "app/config.py", 1, 1, "Possible secret",
                snippet="API_KEY = '[REDACTED_SECRET]'", metadata={"secret_shape": {"length": 28, "entropy": 4.1}})
    a = FindingAnalysis(f.id, hypothesis={"verdict": "hypothesis", "vulnerability_type": "hardcoded secret", "root_cause": "committed key",
                                          "attack_path": [], "confidence": 0.9}, evidence=[])
    v = verdict()
    v["evidence"] = [{"file": "app/config.py", "start_line": 1, "end_line": 1, "quote": "API_KEY", "reason": "x"}]
    m = Model([tool(("read_file", {"path": "app/config.py"})), v])
    out = agent(m).verify(f, a, ctx, TriageTools(ctx, ToolBox(ctx)))
    assert "9fA2kQ7zLm4Xv8Rt1Bc6" not in json.dumps(m.calls) and out.status == "confirmed"


# ---------------------------------------------------------------------------
# the compact evidence packet and the verifier's own budget
# ---------------------------------------------------------------------------

def test_the_packet_is_compact_ranked_and_capped(ctx):
    f, a, _ = case(ctx)
    a.evidence = [{"file": "app/repo.py", "start_line": n, "end_line": n, "quote": "q" * 500, "reason": "r" * 400, "verified": True} for n in range(1, 21)]
    a.counter_evidence = [{"file": "app/service.py", "start_line": 1, "end_line": 1, "quote": "guard", "reason": "x"}] * 6
    pk = V.evidence_packet(f, a, Thresholds(max_verification_evidence=5), 1, [])
    assert len(pk["evidence"]) == 5 and pk["evidence_omitted"] == 15 and len(pk["evidence"][0]["quote"]) <= 200
    assert len(pk["counter_evidence_the_investigator_found"]) == 3
    assert pk["finding"]["origin"] == "scanner" and pk["attack_path"] == ["search", "query"] and pk["hypothesis"] == "string formatting"
    assert len(json.dumps(pk)) < 3500


def test_the_verifier_never_receives_the_investigators_transcript_or_file_contents(ctx):
    f, a, _ = case(ctx)
    a.hypothesis = {**a.hypothesis, "plan": {"objective": "x", "steps": ["y"]}, "transcript": ["READ app/secret.py ... huge"]}
    pk = json.dumps(V.evidence_packet(f, a, Thresholds(), 1, []))
    assert "transcript" not in pk and "huge" not in pk and "plan" not in pk


def test_a_verifier_that_spends_its_tool_budget_without_deciding_ends_inconclusive_naming_what_is_missing(ctx):
    f, a, tl = case(ctx)
    greps = [{"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": p}}]} for p in ("a", "b", "c", "d", "e", "f")]
    mm = Model(greps)
    out = V.VerificationAgent(StageClient(ModelSpec("openai", "sol"), mm), Thresholds(max_verifier_tool_calls=2)).verify(f, a, ctx, tl)
    assert out.ok and out.status == "inconclusive" and out.missing_information and out.tool_calls == 2
    assert any("budget is spent" in json.dumps(c[-1]) for c in mm.calls)


def test_the_verifier_stops_at_its_token_budget_without_a_verdict(ctx):
    f, a, tl = case(ctx)
    out = V.VerificationAgent(StageClient(ModelSpec("openai", "sol"), Model([SEARCH(), verdict()])), Thresholds()).verify(f, a, ctx, tl, max_tokens=5)
    assert not out.ok and out.stopped == "budget_tokens" and out.model_calls == 1
