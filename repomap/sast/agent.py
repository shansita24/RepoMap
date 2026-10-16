"""The investigation loop and the independent verifier.

    OBSERVE -> PLAN -> INVESTIGATE <-> HYPOTHESIZE -> VERIFY -> CONFIRM / LIKELY / UNCERTAIN / REJECT
                           ^                                |
                           +---- verifier asks for more ----+

The investigator is an LLM that chooses tools; this module owns the *rules of the game*, not the security
judgement: a hypothesis needs prior investigation and concrete evidence; it is then handed to a separate
verifier conversation whose job is to disprove it; and a finding can only end CONFIRMED if its evidence
verifies against the repository on disk, the verifier searched for blocking controls, and the verifier's own
verdict was CONFIRMED. Hitting the step ceiling yields UNCERTAIN, never an invented conclusion.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .coverage import CoveragePlan, WorkItem, family_of
from .dedupe import same_vulnerability
from .prompts import (PERSONAS, QUEUE_PROTOCOL, QUESTIONS, VERIFIER_SYSTEM, DataBoundary, build_system, extract_json, tool_catalog_text)
from .providers import ModelRouter, ProviderChain, ProviderUnavailable, Reply
from .schema import (CONFIRMED, LIKELY, REJECTED, UNCERTAIN, VERDICTS, AgentFinding, normalise_severity, parse_evidence,
                     prune_evidence, verify_evidence, worse)
from .tools import ToolBox


@dataclass
class Budget:
    max_steps: int = 60                  # model turns per investigator (hard ceiling, configurable)
    verify_steps: int = 16               # model turns per verification (a verdict is forced on the last)
    max_tokens: int | None = None        # tokens in+out per investigator; None = unlimited
    max_reopen: int = 2                  # times the verifier may send an investigator back for one hypothesis
    min_tool_calls_before_hypothesis: int = 2
    history_keep: int = 16               # most recent messages kept verbatim; older tool output is stubbed
    reply_tokens: int = 2500
    max_hypotheses: int = 12
    require_answers: bool = True         # FINISH is refused until every analyst question has an ANSWER
    coverage_rounds: int = 2             # passes over a specialist's work queue (a later pass takes what is still open)
    queue_window: int = 12               # work items shown at a time
    wrap_up_steps: int = 3               # steps before the limit at which the analyst must conclude
    max_tool_calls: int | None = None    # tool calls per investigator (separate from turns: one turn may batch several)
    max_seconds: float | None = None     # wall-clock seconds per investigator


@dataclass
class Metrics:
    steps: int = 0
    tool_calls: int = 0
    verifications: int = 0
    malformed: int = 0
    duplicates: int = 0
    verify_steps: int = 0                # verifier turns, counted apart so verification never eats investigation budget
    tokens_in: int = 0
    tokens_out: int = 0


@dataclass
class Investigation:
    persona: str
    findings: list[AgentFinding] = field(default_factory=list)       # every verified hypothesis (any verdict)
    summary: str = ""
    limit_hit: str = ""                                              # "steps" | "tokens" | "provider" | ""
    metrics: Metrics = field(default_factory=Metrics)
    plan: list[str] = field(default_factory=list)
    answers: dict = field(default_factory=dict)         # question number -> {result, why}
    questions: list[str] = field(default_factory=list)
    transcript: list[dict] = field(default_factory=list)
    states: list[str] = field(default_factory=list)
    resolved: int = 0                                   # work items the analyst judged (any result)
    queue_size: int = 0


class SharedState:
    """What investigators share within one scan: findings already verified (so the same claim is not verified
    twice), notes for each other, and the set of locations already examined."""

    def __init__(self, judge=None):
        self._lock = threading.Lock()
        self.verified: list[AgentFinding] = []
        self.notes: list[str] = []
        self.judge = judge

    def similar(self, f: AgentFinding) -> AgentFinding | None:
        with self._lock:
            for g in self.verified:
                if same_vulnerability(f, g, None, threshold=0.7):
                    return g
        return None

    def add(self, f: AgentFinding) -> None:
        with self._lock:
            self.verified.append(f)

    def note(self, who: str, text: str) -> None:
        with self._lock:
            self.notes.append(f"[{who}] {text[:400]}")

    def recent_notes(self, n: int = 8) -> list[str]:
        with self._lock:
            return self.notes[-n:]


def _tool_calls(action: dict) -> list[tuple[str, dict]]:
    """The tool calls in one model turn: a single `tool`/`args`, or a `calls` list (at most four)."""
    if isinstance(action.get("calls"), list):
        out = [(str(c["tool"]), c["args"] if isinstance(c.get("args"), dict) else {})
               for c in action["calls"] if isinstance(c, dict) and c.get("tool")]
        return out[:4]
    if action.get("tool"):
        return [(str(action["tool"]), action["args"] if isinstance(action.get("args"), dict) else {})]
    return []


def _finding_from(h: dict, persona: str) -> AgentFinding | None:
    title = str(h.get("title") or "").strip()
    ev = parse_evidence(h.get("evidence"))
    if not title:
        return None
    path = h.get("attack_path") or []
    if isinstance(path, str):
        path = [path]
    f = AgentFinding(
        title=title[:200], category=str(h.get("category") or "").strip().lower()[:40],
        severity=normalise_severity(h.get("severity")), description=str(h.get("description") or "")[:2500],
        attack_path=[str(x)[:200] for x in path][:14], evidence=ev, security_invariant=str(h.get("security_invariant") or "")[:500],
        exploitability=str(h.get("exploitability") or "")[:800], impact=str(h.get("impact") or "")[:600],
        recommendation=str(h.get("recommendation") or "")[:800], attacker_controlled=str(h.get("attacker_controlled") or "")[:300],
        sources=[persona], related=[str(x)[:60] for x in (h.get("related") or []) if isinstance(x, (str, int))][:8]
        if isinstance(h.get("related"), list) else [])
    return f.finalize()


def _compact(messages: list[dict], keep: int) -> list[dict]:
    """Keep the system prompt, the opening brief and the last `keep` messages; stub older tool output (the
    full result is in the tool cache, and asking again is free)."""
    if len(messages) <= keep + 2:
        return messages
    head, mid, tail = messages[:2], messages[2:-keep], messages[-keep:]
    stubbed = []
    for m in mid:
        c = m["content"]
        if m["role"] == "user" and c.startswith("<repo_data") and len(c) > 400:
            c = c[:300] + " ... [older tool output elided; call the tool again if you need it — repeated calls are cached]"
        stubbed.append({"role": m["role"], "content": c})
    return head + stubbed + tail


class _Conversation:
    """A model conversation with token accounting and a malformed-reply repair loop."""

    def __init__(self, chain: ProviderChain, system: str, budget: Budget, metrics: Metrics, keep: int):
        self.chain = chain
        self.messages: list[dict] = [{"role": "system", "content": system}]
        self.budget = budget
        self.metrics = metrics
        self.keep = keep
        self.bad = 0

    def say(self, role: str, content: str) -> None:
        self.messages.append({"role": role, "content": content})

    def turn(self) -> tuple[dict | None, Reply]:
        reply = self.chain.chat(_compact(self.messages, self.keep), max_tokens=self.budget.reply_tokens, temperature=0.0)
        self.metrics.steps += 1
        self.metrics.tokens_in += reply.usage.tokens_in
        self.metrics.tokens_out += reply.usage.tokens_out
        action = extract_json(reply.text)
        if action is None:
            self.metrics.malformed += 1
            self.bad += 1
        else:
            self.bad = 0
        self.say("assistant", reply.text if action is None else json.dumps(action, ensure_ascii=False)[:6000])
        return action, reply


@dataclass
class VerifyResult:
    verdict: str = UNCERTAIN
    confidence: float = 0.3
    reason: str = ""
    controls: list[str] = field(default_factory=list)
    searched: list[str] = field(default_factory=list)
    corrections: dict = field(default_factory=dict)
    needs_more: bool = False
    what: str = ""
    tool_calls: int = 0
    steps: int = 0
    control_missing: bool | None = None
    exploit_conf: float | None = None
    assumptions: list[str] = field(default_factory=list)


def _evidence_brief(box: ToolBox, f: AgentFinding) -> str:
    ctx = box.ctx()
    blocks = []
    for e in f.evidence[:6]:
        verify_evidence(ctx.repo, e)
        if e.verified and e.start_line:
            blocks.append(f"{e.file}:{e.start_line}-{e.end_line or e.start_line}  ({e.reason[:120]})\n"
                          + ctx.source_block(e.file, max(e.start_line - 2, 1), (e.end_line or e.start_line) + 2, 40))
        else:
            blocks.append(f"{e.file}:{e.start_line}  EVIDENCE DID NOT VERIFY: {e.problem}")
    return "\n---\n".join(blocks)


class Verifier:
    def __init__(self, chain: ProviderChain, box: ToolBox, boundary: DataBoundary, budget: Budget):
        self.chain, self.box, self.boundary, self.budget = chain, box, boundary, budget

    def verify(self, f: AgentFinding, metrics: Metrics) -> VerifyResult:
        vm = Metrics()                                   # the verifier's own turn count and tokens
        try:
            return self._verify(f, vm, metrics)
        finally:
            metrics.verify_steps += vm.steps
            metrics.tokens_in += vm.tokens_in
            metrics.tokens_out += vm.tokens_out
            metrics.malformed += vm.malformed

    def _verify(self, f: AgentFinding, metrics: Metrics, outer: Metrics) -> VerifyResult:
        convo = _Conversation(self.chain, VERIFIER_SYSTEM + "\n" + tool_catalog_text(), self.budget, metrics,
                              self.budget.history_keep)
        claim = {k: v for k, v in f.as_dict().items()
                 if k in ("title", "category", "severity", "description", "attacker_controlled", "attack_path",
                          "security_invariant", "exploitability", "impact")}
        convo.say("user", "CLAIM TO VERIFY (from the investigator; may be wrong):\n" + json.dumps(claim, ensure_ascii=False)
                  + "\n\nCITED EVIDENCE as it exists in the repository right now:\n"
                  + self.boundary.wrap("cited_evidence", _evidence_brief(self.box, f))
                  + "\n\nTry to disprove it. Search for the controls that would make it false, then give your VERDICT.")
        res = VerifyResult()
        nudged = False
        total = self.budget.verify_steps
        for i in range(total):
            left = total - i
            if left == 2:
                convo.say("user", "Two turns left: unless one more search is essential, give your VERDICT next.")
            elif left == 1:
                convo.say("user", "FINAL TURN: reply with your VERDICT now: CONFIRMED, REJECTED or UNCERTAIN.")
            try:
                action, reply = convo.turn()
            except ProviderUnavailable as e:
                res.reason = f"verifier unavailable: {e}"
                return res
            res.steps += 1
            if action is None:
                if convo.bad >= 3:
                    res.reason = "verifier produced no parseable verdict"
                    return res
                convo.say("user", "Reply with ONE JSON object: a tool call or a VERDICT.")
                continue
            state = str(action.get("state", "")).upper()
            if (state == "VERDICT" or "verdict" in action) and res.tool_calls == 0 and not nudged and left > 1:
                nudged = True                     # a verdict without a search is not a verification
                convo.say("user", "You have not used any tool. The tools ARE available (see the catalog) and the "
                                  "search for a blocking control is required before a verdict. Search first.")
                continue
            if state == "VERDICT" or "verdict" in action:
                v = str(action.get("verdict", "")).upper()
                res.verdict = v if v in VERDICTS else UNCERTAIN
                try:
                    res.confidence = max(0.0, min(1.0, float(action.get("confidence", 0.5))))
                except (TypeError, ValueError):
                    res.confidence = 0.5
                res.reason = str(action.get("reason", ""))[:900]
                res.controls = [str(x)[:200] for x in (action.get("controls_found") or [])][:8]
                res.searched = [str(x)[:200] for x in (action.get("counter_evidence_searched") or [])][:8]
                res.corrections = action.get("corrections") if isinstance(action.get("corrections"), dict) else {}
                res.needs_more = bool(action.get("needs_more_investigation"))
                res.what = str(action.get("what_to_investigate", ""))[:400]
                cm = action.get("security_control_missing")
                res.control_missing = cm if isinstance(cm, bool) else None
                try:
                    res.exploit_conf = max(0.0, min(1.0, float(action["exploitability_confidence"])))
                except (KeyError, TypeError, ValueError):
                    res.exploit_conf = None
                res.assumptions = [str(x)[:200] for x in (action.get("deployment_assumptions") or [])
                                   if isinstance(x, (str, int))][:6]
                if res.tool_calls == 0:                 # a verdict nobody searched for is not a verification
                    res.verdict = UNCERTAIN
                    res.reason = "no evidence-producing tool call was made before the verdict; " + res.reason
                return res
            calls = _tool_calls(action)
            if calls:
                outs = []
                for name, args in calls:
                    res.tool_calls += 1
                    outer.tool_calls += 1
                    outs.append(self.boundary.wrap(name, self.box.call(name, args)))
                convo.say("user", "\n".join(outs) + f"\n(verifier turns left: {left - 1})")
            else:
                convo.say("user", "Use a tool or give a VERDICT.")
        res.reason = (res.reason or "") + " (verifier step limit reached)"
        res.verdict = UNCERTAIN
        return res


class Investigator:
    def __init__(self, persona: str, router: ModelRouter, box: ToolBox, *, budget: Budget | None = None,
                 shared: SharedState | None = None, boundary: DataBoundary | None = None, brief: str = "",
                 coverage_hint: str = "", cov: CoveragePlan | None = None):
        self.key = persona
        self.cov = cov
        self.shown: set[str] = set()
        self.persona = PERSONAS[persona]
        self.router = router
        self.box = box
        self.budget = budget or Budget()
        self.shared = shared or SharedState()
        self.boundary = boundary or DataBoundary()
        self.brief = brief
        self.coverage_hint = coverage_hint
        self.verifier = Verifier(router.reasoning, box, self.boundary, self.budget)

    # ---------------------------------------------------------------------------------------
    def _opening(self) -> str:
        notes = self.shared.recent_notes()
        return (f"You are the {self.persona['name']}.\nObjective: {self.persona['objective']}\n"
                f"Coverage areas for you: {', '.join(self.persona['focus'])}.\n{self.coverage_hint}\n\n"
                + tool_catalog_text()
                + "\n\nLEVEL-1 OVERVIEW of the repository (repo_overview):\n" + self.boundary.wrap("repo_overview", self.brief)
                + ("\n\nNotes from other investigators:\n" + "\n".join(notes) if notes else "")
                + self._queue_text(first=True)
                + self._questions_text()
                + "\n\nBegin with a PLAN.")

    def _open_items(self) -> list[WorkItem]:
        return self.cov.open_for(self.key) if self.cov is not None else []

    def _queue_text(self, first: bool = False) -> str:
        """The next few unjudged work items (highest priority first)."""
        if self.cov is None:
            return ""
        todo = [i for i in self._open_items() if i.id not in self.shown or i.needs_finding]
        if not todo:
            return ""
        batch = todo[: self.budget.queue_window]
        self.shown.update(i.id for i in batch)
        total = len(self._open_items())
        head = (f"\n\nWORK QUEUE ({total} open item(s) for you; native candidates are leads to confirm or dismiss, the rest "
                "are surfaces to judge). Open the code of each, then RESOLVE it:\n" if first
                else f"\nNext items ({total} open):\n")
        return head + self.boundary.wrap("work_queue", "\n".join(i.line_text() for i in batch))

    def _resolve(self, action: dict, inv: Investigation) -> str:
        rows = action.get("items") if isinstance(action.get("items"), list) else ([action] if action.get("id") else [])
        if self.cov is None or not rows:
            return 'RESOLVE needs {"items": [{"id", "result", "why"}]} and a work queue.'
        said, bad = [], []
        for r in rows[:12]:
            if not isinstance(r, dict):
                continue
            iid = str(r.get("id", "")).strip()
            it = self.cov.items.get(iid)
            result = str(r.get("result", "")).lower().strip()
            if it is None:
                bad.append(f"{iid}: not a work item")
                continue
            ctx = self.box.ctx(it.service)
            if it.kind == "candidate" and result == "safe":
                ev = [verify_evidence(ctx.repo, e) for e in parse_evidence(r.get("evidence"))]
                if not any(e.verified for e in ev):
                    bad.append(f"{iid}: dismissing a rule-engine lead needs evidence of the control that blocks it "
                               "(file, start_line, end_line, quote) that exists in the repository")
                    continue
            err = self.cov.resolve(iid, result=result, why=str(r.get("why", "")), by=self.persona["name"],
                                   read_ok=ctx.has_read(it.file, it.line))
            if err:
                bad.append(f"{iid}: {err}")
            else:
                inv.resolved += 1
                said.append(f"{iid}={result}")
        msg = (f"Recorded {', '.join(said)}. " if said else "") + ("NOT recorded: " + " | ".join(bad) + ". " if bad else "")
        if any(x.endswith("=issue") for x in said):
            msg += "For each 'issue', HYPOTHESIZE it with exact evidence and list the item id in related. "
        return msg + self._queue_text()

    def _link(self, f: AgentFinding) -> list[str]:
        """Tie the finding to the work items its evidence actually covers; return the ids it named but does not cover."""
        if self.cov is None:
            return []
        named = [i for i in f.related if i in self.cov.items]
        located = [i for i in named if self.cov.covers(self.cov.items[i], f.evidence)]
        main = self.cov.main_family(f, located)
        known = [i for i in located if not main or family_of(self.cov.items[i].category) in (main, "")]
        for i in named:
            if i not in known and self.cov.items[i].result == "issue":
                self.cov.reopen(i, "named in a finding about a different root cause: needs its own finding")
        f.related = known
        f.family = main or next(iter(self.cov.families_of(f)), "")
        f.origin = "candidate" if any(self.cov.items[i].kind == "candidate" for i in known) else "discovered"
        self.cov.link(known, f.id, f.verdict)
        return [i for i in named if i not in known]

    def _questions(self) -> list[str]:
        return QUESTIONS.get(self.key, []) if self.budget.require_answers else []

    def _questions_text(self) -> str:
        qs = self._questions()
        if not qs:
            return ""
        return ("\n\nQUESTIONS you must answer for your area (ANSWER each by number; FINISH is refused until all are "
                "answered):\n" + "\n".join(f"{i + 1}. {q}" for i, q in enumerate(qs)))

    def _finalize(self, f: AgentFinding, v: VerifyResult) -> AgentFinding:
        c = v.corrections or {}
        if isinstance(c.get("title"), str) and 8 < len(c["title"]) < 200:
            f.title = c["title"].strip()
        if c.get("severity"):
            f.severity = normalise_severity(c["severity"])
        if isinstance(c.get("attack_path"), list) and c["attack_path"]:
            f.attack_path = [str(x)[:200] for x in c["attack_path"]][:14]
        if isinstance(c.get("description"), str) and len(c["description"]) > 40:
            f.description = c["description"][:2500]
        verdict = v.verdict
        why = v.reason
        if verdict == CONFIRMED and not (v.tool_calls >= 1 and v.searched):
            verdict, why = LIKELY, "no counterexample search was recorded; " + why
        kept, dropped = prune_evidence(self.box.ctx().repo, f)
        if dropped:
            f.evidence = kept                      # a claim stands on the evidence that checks out
            why = (why + f" [{len(dropped)} cited evidence item(s) could not be verified against the repository and "
                         "were removed: " + "; ".join(f"{e.file}:{e.start_line} {e.problem}" for e in dropped[:3]) + "]")
        if not kept and verdict in (CONFIRMED, LIKELY):
            verdict = UNCERTAIN
            why = "no cited evidence verified against the repository; " + why
        if verdict == REJECTED and v.control_missing is True and not v.controls and kept:
            # the verifier says the control is absent yet rejects: it judged exploitability, not the gap. The gap is
            # the finding; exploitability is a severity and an assumption, reported separately.
            verdict, why = LIKELY, ("verifier found the control missing but rejected on exploitability; reported as a "
                                    "security gap with the exploitability caveat. " + why)
            if f.severity in ("critical", "high"):
                f.severity = "medium"
        f.security_control_missing = v.control_missing
        f.exploitability_confidence = v.exploit_conf
        f.deployment_assumptions = v.assumptions
        f.verdict = verdict
        cap = {CONFIRMED: 0.99, LIKELY: 0.75, UNCERTAIN: 0.5, REJECTED: 0.2}[verdict]
        f.confidence = round(min(max(v.confidence, 0.05), cap), 2)
        f.verification = (f"{verdict} by independent verifier ({v.tool_calls} tool calls). " + why
                          + (" Controls considered: " + "; ".join(v.controls) if v.controls else "")
                          + (" Searched: " + "; ".join(v.searched) if v.searched else ""))[:1400]
        f.steps = v.steps
        return f

    def run(self) -> Investigation:
        inv = Investigation(self.persona["name"])
        m = inv.metrics
        for c in self.box.contexts.values():
            c.reads().clear()                 # this thread's read log belongs to this investigator only
        inv.queue_size = len(self._open_items())
        wrapped = False
        started = time.time()
        convo = _Conversation(self.router.reasoning, build_system(QUEUE_PROTOCOL if self.cov is not None else ""), self.budget, m,
                              self.budget.history_keep)
        convo.say("user", self._opening())
        inv.questions = self._questions()
        finish_refusals = 0
        inv.states.append("OBSERVE")
        tool_calls = 0
        pending: dict[str, tuple[AgentFinding, VerifyResult, int]] = {}
        hypotheses = 0
        while True:
            if m.steps >= self.budget.max_steps:
                inv.limit_hit = "steps"
                break
            if self.budget.max_tokens and m.tokens_in + m.tokens_out >= self.budget.max_tokens:
                inv.limit_hit = "tokens"
                break
            if self.budget.max_tool_calls and m.tool_calls >= self.budget.max_tool_calls:
                inv.limit_hit = "tool_calls"
                break
            if self.budget.max_seconds and time.time() - started >= self.budget.max_seconds:
                inv.limit_hit = "time"
                break
            if not wrapped and m.steps >= self.budget.max_steps - self.budget.wrap_up_steps:
                wrapped = True                # forced finalization: conclude with what the evidence supports
                convo.say("user", "BUDGET NEARLY EXHAUSTED. Stop exploring. HYPOTHESIZE every issue you have real evidence "
                                  "for now, RESOLVE what you have read, then FINISH. Unread items stay open and are "
                                  "reported as not covered.")
            try:
                action, reply = convo.turn()
            except ProviderUnavailable as e:
                inv.limit_hit = "provider"
                inv.summary = f"stopped: {e}"
                break
            inv.transcript.append({"step": m.steps, "reply": reply.text[:1500]})
            if action is None:
                if convo.bad >= 4:
                    inv.limit_hit = "malformed"
                    break
                convo.say("user", "Your reply was not a single JSON object. Resend ONLY the JSON action "
                                  "(PLAN / INVESTIGATE / HYPOTHESIZE / NOTE / FINISH).")
                continue
            state = str(action.get("state", "")).upper() or ("INVESTIGATE" if action.get("tool") else "")
            inv.states.append(state)
            if state == "PLAN":
                inv.plan = [str(x)[:200] for x in (action.get("plan") or [])][:12]
                convo.say("user", "Plan recorded. Start investigating with tools.")
            elif state == "INVESTIGATE" and _tool_calls(action):
                results = []
                for name, args in _tool_calls(action):             # up to 4 independent calls in one turn
                    tool_calls += 1
                    m.tool_calls += 1
                    results.append(self.boundary.wrap(name, self.box.call(name, args)))
                left = self.budget.max_steps - m.steps
                convo.say("user", "\n".join(results) + f"\n(steps left: {left})")
            elif state == "NOTE":
                self.shared.note(self.persona["name"], str(action.get("note", "")))
                convo.say("user", "Noted.")
            elif state == "RESOLVE":
                convo.say("user", self._resolve(action, inv))
            elif state == "ANSWER":
                convo.say("user", self._answer(action, inv))
            elif state == "HYPOTHESIZE":
                message, counted = self._hypothesize(action, inv, tool_calls, pending)
                hypotheses += 1 if counted else 0
                convo.say("user", message)
                if hypotheses >= self.budget.max_hypotheses:
                    inv.summary = "hypothesis cap reached"
                    break
            elif state == "FINISH":
                open_q = [i + 1 for i in range(len(inv.questions)) if i + 1 not in inv.answers]
                risky = [i for i in self._open_items() if i.priority >= 3 and not i.result]
                risky += self.cov.pending_for(self.persona["name"]) if self.cov is not None else []
                if (open_q or risky) and finish_refusals < 3 and m.steps < self.budget.max_steps - self.budget.wrap_up_steps:
                    finish_refusals += 1
                    why = []
                    if open_q:
                        why.append(f"questions {open_q} have no ANSWER (investigate them, or answer 'unknown' with the reason)")
                    if risky:
                        why.append(f"{len(risky)} work item(s) still need attention (unjudged, or judged an issue with no "
                                   "finding filed: HYPOTHESIZE each distinct root cause separately), e.g. "
                                   + "; ".join(i.id for i in risky[:6]))
                    convo.say("user", "Not yet: " + " and ".join(why) + ". Then FINISH." + self._queue_text())
                    continue
                inv.summary = str(action.get("summary", ""))[:1200]
                break
            else:
                convo.say("user", f"Unknown state {state!r}. Use PLAN, INVESTIGATE (with a tool), HYPOTHESIZE, NOTE or FINISH.")
        # anything still awaiting a decision, or cut off by a limit, is reported honestly
        for title, (f, v, _n) in list(pending.items()):
            inv.findings.append(self._finalize(f, v))
            self.shared.add(inv.findings[-1])
            self._link(inv.findings[-1])
        if inv.limit_hit in ("steps", "tokens", "tool_calls", "time", "malformed", "provider") and not inv.summary:
            inv.summary = f"stopped at the {inv.limit_hit} limit; open questions are reported as UNCERTAIN, not guessed"
        return inv

    def _answer(self, action: dict, inv: Investigation) -> str:
        try:
            n = int(action.get("question"))
        except (TypeError, ValueError):
            return "ANSWER needs a question number."
        if not 1 <= n <= len(inv.questions):
            return f"There is no question {n}; yours are 1..{len(inv.questions)}."
        result = str(action.get("result", "")).lower()
        if result not in ("issue", "no_issue", "unknown"):
            return "result must be issue, no_issue or unknown."
        why = str(action.get("why", "")).strip()
        if result != "unknown" and len(why) < 15:
            return "Give the evidence for your answer (what you read and what it showed)."
        inv.answers[n] = {"result": result, "why": why[:500]}
        left = [i + 1 for i in range(len(inv.questions)) if i + 1 not in inv.answers]
        nxt = "An 'issue' answer needs a HYPOTHESIZE with exact evidence. " if result == "issue" else ""
        return f"Recorded answer {n} ({result}). {nxt}Unanswered: {left or 'none'}."

    def _hypothesize(self, action, inv, tool_calls, pending) -> tuple[str, bool]:
        """(message back to the investigator, whether a hypothesis was actually evaluated)."""
        h = action.get("hypothesis") if isinstance(action.get("hypothesis"), dict) else action
        f = _finding_from(h, self.persona["name"])
        if f is None:
            return "A hypothesis needs a title and evidence. Investigate further, then try again.", False
        if tool_calls < self.budget.min_tool_calls_before_hypothesis:
            return "Investigate before hypothesizing: read the relevant code with the tools first.", False
        if not f.evidence:
            return ("A hypothesis needs concrete evidence (file, start_line, end_line, quote). Add it or keep "
                    "investigating."), False
        key = f.title.lower()
        dup = self.shared.similar(f)
        if dup is not None and key not in pending:
            inv.metrics.duplicates += 1
            dup.sources = sorted(set(dup.sources) | {self.persona["name"]})
            return (f"Already reported and verified by another investigator as {dup.title!r} ({dup.verdict}). "
                    "Continue with a different question."), False
        inv.states.append("VERIFY")
        inv.metrics.verifications += 1
        prior = pending.pop(key, None)
        reopened = prior[2] if prior else 0
        v = self.verifier.verify(f, inv.metrics)
        if v.needs_more and reopened < self.budget.max_reopen and inv.metrics.steps < self.budget.max_steps - 2:
            pending[key] = (f, v, reopened + 1)
            inv.states.append("INVESTIGATE")
            return (f"VERIFIER could not confirm yet ({v.verdict}): {v.reason}\nInvestigate: {v.what}\n"
                    "Then HYPOTHESIZE again with the updated evidence (same title) or drop it."), False
        out = self._finalize(f, v)
        inv.findings.append(out)
        self.shared.add(out)
        uncovered = self._link(out)
        inv.states.append(out.verdict)
        extra = (f" NOT covered by this finding (different location or a different root cause): {', '.join(uncovered[:8])}. "
                 "If you judged them issues, each needs its own HYPOTHESIZE with its own evidence." if uncovered else "")
        return (f"VERIFIED: {out.verdict} (confidence {out.confidence}). {v.reason[:300]}{extra} "
                "Continue with another question, or FINISH if your coverage is complete."), True
