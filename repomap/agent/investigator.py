"""The single-agent investigation loop.

    Observe → Plan → Retrieve → Hypothesize → Investigate → Collect evidence
            → Validate → Update confidence → Continue / stop

Deterministic by default. An optional :class:`~repomap.agent.llm.LLM` re-ranks
candidate lists and writes the closing summary — for every hypothesis
generated from a deterministic rule, it can neither add a fact nor change a
validation result.

When a real LLM *is* configured, one additional step (`_hypothesise_ai_lead`)
lets it propose leads the deterministic rules missed. Every such lead is:
(a) labelled `kind="ai-lead"` in its own statement text, so it is never
mistaken for a deterministic finding wherever it's rendered; (b) required to
cite a real `file:line`, re-verified on disk by the same
`validator.check_location` every other kind uses; and (c) capped at status
`open` — an AI lead is *never* `confirmed`. The LLM may propose that
something is worth a human look; it can never assert that something is true.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict
from pathlib import Path

from .. import RULES_VERSION, TAINT_VERSION
from ..confidence import score
from ..model import make_id
from ..query import Query
from ..store import Store
from . import adversary, planner, validator
from .hypotheses import Hypothesis
from .llm import LLM, NullLLM, get_llm
from .tools import dispatch

# -- business-logic guard-pattern heuristics ---------------------------
# Deliberately narrow, specific keyword lists — the goal is a small number
# of high-signal leads, not maximum recall. See docs/limitations.md.
_ID_PARAM_IN_PATH = validator.ID_PARAM_IN_PATH
_MUTATION_TERMS = re.compile(
    r"\b(price|amount|balance|discount|coupon|quantity|credit|refund|redeem)\b", re.I)
_IDEMPOTENCY_GUARD = re.compile(
    r"already_(applied|used|redeemed)|is_used|is_redeemed|processing|idempotenc|"
    r"select_for_update|\batomic\b|\block\b|redeemed_at|used_at", re.I)
_RECOVERY_SHAPE = re.compile(
    r"reset.?password|change.?password|verify.?email|confirm.?email|"
    r"recover.?account|change.?email", re.I)
_VERIFICATION_GUARD = re.compile(
    r"verified|confirmed|\botp\b|\bmfa\b|two.?factor|email_confirmed|"
    r"is_verified|token.{0,20}valid", re.I)


class Investigation:
    def __init__(self, repo: Path, cache_dir: Path, objective: str,
                 *, budget: int = 40, llm: str | None = None,
                 token_budget: int | None = None):
        self.repo = Path(repo).resolve()
        self.cache_dir = Path(cache_dir)
        self.objective = objective
        self.budget = budget
        self._llm_spec_raw = llm
        self._token_budget = token_budget
        self.llm: LLM = NullLLM()   # real provider wired up in run(), once a
                                     # Store exists for the response cache
        self.llm_spec = llm or "null"
        self.id = make_id("inv", str(self.repo), objective, str(time.time()))
        self.actions: list[dict] = []
        self.hypotheses: list[Hypothesis] = []
        self._q: Query | None = None
        self._budget_left = budget

    # -- audit-trail helper -------------------------------------
    def _act(self, tool: str, args: dict, result) -> object:
        self._budget_left -= 1
        summary = _summ(result)
        self.actions.append({"ord": len(self.actions), "tool": tool, "args": args,
                             "result_summary": summary, "ts": time.time()})
        return result

    def _call(self, tool: str, **kw):
        return self._act(tool, kw, dispatch(self._q, tool, **kw))

    # -- main ----------------------------------------------------
    def run(self) -> dict:
        start = time.time()
        self._q = Query(self.cache_dir, self.repo)
        store, rid = self._q.store, self._q.rid
        self.llm = get_llm(
            self._llm_spec_raw, token_budget=self._token_budget,
            cache=(store.get_llm_cache, lambda k, v: store.put_llm_cache(rid, k, v)))
        steps = planner.plan(self.objective)
        family = steps[0]["family"]
        try:
            ctx: dict = {}
            for st in steps:
                if self._budget_left <= 0:
                    self.actions.append({"ord": len(self.actions), "tool": "_stop",
                                         "args": {}, "result_summary": "budget exhausted",
                                         "ts": time.time()})
                    break
                action = st["action"]
                if action.startswith("_"):
                    getattr(self, action)(ctx)
                else:
                    ctx[action] = self._call(action, **_default_args(action, family))
            if self._budget_left > 0 and getattr(self.llm, "name", "null") != "null":
                self._hypothesise_ai_lead(ctx)
            for h in self.hypotheses:
                adversary.challenge(self._q, self.llm, h)
            summary = self.llm.summarise(
                self.objective,
                [e for h in self.hypotheses for e in h.evidence][:50])
        finally:
            self._q.close()

        dur = round(time.time() - start, 3)
        record = {
            "id": self.id, "repo": str(self.repo), "objective": self.objective,
            "family": family, "budget": self.budget, "budget_used": self.budget - self._budget_left,
            "llm": self.llm_spec, "token_usage": getattr(self.llm, "total_tokens", 0),
            "duration_sec": dur,
            "plan": steps,
            "actions": self.actions,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "findings": [h.to_dict() for h in self.hypotheses if h.status == "confirmed"],
            "summary": summary,
            "counts": {
                "hypotheses": len(self.hypotheses),
                "confirmed": sum(h.status == "confirmed" for h in self.hypotheses),
                "rejected": sum(h.status == "rejected" for h in self.hypotheses),
                "insufficient": sum(h.status == "insufficient" for h in self.hypotheses),
                "open": sum(h.status == "open" for h in self.hypotheses),
            },
            "versions": {"taint": TAINT_VERSION, "rules": RULES_VERSION},
        }
        self._persist(record)
        return record

    # -- hypothesis generators --------------------------------
    def _hypothesise_idor(self, ctx):
        eps = ctx.get("get_endpoints") or []
        idx = self.llm.rank(self.objective, eps, len(eps))
        for i in idx:
            e = eps[i]
            if not _id_param(e["path"]):
                continue
            key = f"{e['method']} {e['path']}"
            self.hypotheses.append(Hypothesis(
                statement=f"{key} may allow access to another user's resource "
                          f"(missing function-level authorization / IDOR).",
                target=key, kind="missing-authorization").finalize())

    def _hypothesise_flows(self, ctx):
        flows = (ctx.get("find_source_sink_paths")
                 or self._call("find_source_sink_paths"))
        for f in flows:
            sink = f["sink_category"]
            self.hypotheses.append(Hypothesis(
                statement=f"{f['source_category']} reaches {sink} without sanitisation "
                          f"({f['file']}:{f['line']}).",
                target=f"{f['file']}:{f['line']}", kind=_rule_for(sink),
                evidence=[f"flow:{f['id']}"]).finalize())

    def _hypothesise_llm_attack_chain(self, ctx):
        """Correlate findings a traditional (or single-rule) SAST reports
        separately into one end-to-end attack-chain hypothesis: excessive
        agent privilege (an LLM-agent tool with no identity check) chained
        into whatever injection sink that tool's data-access layer reaches.

        The correlation is repo-level co-occurrence, not a proven call-graph
        path — RepoMap's static call resolution has no local-variable type
        inference (`db = TransactionDb(); db.method()` is an unresolved
        qualified call), so that link genuinely isn't provable today. This is
        stated plainly in the hypothesis's reasoning rather than overclaimed;
        the LLM narrative step (when a real provider is configured) is what
        reasons qualitatively about *why* the pieces likely connect, from the
        facts handed to it — it can narrate, it cannot promote a guess to proof.
        """
        findings = ctx.get("get_findings") or self._call("get_findings", include_suppressed=False)
        agency = [f for f in findings if f["rule_id"] == "llm-excessive-agency"]
        injection = [f for f in findings if f["rule_id"] in
                    ("sqli", "command-injection", "code-injection",
                     "insecure-deserialization", "ssrf", "path-traversal")]
        surface = [f for f in findings if f["rule_id"] == "llm-prompt-injection-surface"]
        if not agency or not injection:
            return
        for a in agency:
            for i in injection:
                statement = (
                    f"An attacker who can influence this agent's reasoning (direct prompt "
                    f"injection, or a hijacked ReAct Thought/Action/Observation) can supply an "
                    f"arbitrary value for the unchecked tool argument at {a['file']}:{a['line']} "
                    f"({a.get('endpoint', 'agent tool')}), which the application's data-access "
                    f"layer passes into an unparameterised {i['rule_id']} sink at "
                    f"{i['file']}:{i['line']} — chaining excessive agent privilege into "
                    f"{i['rule_id']}."
                    + (f" The agent executor itself has no protection against injected "
                       f"Thought/Action/Observation content ({surface[0]['file']}:"
                       f"{surface[0]['line']})." if surface else ""))
                ev = [f"finding:{a['id']}", f"finding:{i['id']}"]
                if surface:
                    ev.append(f"finding:{surface[0]['id']}")
                if getattr(self.llm, "name", "null") != "null":
                    facts = [
                        f"excessive-agency finding: {a['message']} ({a['file']}:{a['line']})",
                        f"injection finding: {i['message']} ({i['file']}:{i['line']})",
                    ]
                    if surface:
                        facts.append(f"prompt-injection-surface finding: {surface[0]['message']} "
                                     f"({surface[0]['file']}:{surface[0]['line']})")
                    narrated = self.llm.summarise(
                        "Narrate this as a numbered, step-by-step attacker attack chain from "
                        "user input to impact. Use ONLY the facts below — do not invent files, "
                        "lines, parameters, or data not listed.", facts)
                    if narrated and narrated.strip():
                        statement = narrated.strip()
                self.hypotheses.append(Hypothesis(
                    statement=statement, target=f"{i['file']}:{i['line']}",
                    kind="llm-attack-chain", evidence=ev).finalize())

    def _hypothesise_secrets(self, ctx):
        for s in ctx.get("get_secrets") or []:
            self.hypotheses.append(Hypothesis(
                statement=f"Hardcoded {s['kind']} committed at {s['file']}:{s['line']}.",
                target=f"{s['file']}:{s['line']}", kind="hardcoded-secret").finalize())

    def _hypothesise_findings(self, ctx):
        for f in ctx.get("get_findings") or []:
            self.hypotheses.append(Hypothesis(
                statement=f"{f['title']} at {f['file']}:{f['line']} ({f['cwe']}).",
                target=f"{f['file']}:{f['line']}", kind=f["rule_id"],
                finding_id=f["id"]).finalize())

    def _hypothesise_business_logic(self, ctx):
        """Assemble the Auth -> Endpoint -> Function -> DB/External flow per
        endpoint as a structured lead for review. There is no deterministic
        ground truth for "is this business logic correct" — RepoMap has no
        model of what your rules should be — so `_validate` caps these at
        `open`, never `confirmed`/`rejected`: they name the flow shape and
        the concrete gap a reviewer should check, nothing stronger.

        Beyond the "no authz at all" case, three sharper heuristics run when
        *some* authorization is already present (so `missing-authorization`
        doesn't fire): a resource-id path parameter with no ownership-check
        specifically (IDOR via parameter substitution), a sensitive-value
        mutation with no idempotency-shaped guard nearby (replay/double-
        apply), and a password/email-recovery-shaped endpoint with no
        verification-state guard nearby (a skipped workflow-step check).
        Each is a text-pattern lead, not a proof — see docs/limitations.md.
        """
        for e in ctx.get("get_endpoints") or self._call("get_endpoints"):
            handler = e["handler"]
            key = f"{e['method']} {e['path']}"
            no_authz, authz_why = validator.check_no_authz(self._q, key, handler)
            reaches_db, db_why = validator.check_reaches_resource(self._q, handler)
            reaches_ext, ext_why = validator.check_reaches_external(self._q, handler)
            if not (reaches_db or reaches_ext):
                continue    # no state-changing/external effect -> nothing to flag here

            if no_authz:
                gaps = ["no authorization/ownership check detected before this effect"]
            else:
                gaps = self._business_logic_guard_gaps(e, handler, key, reaches_db)
                if not gaps:
                    gaps = ["state-transition ordering, idempotency/replay, and whether "
                            "this effect can be triggered out of the intended sequence"]
            statement = (f"{key} -> {handler}"
                        + (f" -> {db_why}" if reaches_db else "")
                        + (f" -> {ext_why}" if reaches_ext else "")
                        + ". Review for: " + "; ".join(gaps) + ".")
            evidence = [f"{e['file']}:{e['line']} — {key} -> {handler}", f"authz: {authz_why}"]
            if reaches_db:
                evidence.append(f"db: {db_why}")
            if reaches_ext:
                evidence.append(f"external: {ext_why}")
            self.hypotheses.append(Hypothesis(
                statement=statement, target=key, kind="business-flow",
                evidence=evidence).finalize())

    def _business_logic_guard_gaps(self, e, handler, key, reaches_db) -> list[str]:
        """The three sharper checks, only reachable when some authorization
        already exists (see `_hypothesise_business_logic`). Trigger and guard
        are both text-pattern matches against the handler's own source (a
        `DbOperation`'s `evidence` is just its call expression, e.g.
        `cur.execute` — never the query text — so a sensitive-value mutation
        can't be recognised from that field; the handler body is the only
        place a term like "discount" or "coupon" is actually visible)."""
        gaps = []
        if reaches_db and _ID_PARAM_IN_PATH.search(e["path"]):
            owned, _ = validator.check_ownership_verified(self._q, handler)
            if not owned:
                gaps.append(
                    "authorization present, but no evidence the resource id is checked "
                    "against the caller's own identity — possible IDOR via parameter "
                    "substitution")

        sym = self._q.get_symbol(handler)
        if not sym or not sym.get("end_line"):
            return gaps

        if reaches_db:
            mutates, _ = validator.check_guard_nearby(
                self._q, sym["file"], sym["line"], sym["end_line"], _MUTATION_TERMS)
            if mutates:
                guarded, _ = validator.check_guard_nearby(
                    self._q, sym["file"], sym["line"], sym["end_line"], _IDEMPOTENCY_GUARD)
                if not guarded:
                    gaps.append(
                        "mutates a sensitive value (price/discount/coupon-shaped) with no "
                        "visible replay/idempotency guard nearby")

        if _RECOVERY_SHAPE.search(key):
            guarded, _ = validator.check_guard_nearby(
                self._q, sym["file"], sym["line"], sym["end_line"], _VERIFICATION_GUARD)
            if not guarded:
                gaps.append(
                    "account-recovery-shaped endpoint with no visible verification-state "
                    "check — review whether an earlier step's precondition is actually "
                    "re-checked here")
        return gaps

    def _hypothesise_ai_lead(self, ctx):
        """Ask the configured LLM to propose leads the deterministic rules
        might have missed, from the evidence already gathered this run. Each
        proposed lead must cite a real `file:line`; `_validate` re-verifies
        it on disk exactly like every other kind and caps status at `open`
        — never `confirmed`. No-op (and no LLM call) when nothing has been
        gathered yet, so an empty/early-budget-exhausted run costs nothing."""
        findings = ctx.get("get_findings") or []
        endpoints = ctx.get("get_endpoints") or []
        if not (findings or endpoints):
            return
        evidence = {
            "deterministic_findings": [
                {"rule_id": f["rule_id"], "file": f["file"], "line": f["line"],
                 "message": f["message"]} for f in findings[:30]],
            "endpoints": [
                {"method": e["method"], "path": e["path"], "handler": e["handler"],
                 "file": e["file"], "line": e["line"]} for e in endpoints[:30]],
        }
        user = (f"Objective: {self.objective}\n\nEvidence already gathered by the "
               f"deterministic engine:\n{json.dumps(evidence, default=str)[:4000]}\n\n"
               f"Propose additional leads (or an empty array if nothing stands out).")
        out = self.llm.converse(_AI_LEAD_SYSTEM, user)
        for lead in _parse_json_array(out)[:5]:
            if not isinstance(lead, dict):
                continue
            file, line = lead.get("file"), lead.get("line")
            if not (isinstance(file, str) and isinstance(line, int)):
                continue
            h = Hypothesis(
                statement=f"[AI lead, unverified — proposed by {self.llm_spec}, not a "
                         f"deterministic rule] {str(lead.get('statement', ''))[:500]}",
                target=f"{file}:{line}", kind="ai-lead").finalize()
            # this step runs after the plan's own `_validate` step already
            # completed, so this hypothesis would never otherwise be
            # validated — check it in place, right now, rather than trust
            # the dataclass's default `open` status.
            self._finalize_ai_lead(h)
            self.hypotheses.append(h)

    def _finalize_ai_lead(self, h: Hypothesis) -> None:
        """The only check that matters for an `ai-lead`: does the location it
        cited actually exist on disk? If not, it hallucinated a file/line and
        the lead is rejected outright, not just downgraded. If it does exist,
        the lead reaches `open` — never `confirmed`, there is no rule that
        proves an AI-proposed claim true."""
        path, _, ln = h.target.rpartition(":")
        if not (ln.isdigit() and validator.check_location(self._q, path, int(ln))):
            h.status, h.rejected_reason = "rejected", "cited location not found on disk"
            return
        h.status = "open"
        h.confidence = 0.2

    # -- evidence + validation -------------------------------
    def _gather_evidence(self, ctx):
        findings = {(_norm(f["file"]), f["line"]): f
                    for f in self._call("get_findings", include_suppressed=True)}
        for h in self.hypotheses:
            if ":" in h.target and h.kind != "missing-authorization":
                path, _, ln = h.target.rpartition(":")
                if ln.isdigit():
                    snip = self._call("snippet", path=path, line=int(ln), context=3)
                    if "lines" in snip:
                        h.evidence.append(
                            f"{path}:{ln} - " + " / ".join(
                                l["text"].strip() for l in snip["lines"]))
                    f = findings.get((_norm(path), int(ln)))
                    if f:
                        h.finding_id = f["id"]
                        h.evidence.append(f"deterministic finding {f['id']} "
                                          f"({f['rule_id']}, conf {f['confidence']})")
            if h.kind == "missing-authorization":
                key = h.target
                ep = next((e for e in self._call("get_endpoints")
                           if f"{e['method']} {e['path']}" == key), None)
                if ep:
                    h.evidence.append(f"{ep['file']}:{ep['line']} - {key} -> {ep['handler']}")
                    snip = self._call("snippet", path=ep["file"], line=ep["line"], context=4)
                    if "lines" in snip:
                        h.evidence.append(" / ".join(l["text"].strip()
                                                     for l in snip["lines"]))

    def _validate(self, ctx):
        for h in self.hypotheses:
            if h.kind == "missing-authorization":
                ep = next((e for e in self._call("get_endpoints")
                           if f"{e['method']} {e['path']}" == h.target), None)
                if not ep:
                    h.status, h.rejected_reason = "insufficient", "endpoint not found"
                    continue
                ok_noauthz, why_a = validator.check_no_authz(self._q, h.target, ep["handler"])
                ok_res, why_r = validator.check_reaches_resource(self._q, ep["handler"])
                h.evidence += [f"authz check: {why_a}", f"resource check: {why_r}"]
                if not ok_noauthz:
                    h.status, h.rejected_reason = "rejected", why_a
                elif not ok_res:
                    h.status, h.rejected_reason = "insufficient", why_r
                else:
                    h.status = "confirmed"
                    h.confidence = score(reaches_endpoint=True, no_authorization=True,
                                         sink_identified=True, base=0.15, certainty="likely")
            elif h.kind == "hardcoded-secret":
                path, _, ln = h.target.rpartition(":")
                ok, why = validator.check_secret(self._q, path, int(ln))
                h.evidence.append(f"secret check: {why}")
                h.status = "confirmed" if ok else "rejected"
                h.rejected_reason = None if ok else why
                h.confidence = 0.7 if ok else 0.0
            elif h.kind == "llm-attack-chain":
                fids = [e.split(":", 1)[1] for e in h.evidence if e.startswith("finding:")]
                checks = [validator.check_finding_exists(self._q, fid) for fid in fids]
                h.evidence += [f"chain link: {why}" for _ok, why in checks]
                oks = sum(ok for ok, _ in checks)
                if len(checks) >= 2 and oks == len(checks):
                    h.status = "confirmed"
                    h.confidence = score(reaches_endpoint=True, no_authorization=True,
                                         sink_identified=True, base=0.25, certainty="likely")
                else:
                    h.status = "insufficient"
                    h.rejected_reason = f"only {oks}/{len(checks)} constituent findings re-verified"
            elif h.kind == "business-flow":
                # a lead, never confirmed/rejected — there is no deterministic
                # ground truth for "is this business rule violated," only
                # whether the flow shape it describes still exists on disk.
                ep = next((e for e in self._call("get_endpoints")
                           if f"{e['method']} {e['path']}" == h.target), None)
                if not ep or not validator.check_location(self._q, ep["file"], ep["line"]):
                    h.status, h.rejected_reason = "insufficient", "endpoint location not found"
                    continue
                h.status = "open"
                h.confidence = 0.3
            elif h.kind == "ai-lead":
                # normally already finalised in _hypothesise_ai_lead (that
                # step runs after this one); kept here too so _validate
                # stays correct standalone if the call order ever changes.
                self._finalize_ai_lead(h)
            else:  # flow-based
                fid = next((e.split(":", 1)[1] for e in h.evidence
                            if e.startswith("flow:")), None)
                flow = None
                if fid:
                    fl = self._q.find_source_sink_paths(include_sanitized=True)
                    flow = next((f for f in fl if f["id"] == fid), None)
                    if flow is None:
                        flow = self._q.explain_finding(h.finding_id or "") or {}
                        flow = flow.get("flow") if isinstance(flow, dict) else None
                ok, why = validator.check_flow(self._q, flow)
                h.evidence.append(f"flow check: {why}")
                if not ok:
                    h.status, h.rejected_reason = "insufficient", why
                elif flow and flow.get("sanitized"):
                    h.status, h.rejected_reason = "rejected", "sanitiser detected on the path"
                    h.confidence = 0.15
                else:
                    h.status = "confirmed"
                    h.confidence = score(
                        source_identified=True, sink_identified=True, complete_path=True,
                        no_sanitizer=True, reaches_endpoint=True,
                        hops=flow.get("hops", 0) if flow else 0,
                        certainty=flow.get("certainty", "possible") if flow else "possible")

    # -- persistence ------------------------------------------
    def _persist(self, record: dict):
        st = Store(self.cache_dir / "repomap.db")
        rid = st.repo_id(str(self.repo))
        st.conn.execute(
            "INSERT OR REPLACE INTO investigations VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (record["id"], rid, record["objective"], json.dumps(record["plan"]),
             time.time() - record["duration_sec"], time.time(), record["duration_sec"],
             record["budget"], record["llm"], record["summary"], record["token_usage"]))
        st.conn.execute("DELETE FROM hypotheses WHERE investigation_id=?", (record["id"],))
        for h in record["hypotheses"]:
            st.conn.execute("INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?)",
                            (h["id"], record["id"], h["statement"], h["target"],
                             h["status"], h["confidence"], json.dumps(h["evidence"])))
        st.conn.execute("DELETE FROM agent_actions WHERE investigation_id=?", (record["id"],))
        for a in record["actions"]:
            st.conn.execute(
                "INSERT INTO agent_actions"
                "(investigation_id,ord,tool,args_json,result_summary,ts,thought,observation_full) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (record["id"], a["ord"], a["tool"], json.dumps(a["args"]),
                 a["result_summary"], a["ts"], a.get("thought"), a.get("observation_full")))
        st.close()


# -- module helpers --------------------------------------------------

_AI_LEAD_SYSTEM = (
    "You are a security analyst reviewing evidence a deterministic static-analysis tool has "
    "already gathered. Propose ADDITIONAL leads the deterministic rules might have missed — "
    "each one MUST cite a real file:line taken from the evidence below; never invent one. "
    "Reply with ONLY a JSON array, no prose, no markdown fences: "
    '[{"statement": "...", "file": "...", "line": N, "kind": "short-label"}]. '
    "If nothing additional stands out, reply with an empty array []. These are leads for "
    "human review, not proven vulnerabilities — do not claim certainty.")

_JSON_ARRAY = re.compile(r"\[.*\]", re.S)


def _parse_json_array(text: str | None) -> list:
    if not text:
        return []
    m = _JSON_ARRAY.search(text)
    if not m:
        return []
    try:
        arr = json.loads(m.group(0))
    except ValueError:
        return []
    return arr if isinstance(arr, list) else []


def _default_args(action: str, family: str) -> dict:
    if action == "find_source_sink_paths":
        return {"include_sanitized": False}
    if action == "get_findings":
        return {"include_suppressed": False}
    return {}


def _id_param(path: str) -> bool:
    import re
    return bool(re.search(r"[:{<]\s*\w*(id|pk|uuid|slug|key|name)\b|/:\w+|/<\w+>", path, re.I))


def _rule_for(sink: str) -> str:
    return {
        "sql-execution": "sqli", "command-execution": "command-injection",
        "code-eval": "code-injection", "path-traversal": "path-traversal",
        "file-write": "path-traversal", "ssrf": "ssrf", "open-redirect": "open-redirect",
        "xss": "xss", "template-injection": "template-injection",
        "insecure-deserialization": "insecure-deserialization",
    }.get(sink, sink)


def _norm(p: str) -> str:
    return p.replace("\\", "/")


def _summ(result) -> str:
    if isinstance(result, list):
        return f"{len(result)} item(s)"
    if isinstance(result, dict):
        return "1 object" if "error" not in result else f"error: {result['error']}"
    return str(result)[:80]
