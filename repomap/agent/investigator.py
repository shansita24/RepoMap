"""The single-agent investigation loop.

    Observe → Plan → Retrieve → Hypothesize → Investigate → Collect evidence
            → Validate → Update confidence → Continue / stop

Deterministic. An optional :class:`~repomap.agent.llm.LLM` only re-ranks
candidate lists within a step and writes the closing summary - it can neither
add facts nor change a validation result.
"""
from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path

from .. import RULES_VERSION, TAINT_VERSION
from ..confidence import score
from ..model import make_id
from ..query import Query
from ..store import Store
from . import planner, validator
from .hypotheses import Hypothesis
from .llm import LLM, NullLLM, get_llm
from .tools import dispatch


class Investigation:
    def __init__(self, repo: Path, cache_dir: Path, objective: str,
                 *, budget: int = 40, llm: str | None = None):
        self.repo = Path(repo).resolve()
        self.cache_dir = Path(cache_dir)
        self.objective = objective
        self.budget = budget
        self.llm: LLM = get_llm(llm)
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
            summary = self.llm.summarise(
                self.objective,
                [e for h in self.hypotheses for e in h.evidence][:50])
        finally:
            self._q.close()

        dur = round(time.time() - start, 3)
        record = {
            "id": self.id, "repo": str(self.repo), "objective": self.objective,
            "family": family, "budget": self.budget, "budget_used": self.budget - self._budget_left,
            "llm": self.llm_spec, "duration_sec": dur,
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
        import json
        st.conn.execute(
            "INSERT OR REPLACE INTO investigations VALUES(?,?,?,?,?,?,?,?,?,?)",
            (record["id"], rid, record["objective"], json.dumps(record["plan"]),
             time.time() - record["duration_sec"], time.time(), record["duration_sec"],
             record["budget"], record["llm"], record["summary"]))
        st.conn.execute("DELETE FROM hypotheses WHERE investigation_id=?", (record["id"],))
        for h in record["hypotheses"]:
            st.conn.execute("INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?)",
                            (h["id"], record["id"], h["statement"], h["target"],
                             h["status"], h["confidence"], json.dumps(h["evidence"])))
        st.conn.execute("DELETE FROM agent_actions WHERE investigation_id=?", (record["id"],))
        for a in record["actions"]:
            st.conn.execute("INSERT INTO agent_actions VALUES(?,?,?,?,?,?)",
                            (record["id"], a["ord"], a["tool"], json.dumps(a["args"]),
                             a["result_summary"], a["ts"]))
        st.close()


# -- module helpers --------------------------------------------------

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
