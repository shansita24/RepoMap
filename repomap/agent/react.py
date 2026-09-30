"""The dynamic (ReAct) tool-selection loop — an alternative to
:class:`~repomap.agent.investigator.Investigation`'s fixed plan-per-objective
template. Here a real LLM decides what to do next at every turn, based on
everything it has observed so far — one of three things:

    Thought (LLM) -> Action:
        - call a tool (JSON args, LLM, parsed defensively) -> Observation
          (real tool result via agent/tools.py's closed, read-only allowlist)
        - hypothesize -> the hypothesis is validated IMMEDIATELY (never
          deferred to the end) and its outcome — confirmed / open /
          insufficient / rejected — becomes that turn's Observation, so the
          LLM can decide right then whether to dig deeper on a weak lead or
          move to its next one (this is the loop-back: hypothesize -> weak
          outcome -> more tool calls targeting that lead -> hypothesize again)
        - stop, optionally with any remaining hypotheses not already
          recorded via `hypothesize`

    ... repeat until `stop`, or the step/token budget is hit.

What stays exactly as strict as the fixed-plan path, despite that dynamism:

  * The tool set is the same closed, read-only allowlist over
    :class:`~repomap.query.Query` as `Investigation` uses
    (`agent/tools.py::TOOLS`) — the LLM can never write, execute arbitrary
    code, or reach the network; every Observation it sees is a real result.
  * No hypothesis is ever marked ``confirmed`` on the LLM's say-so. One
    proposed with ``finding_ids`` is re-verified against real findings via
    :func:`~repomap.agent.validator.check_finding_exists` — confidence is
    then derived from those findings' own confidence, never the LLM's
    self-reported certainty. One proposed with only ``locations`` (a
    business-logic-shaped lead with no matching deterministic rule to check
    it against) can reach ``open`` — a lead worth a human look — but never
    ``confirmed``: there is no ground-truth check for "is this business
    rule violated." One with neither is rejected outright as an unanchored
    claim.
  * The loop remembers what it already checked (`_investigated`, an exact
    tool+arguments match) so a repeated call is short-circuited instead of
    silently re-run, and `hypothesize` can update an existing hypothesis
    (`update_id`) instead of only ever creating a new one — investigation
    state that survives across turns, not just a growing transcript.
  * With no real LLM configured (`NullLLM`), there is nothing to choose —
    this mode refuses to run (raises :class:`ValueError`) rather than
    silently falling back to a different algorithm, unlike every other
    optional RepoMap feature. Use `Investigation` (plain `investigate`,
    no `--dynamic`) when you want a guaranteed-deterministic default.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from ..model import make_id
from ..query import Query
from ..store import Store
from . import adversary, validator
from .hypotheses import Hypothesis
from .llm import LLM, get_llm
from .tools import TOOLS, catalog, dispatch

#: hard ceiling independent of the caller's requested budget — a
#: misconfigured or looping run can never exceed this many real tool/LLM
#: round trips.
_HARD_STEP_CEILING = 60

_SYSTEM_TEMPLATE = """You are a security investigator with read-only access to a fixed set of \
tools over one repository's indexed facts (symbols, endpoints, call graph, data-flow paths, \
deterministic findings, secrets, auth points, database/external-service calls). You cannot \
write, execute code, or reach the network — only call these tools:

{tool_list}

Objective: {objective}

Before your first tool call on an open-ended objective (one that doesn't already name a specific
endpoint or file), consider calling get_investigation_priorities first — it ranks endpoints by
how many suspicious signals they carry (id-shaped parameter, reaches a resource, missing authz,
an existing finding in the file). It's a starting-point hint, not a verdict — a low-scoring
endpoint can still be worth checking, a high-scoring one can still turn out fine.

Each turn, before you act: identify your strongest open hypothesis, if you have one, and its
single biggest unanswered question — then pick the tool that answers exactly that question.
"What's the one thing I don't know that would confirm or rule this out?" is a better question
than "what tool haven't I called yet."

Each turn, reply with EXACTLY one JSON object and nothing else (no prose, no markdown fences).
Three kinds of turn:

1. Call a tool to gather evidence:
     {{"thought": "<your reasoning>", "action": "<tool name>", "arguments": {{...}}}}
   Calling the exact same tool with the exact same arguments twice does nothing new — you'll be
   told you already checked it. Change the arguments, call a different tool, or move on instead.

2. Record a hypothesis as soon as you think you have one — don't wait until the end. You'll be
   told its outcome immediately (confirmed / open / insufficient / rejected), so you can decide
   right then whether to keep digging on it or move to your next lead:
     {{"thought": "<your reasoning>", "action": "hypothesize",
       "statement": "<concrete claim>", "target": "<file:line or a natural key>",
       "kind": "<short label, e.g. sqli / business-flow / missing-authorization>",
       "finding_ids": ["<id from a get_findings/explain_finding result, if any>"],
       "locations": [{{"file": "...", "line": ...}}],
       "missing_evidence": ["<what you still don't know about this lead, if anything>"]}}
   You may do this more than once per investigation — once per lead worth recording. A weak
   outcome doesn't end the investigation: gather more evidence for that lead and hypothesize
   again, or move on to the next one.

   If a hypothesis came back "insufficient" or "open" and you then gather the evidence that
   answers its missing_evidence, don't record a brand new one — update the original by adding
   "update_id": "<the id you were told earlier>" to the hypothesize call. Same fields as above;
   whatever finding_ids/locations you add this time are folded into the existing hypothesis and
   it's re-validated, so you end up with one refined lead instead of two overlapping ones.

3. Stop once the objective is covered:
     {{"thought": "<your reasoning>", "action": "stop", "hypotheses": [ <only if you have any
       you haven't already recorded with "hypothesize" — usually empty> ]}}

Rules:
  - Never invent a file, line, symbol, or finding id that did not appear in a tool result.
  - A hypothesis MUST cite either finding_ids (from a real deterministic finding you retrieved)
    or locations (real file:line pairs you retrieved) — an unanchored claim will be discarded.
  - Prefer finding_ids when a matching deterministic finding exists; use locations only for a
    lead that has no matching rule (e.g. a business-logic concern) — such leads are reported as
    "worth reviewing", never as a confirmed vulnerability.
  - If get_findings surfaces more than one finding in the same file or handler, consider whether
    they interact (e.g. one feeds the other) and use another tool call to check the actual link
    before hypothesizing a chain — finding two things in the same place is a reason to look
    closer, never proof by itself that they connect.
  - Stop as soon as the objective is covered; do not call tools you don't need.

Example strategy for an IDOR-shaped objective — adapt this, don't follow it blindly, the actual
objective may call for something else entirely:
  1. get_endpoints — see what's exposed.
  2. Find endpoints whose path or handler takes a resource identifier (an id/uuid/slug-shaped
     parameter).
  3. get_authorization_points — see which handlers already have an authz check; skip those.
  4. get_database_operations / get_external_services — confirm the handler actually reaches a
     resource. No reachable effect, nothing to report.
  5. get_findings — check whether a deterministic rule already caught this; if so, cite its
     finding_id instead of a bare location.
  6. hypothesize per suspicious endpoint.
  7. React to the outcome: "insufficient" or "rejected" means dig deeper on that one or drop it;
     "confirmed" or "open" means move to the next endpoint.
  8. stop once you've covered the endpoints worth checking.
"""


class ReActInvestigation:
    def __init__(self, repo: Path, cache_dir: Path, objective: str, *,
                 llm: str, budget: int = 20, token_budget: int | None = None):
        self.repo = Path(repo).resolve()
        self.cache_dir = Path(cache_dir)
        self.objective = objective
        self.llm_spec = llm
        self.budget = min(budget, _HARD_STEP_CEILING)
        self.token_budget = token_budget
        self.id = make_id("dyn", str(self.repo), objective, str(time.time()))
        self.transcript: list[dict] = []
        self.hypotheses: list[Hypothesis] = []
        self._q: Query | None = None
        #: canonical `tool:args` keys already dispatched this run — lets the
        #: loop recognise "I already checked this" instead of re-executing
        #: an identical call. Exact match only (see docs/limitations.md).
        self._investigated: set[str] = set()

    def run(self) -> dict:
        start = time.time()
        self._q = Query(self.cache_dir, self.repo)
        store, rid = self._q.store, self._q.rid
        llm: LLM = get_llm(
            self.llm_spec, token_budget=self.token_budget,
            cache=(store.get_llm_cache, lambda k, v: store.put_llm_cache(rid, k, v)))
        self.llm = llm      # so _validate_one can run adversary.challenge after confirming
        if getattr(llm, "name", "null") == "null":
            self._q.close()
            raise ValueError(
                "dynamic mode needs a real --llm (e.g. 'ollama:<model>' or 'api:<model>') — "
                "refusing to run a tool-selection loop with nothing to choose. Use plain "
                "`investigate` (without --dynamic) for the deterministic fixed-plan default.")

        system = _SYSTEM_TEMPLATE.format(
            tool_list="\n".join(f"  - {t['name']}({', '.join(p['name'] for p in t['params'])}): "
                                f"{t['description']}" for t in catalog(detailed=True)),
            objective=self.objective)

        raw_hypotheses: list[dict] = []
        try:
            for step in range(self.budget):
                user = self._render_transcript()
                out = llm.converse(system, user)
                if out is None:
                    self._log(None, None, None, "LLM unavailable/exhausted — stopping")
                    break
                action = _parse_action(out)
                if action is None:
                    # weaker/local models sometimes drift into prose despite
                    # the instruction — one corrective nudge before giving up.
                    out = llm.converse(system, user + "\n\nYour last reply was not valid "
                                       "JSON. Reply with ONLY the JSON object described "
                                       "above — no prose, no markdown fences.")
                    action = _parse_action(out) if out else None
                if action is None:
                    self._log(None, None, None,
                             f"unparseable response, stopping: {(out or '')[:200]}")
                    break
                if action.get("action") == "stop":
                    raw_hypotheses = action.get("hypotheses") or []
                    self._log(action.get("thought"), "stop", None,
                             f"{len(raw_hypotheses)} hypothesis(es) proposed")
                    break
                if action.get("action") == "hypothesize":
                    self._handle_hypothesize(action)
                    continue
                self._call_tool(action)
            else:
                self._log(None, None, None, f"budget exhausted after {self.budget} step(s)")
        finally:
            self._materialise(raw_hypotheses)
            # LLM-tier adversarial review, once, in a batch, after the loop ends —
            # deterministic_only already ran inline per hypothesis above; this is
            # the one place an extra converse() call is deliberately spent, outside
            # the tool-selection turn budget the loop itself tracks.
            for h in self.hypotheses:
                adversary.llm_only(self._q, self.llm, h)
            self._q.close()

        dur = round(time.time() - start, 3)
        record = {
            "id": self.id, "repo": str(self.repo), "objective": self.objective,
            "family": "dynamic", "budget": self.budget, "budget_used": len(
                [t for t in self.transcript if t["tool"]]),
            "llm": self.llm_spec, "token_usage": getattr(llm, "total_tokens", 0),
            "duration_sec": dur,
            "plan": [], "actions": self.transcript,
            "transcript": self.transcript,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "findings": [h.to_dict() for h in self.hypotheses if h.status == "confirmed"],
            "summary": f"Dynamic investigation of objective '{self.objective}': "
                      f"{len(self.transcript)} step(s), "
                      f"{sum(h.status == 'confirmed' for h in self.hypotheses)} confirmed, "
                      f"{sum(h.status == 'open' for h in self.hypotheses)} open lead(s).",
            "counts": {
                "hypotheses": len(self.hypotheses),
                "confirmed": sum(h.status == "confirmed" for h in self.hypotheses),
                "rejected": sum(h.status == "rejected" for h in self.hypotheses),
                "insufficient": sum(h.status == "insufficient" for h in self.hypotheses),
                "open": sum(h.status == "open" for h in self.hypotheses),
            },
        }
        self._persist(record)
        return record

    # -- loop steps -----------------------------------------------
    def _render_transcript(self) -> str:
        if not self.transcript:
            return "No actions taken yet. What do you want to check first?"
        lines = [f"Objective: {self.objective}", "", "Transcript so far:"]
        for t in self.transcript:
            if t["tool"]:
                lines.append(f"Thought: {t['thought']}")
                lines.append(f"Action: {t['tool']}({json.dumps(t['arguments'])})")
                lines.append(f"Observation: {t['observation_full']}")
        lines.append("\nWhat's your next thought and action (call a tool, hypothesize, or stop)?")
        return "\n".join(lines)

    def _call_tool(self, action: dict) -> None:
        name, args = action.get("action"), action.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        if name not in TOOLS:
            obs: Any = f"error: unknown tool '{name}' — available: {', '.join(sorted(TOOLS))}"
        else:
            key = f"{name}:{json.dumps(args, sort_keys=True, default=str)}"
            if key in self._investigated:
                obs = ("already checked this exact call earlier in this investigation — "
                       "the result hasn't changed. Try a different tool, different "
                       "arguments, or hypothesize/stop instead.")
            else:
                try:
                    obs = dispatch(self._q, name, **args)
                    self._investigated.add(key)
                except TypeError as e:
                    obs = f"error: bad arguments for {name}: {e}"
                except Exception as e:
                    obs = f"error: {type(e).__name__}: {e}"
        self._log(action.get("thought"), name, args, _render_observation(obs))

    def _log(self, thought, tool, arguments, observation_full) -> None:
        self.transcript.append({
            "ord": len(self.transcript), "tool": tool, "arguments": arguments,
            "thought": thought, "observation_full": observation_full,
            "result_summary": (observation_full or "")[:80], "ts": time.time(),
        })

    # -- hypotheses + validation ------------------------------------
    def _handle_hypothesize(self, action: dict) -> None:
        """The mid-loop `hypothesize` action: build (or update), validate,
        and record the hypothesis immediately — then log the *outcome* as
        this turn's Observation, so the next turn's rendered transcript
        tells the LLM whether its lead held up before it decides what to
        do next. `update_id` folds new evidence into an already-recorded
        hypothesis instead of spawning a near-duplicate."""
        update_id = action.get("update_id")
        existing = next((h for h in self.hypotheses if h.id == update_id), None) \
            if update_id else None
        args_summary = {"statement": str(action.get("statement", ""))[:100]}
        if existing is not None:
            h = self._merge_hypothesis(existing, action)
            verb = "updated"
            args_summary["update_id"] = update_id
        else:
            h = self._build_hypothesis(action)
            self.hypotheses.append(h)
            verb = "recorded"
        self._validate_one(h)
        detail = f"status={h.status}"
        detail += f" ({h.rejected_reason})" if h.rejected_reason else f", confidence={h.confidence}"
        self._log(action.get("thought"), "hypothesize", args_summary,
                 f"hypothesis {verb} (id={h.id}): {detail}")

    def _merge_hypothesis(self, existing: Hypothesis, action: dict) -> Hypothesis:
        """Fold new evidence into an already-recorded hypothesis — the "H1,
        now with the evidence that answers its missing_evidence" pattern —
        instead of creating a separate, near-duplicate hypothesis every time
        the model digs further on the same lead."""
        new_fids = [x for x in _as_list(action.get("finding_ids")) if isinstance(x, str)]
        new_locs = [l for l in _as_list(action.get("locations"))
                   if isinstance(l, dict) and l.get("file") and isinstance(l.get("line"), int)]
        new_evidence = [f"finding:{fid}" for fid in new_fids] + \
                      [f"location:{json.dumps({'file': l['file'], 'line': l['line']})}"
                       for l in new_locs]
        # drop this hypothesis's own prior validation-check lines before
        # re-adding raw claims and re-validating, so evidence doesn't
        # accumulate stale checks across repeated updates
        existing.evidence = [e for e in existing.evidence
                             if e.startswith("finding:") or e.startswith("location:")]
        for e in new_evidence:
            if e not in existing.evidence:
                existing.evidence.append(e)
        if action.get("statement"):
            existing.statement = str(action["statement"])[:600]
        if action.get("missing_evidence") is not None:
            existing.missing_evidence = [str(x) for x in _as_list(action["missing_evidence"])
                                         if isinstance(x, str)]
        existing.status, existing.rejected_reason = "open", None
        return existing

    def _materialise(self, raw_hypotheses: list[dict]) -> None:
        """The legacy bulk path: hypotheses attached to the final `stop`
        action, for a model that doesn't use `hypothesize` mid-loop and just
        lists everything at the end. Same build+validate as the mid-loop
        path — just no per-item feedback turn, since the loop is already
        over by the time these are known."""
        for rh in raw_hypotheses[:10]:
            if not isinstance(rh, dict):
                continue
            h = self._build_hypothesis(rh)
            self._validate_one(h)
            self.hypotheses.append(h)

    def _build_hypothesis(self, rh: dict) -> Hypothesis:
        fids = [x for x in _as_list(rh.get("finding_ids")) if isinstance(x, str)]
        locs = [l for l in _as_list(rh.get("locations"))
                if isinstance(l, dict) and l.get("file") and isinstance(l.get("line"), int)]
        evidence = [f"finding:{fid}" for fid in fids] + \
                  [f"location:{json.dumps({'file': l['file'], 'line': l['line']})}"
                   for l in locs]
        missing = [str(x) for x in _as_list(rh.get("missing_evidence")) if isinstance(x, str)]
        return Hypothesis(
            statement=str(rh.get("statement", ""))[:600],
            target=str(rh.get("target") or "unknown"),
            kind=str(rh.get("kind") or "dynamic-claim"),
            evidence=evidence, missing_evidence=missing).finalize()

    def _validate_one(self, h: Hypothesis) -> None:
        fids = [e.split(":", 1)[1] for e in h.evidence if e.startswith("finding:")]
        locs = [json.loads(e.split(":", 1)[1]) for e in h.evidence
               if e.startswith("location:")]
        if fids:
            checks = [validator.check_finding_exists(self._q, fid) for fid in fids]
            h.evidence += [f"check: {why}" for _ok, why in checks]
            oks = sum(ok for ok, _ in checks)
            if oks == len(checks):
                h.status = "confirmed"
                confs = []
                for fid in fids:
                    d = self._q.explain_finding(fid)
                    if d:
                        confs.append(d["confidence"])
                h.confidence = round(sum(confs) / len(confs), 3) if confs else 0.3
            else:
                h.status, h.rejected_reason = (
                    "insufficient", f"only {oks}/{len(checks)} cited finding(s) re-verified")
            # deterministic only, inline: no LLM call, so it doesn't consume a
            # conversational turn the loop's own tool-selection tracks. The
            # LLM tier runs once, in a batch, after the loop ends — see run().
            adversary.deterministic_only(self._q, h)
        elif locs:
            checks = [validator.check_location(self._q, l["file"], int(l["line"]))
                     for l in locs]
            h.evidence.append(f"location check: {sum(checks)}/{len(checks)} verified on disk")
            if all(checks):
                h.status = "open"     # a lead — never confirmed, no ground truth exists
                h.confidence = 0.3
            else:
                h.status, h.rejected_reason = (
                    "insufficient", "one or more cited locations not found on disk")
        else:
            h.status, h.rejected_reason = (
                "rejected", "no finding_id or verifiable location cited — unanchored claim")

    # -- persistence --------------------------------------------
    def _persist(self, record: dict) -> None:
        st = Store(self.cache_dir / "repomap.db")
        rid = st.repo_id(str(self.repo))
        st.conn.execute(
            "INSERT OR REPLACE INTO investigations"
            "(id,repo_id,objective,plan_json,started_at,finished_at,duration_sec,budget,"
            "llm,summary,token_usage) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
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
                (record["id"], a["ord"], a["tool"], json.dumps(a["arguments"]),
                 a["result_summary"], a["ts"], a["thought"], a["observation_full"]))
        st.close()


def _as_list(v: Any) -> list:
    """A weak model sometimes returns a bare string where a JSON array was
    asked for (e.g. `"missing_evidence": "not an array"`). A string is
    iterable, so `for x in v` would silently walk it character by
    character and each character would itself pass an `isinstance(x, str)`
    filter — this guards every such field against that trap."""
    return v if isinstance(v, list) else []


def _render_observation(result: Any, max_items: int = 20, max_chars: int = 3000) -> str:
    if isinstance(result, list):
        result = result[:max_items]
    text = json.dumps(result, default=str)
    if len(text) > max_chars:
        text = text[:max_chars] + f"... (truncated, {len(text)} chars total)"
    return text


_JSON_OBJECT = re.compile(r"\{.*\}", re.S)


def _parse_action(text: str | None) -> dict | None:
    if not text:
        return None
    m = _JSON_OBJECT.search(text)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except ValueError:
        return None
    if not isinstance(obj, dict) or "action" not in obj:
        return None
    return obj
