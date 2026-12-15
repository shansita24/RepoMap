# Agentic layer (`repomap/agent/`)

Reaches RepoMap **only** through `repomap/query.py` (wrapped as tools in
`agent/tools.py`). Fully deterministic without an LLM; an optional
`LLM` (`agent/llm.py`, default `NullLLM`) re-ranks candidate lists and writes the
closing prose. For every hypothesis born from a deterministic rule, it can
neither add a fact nor change a validation result.

One thing it *can* do, when a real LLM is configured: propose a lead the
rules missed (`kind="ai-lead"`, see "AI-proposed leads" below). This is a
narrower, explicit exception to the sentence above, not a loophole in it —
the lead still can't be `confirmed`, still must cite a real `file:line`
re-verified on disk, and is labelled as an unverified AI proposal wherever
it's shown, never mistaken for a deterministic finding.

## LLM providers (`agent/llm.py`)

Open-source-model-first, per the project's own design goal — an agentic layer
on top of deterministic findings, using an open-source model either local or
via an API:

| `--llm` spec | Provider | Needs |
|---|---|---|
| *(omitted)* / `null` / `none` / `off` | `NullLLM` | nothing — fully deterministic, the default |
| `ollama:<model>` | `OllamaLLM` — a model running **locally** via [Ollama](https://ollama.com) | Ollama running (`OLLAMA_HOST`, default `http://localhost:11434`); no API key, no network beyond localhost |
| `api:<model>` | `OpenAICompatLLM` — any OpenAI-compatible `/chat/completions` API | env `REPOMAP_LLM_BASE_URL` (e.g. Groq's `https://api.groq.com/openai/v1`, Together.ai, Fireworks, OpenRouter, or a local vLLM/llama.cpp server in OpenAI-compat mode) + `REPOMAP_LLM_API_KEY`; unset -> `NullLLM` |
| `portkey:<model>` | `PortkeyLLM` — [Portkey](https://portkey.ai)'s AI gateway | env `REPOMAP_LLM_API_KEY`; `model` is Portkey's own `@slug/model` routing form |
| `openai:<model>` | `OpenAICompatLLM` against `https://api.openai.com/v1` | env `OPENAI_API_KEY` (the standard name — or `REPOMAP_LLM_API_KEY`) |

All four use stdlib `urllib` only (no new dependency) and **never raise** — an
unreachable host, timeout, or unparseable response degrades that one call to a
deterministic fallback (identity ranking / a templated summary noting the LLM
didn't return a usable response), exactly like every other opt-in tier in
RepoMap. Verified live against a real local model (`ollama pull qwen2.5:0.5b`)
narrating a real attack chain — see `llm-agent-attack-chain` below. A larger
model narrates far more reliably than a 0.5B one; the architecture doesn't
change, only response quality does.

**Fallback chains.** Any spec above can be a comma-separated list, tried in
order until one call actually succeeds — e.g. `--llm
"ollama:qwen2.5-coder,openai:gpt-4o-mini"`: a local model first (private,
free, no network beyond localhost), a hosted API only when the local one is
unreachable or errors, never preferred over it. Built by `FallbackLLM`
(`agent/llm.py`), which uses `last_usage` being non-empty as the success
signal (not the return value — `rank`/`summarise` already degrade to a
deterministic non-`None` fallback on failure, so the return value alone
can't distinguish a real answer from a canned one). Verified live: a broken
first segment (`ollama:this-model-does-not-exist`) correctly falls through to
a working second one, and a working first segment is never bypassed. A
segment that can't even be constructed (missing env var) is silently dropped
from the chain before this wraps anything, so a chain degrades exactly like
a single spec — never required.

## The loop (`agent/investigator.py`)

```
Observe  → load the plan for the objective family
Plan     → planner.plan(objective)  (deterministic templates)
Retrieve → run the plan's get_* tool calls  (recorded in agent_actions)
Hypothesize → _hypothesise_*  → Hypothesis{statement, target, kind, status=open}
Investigate / Collect evidence → _gather_evidence: snippets + related facts,
             link to the matching deterministic Finding
Validate → validator.py runs DETERMINISTIC structural checks first:
             does the source/sink/path/endpoint exist? is there an authz check?
             is there a resource lookup? is the secret a placeholder?
Update confidence → confidence.score() from the verified evidence
Continue / stop → budget exhausted · hypothesis disproved · plan complete
```

Outcomes per hypothesis: `confirmed` · `rejected` (a check refuted it —
e.g. authz found, or sanitiser on the flow) · `insufficient` (a check could not
be completed) · `open`. **A conclusion is never forced.**

## Adversarial verification (`agent/adversary.py`)

`validator.py` answers "does the evidence this hypothesis cites still exist"
— an existence check. It never asks "is there a compensating control this
specific check doesn't know to look for." That gap is exactly the shape of
every false positive found comparing RepoMap's own output against
independent manual reviews (`docs/taint-analysis.md`'s "Precision fixes"
section): a value correctly reduced to a bare filename via `path.basename`
still read as unsanitised; a containment check applied as `if
(!isWithin(...)) throw`, not a value transform, was invisible to the taint
engine by construction. Those were fixed one at a time, for one rule each.
`adversary.py` runs on **every** `confirmed` hypothesis, from either
investigation mode, before it's allowed to stay confirmed:

1. **Deterministic** (`deterministic_challenge`) — always runs, no LLM
   needed. Searches a 15-line window around the hypothesis's own location for
   a guard-shaped call (`rulekit.GUARD_VERB` — the same broad lexicon
   `siblings.py` uses, shared in one place). Finding one downgrades the
   hypothesis to `insufficient` immediately; the LLM tier never runs.
2. **LLM-driven** (`llm_challenge`) — only when a real provider is configured
   and the deterministic tier found nothing. The model is explicitly told to
   argue AGAINST the claim using only the facts given, and not to manufacture
   a concern to look thorough. Its verdict can downgrade a hypothesis only
   when it names a specific `file:line` that a deterministic re-check
   (`validator.check_location`) confirms exists on disk — an ungrounded
   "I have a concern" is recorded in the evidence for a human to see, but
   never changes status. Same trust boundary as `_finalize_ai_lead`: the LLM
   proposes, disk facts decide.

In the dynamic (ReAct) loop, only the deterministic tier runs inline —
mid-loop, per hypothesis, without an LLM call — so it never touches the
loop's own conversational turn budget. The LLM tier runs once, in a batch,
over every hypothesis still `confirmed`, after the loop ends.

Verified live against a real repo (a deliberately vulnerable LLM training
application) with a real fallback chain (`ollama:qwen2.5:0.5b,portkey:<model>`): two `path-traversal`
hypotheses survived both tiers (correctly — no compensating control exists)
and stayed `confirmed`; the evidence trail shows exactly which provider in
the chain answered and why each one survived.

## Objective families (`agent/planner.py`)

`llm-agent-attack-chain` · `broken-access-control` · `injection` · `secrets` ·
`ssrf` · `business-logic` · `general-audit`. Classified from keywords (checked
in this order — "prompt injection" must route to the LLM family before the
generic `injection` family's bare "inject" substring can claim it); each has a
fixed step template. The plan is data — the investigator may stop early; an
LLM may reorder candidates within a step.

### `business-logic` — flow leads, never a proof

`_hypothesise_business_logic` assembles, per endpoint, Auth → Endpoint →
Function → DB/external-call using facts already extracted elsewhere
(`get_authorization_points`, `validator.check_reaches_resource`,
`validator.check_reaches_external`) — the same underlying data the
`missing-authorization` rule already reasons over, recombined into one
flow-shaped statement per state-changing/external-effect endpoint. There is
no deterministic ground truth for "is this business rule correct" — RepoMap
has no model of what your rules *should* be — so `_validate` caps this
family's hypotheses at `open` (a lead worth a human look), never
`confirmed`/`rejected`. It names the flow and the concrete gap to check, and
stops there.

When authorization is entirely absent, that's the gap (unchanged from
before). When *some* authorization already exists — so `missing-authorization`
doesn't fire — three sharper, additive checks run (`_business_logic_guard_gaps`)
instead of a single generic "review ordering/idempotency" line:

- **Ownership-check** (`AuthPoint(kind="ownership-check")`, `securityscan.py`'s
  `_OWNERSHIP_CALLS`): an endpoint with an id-shaped path parameter that
  reaches a resource, has *some* authorization, but no call matching an
  ownership-check-shaped name (`is_owner`, `ensure_owner`, `verify_owner`,
  `check_ownership`, `owns`, `belongs_to`) — the IDOR-via-parameter-
  substitution shape. `AuthPoint.kind` already declared `"ownership-check"`
  as a valid value; nothing previously produced one.
- **Mutation without an idempotency guard**: the handler's own source
  matches a narrow sensitive-value term list (`price`, `discount`, `coupon`,
  `balance`, `quantity`, `credit`, `refund`, `redeem`, ...) with no
  idempotency-shaped term nearby (`already_applied`, `is_used`,
  `select_for_update`, `atomic`, `lock`, ...) — the coupon/discount
  double-apply shape.
- **Account-recovery endpoint without a verification-state guard**: the
  endpoint's own path/handler name looks like a recovery step (`reset-
  password`, `verify-email`, `recover-account`, ...) with no verification-
  state term nearby in the handler body (`verified`, `confirmed`, `otp`,
  `mfa`, ...) — the skipped-workflow-step shape (e.g. resetting a password
  without re-checking the email was verified first).

All three are **text-pattern checks against the handler's own source**
(`validator.check_guard_nearby`, sized to the handler's real span via
`Symbol.end_line`) — the same trust tier as the secret/schema scanners. None
of them prove a cross-endpoint ordering constraint; see
`docs/limitations.md` for what's deliberately out of reach.

### AI-proposed leads (`kind="ai-lead"`) — the one place the LLM originates a claim

Every hypothesis kind above is generated by a deterministic Python function;
the LLM only narrates or re-ranks it. `_hypothesise_ai_lead` is the one
exception. When a real LLM is configured, it runs once per investigation
(only if the plan already gathered findings or endpoints — an empty run
costs nothing) and asks the model, in plain terms: *given what the
deterministic engine already found, is there anything else worth a look?*
The model answers with a JSON array of `{statement, file, line, kind}`.

What keeps this from becoming the loophole the rest of this document exists
to prevent:

- **Every claim still needs a receipt.** A proposed lead with no `file`/`line`
  is dropped before it ever becomes a `Hypothesis` — `_hypothesise_ai_lead`
  discards it. One that names a `file:line` RepoMap can't find on disk
  (`validator.check_location`, the same check `business-flow` uses) is
  `rejected` outright, not downgraded — a hallucinated location is treated as
  a lie, not a lower-confidence guess.
- **It never reaches `confirmed`.** The best status an `ai-lead` can reach is
  `open`, capped at confidence `0.2` — deliberately below every deterministic
  kind's floor. There is no rule that can verify an LLM's own judgment is
  correct, only that the location it points at is real.
- **It says what it is, everywhere it's shown.** The hypothesis's own
  `statement` is prefixed `[AI lead, unverified — proposed by <model>, not a
  deterministic rule]` — this survives into the CLI, the dashboard, and
  `repomap investigation <id>` replay without any of those surfaces needing
  special-case rendering to keep it honest.
- **Capped at 5 per run.** Keeps a chatty model from flooding the hypothesis
  list; the interesting leads are usually the first few anyway.

This is the answer to "can the agent find something the rules missed" —
yes, but every such answer arrives pre-labelled as a hint, never as proof.

### `llm-agent-attack-chain` — correlating what a single-rule SAST reports separately

`_hypothesise_llm_attack_chain` is the one hypothesis generator that combines
**multiple** deterministic findings into a single hypothesis instead of
wrapping one: for every `(llm-excessive-agency, injection-rule)` pair present
(plus `llm-prompt-injection-surface` when it exists), it builds one
`llm-attack-chain` hypothesis whose deterministic statement already names
every file:line involved. When a real LLM is configured, that statement is
*replaced* by the LLM's own narration of the same facts (`self.llm.summarise`,
told explicitly not to invent files/lines/parameters not given) — the LLM
narrates, it does not decide what's true. `_validate`'s `llm-attack-chain`
branch re-fetches each constituent finding id via `explain_finding` and only
confirms the hypothesis when every one of them still resolves on disk
(`validator.check_finding_exists`).

The correlation itself is **repo-level co-occurrence, not a proven call-graph
path** — RepoMap's static call resolution has no local-variable type
inference (`db = TransactionDb(); db.method()` is an unresolved qualified
call), so a hard link from "this tool" to "this exact sink" isn't reliably
provable today. The hypothesis's reasoning says so plainly rather than
overclaiming; this is the honest boundary of what pattern-based analysis can
prove versus what an LLM can plausibly narrate from evidence.

## Audit record

Every run persists to `investigations` / `hypotheses` / `agent_actions` and is
replayable:

```
repomap investigate <repo> "Find broken access control vulnerabilities"
repomap investigation <id> --repo <repo>
```

The record contains: objective, family, plan, every tool call + args + result
summary, every hypothesis with evidence and status, rejected hypotheses with the
reason, confirmed findings, confidence, duration, budget used, LLM spec.

## Dynamic mode (`agent/react.py`, `investigate --dynamic`)

An alternative to the fixed-plan loop above: the LLM freely chooses which
tool to call next, based on everything observed so far, instead of following
`planner.py`'s template for the objective's family — closer to a general
coding agent's loop. This is a genuine architectural fork, not a strictly
better mode: the fixed-plan loop guarantees coverage of its family and never
lets the LLM decide *what* gets investigated; dynamic mode trades that
guarantee for flexibility, at real cost (one LLM call per step) and risk (a
weak model, or a vague objective, can spend its whole step budget without
reaching anything useful — see `docs/limitations.md`).

```
Thought (LLM) -> one of three actions:
  - call a tool (JSON args, LLM output, parsed defensively, one corrective
    retry on malformed JSON before giving up) -> Observation (real tool
    result via the SAME closed, read-only `agent/tools.py` allowlist the
    fixed-plan loop uses — no write, no code execution, no network)
  - hypothesize -> validated IMMEDIATELY (not deferred to the end) ->
    the outcome (confirmed / open / insufficient / rejected) becomes THAT
    turn's Observation, so the model sees whether its own lead held up
    before deciding what to do next — hypothesize a weak lead, get told
    it's `insufficient`, gather more evidence, hypothesize again
  - stop, optionally with any hypotheses not already recorded via
    `hypothesize` (a model that just dumps everything at the end still
    works — this is the legacy path, still fully supported)
  -> ... repeat, one real LLM call per turn, up to a 60-step hard ceiling
     regardless of the requested --budget ...
```

### Investigation state: memory, updates, and where to start

Three additions make the loop behave like it remembers the investigation
instead of only accumulating a transcript:

- **Dedup memory.** `ReActInvestigation._investigated` is a set of exact
  `tool:canonicalized-arguments` keys, populated after every real tool
  dispatch. Calling the same tool with the same arguments again is
  short-circuited with an "already checked this" Observation instead of
  silently re-executed — still consumes a budget step (a model that loops
  anyway just burns its ceiling, the existing safety net), but doesn't waste
  a real query. **Exact match only** — a semantically identical call with
  differently-ordered or reworded arguments isn't recognised as a repeat.
- **Hypothesis updates.** `hypothesize` accepts an optional `update_id`
  citing a hypothesis id the loop already returned. When present,
  `_merge_hypothesis` folds the new `finding_ids`/`locations` into the
  *existing* `Hypothesis` (old evidence kept, stale validation-check lines
  dropped, statement/`missing_evidence` replaced) and re-runs the same
  `_validate_one` every hypothesis goes through — "H1, now with the
  evidence that answers its missing_evidence" instead of a second,
  overlapping hypothesis for the same lead. An unrecognised `update_id`
  (stale, hallucinated) falls back to recording a new hypothesis rather
  than silently dropping the lead.
- **`missing_evidence`.** A hypothesis can carry a `missing_evidence: list[str]`
  field — the investigator's own note on what it still doesn't know.
  Purely narrative: `validator.py` never reads it and it never affects
  status, it just gives the loop (and a human reading the record) an
  explicit "what would confirm or rule this out" instead of only free-text
  `thought` reasoning.

**Where to start.** `get_investigation_priorities` (`agent/priority.py`,
`agent/tools.py`) is a read-only tool like any other — it re-runs signals
already trusted elsewhere (`validator.ID_PARAM_IN_PATH`,
`check_reaches_resource`/`check_reaches_external`, `check_no_authz`,
`check_ownership_verified`, and whether the file already has a
deterministic finding) and returns endpoints ranked by how many of them
fired, each with a `signals` list explaining why. It is explicitly an
**investigation-order hint, never a vulnerability score** — a low score
means fewer of these signals fired, not "safe," and it can never mark
anything confirmed or rejected. The system prompt suggests calling it
first for an open-ended objective, but nothing enforces that the model
does — dynamic mode's whole design trades guaranteed coverage for the
model's own judgment, and this is one more input to that judgment, not a
constraint on it.

A hypothesis's own validation logic is identical regardless of which of the
two paths produced it (`_build_hypothesis` + `_validate_one`, both called
immediately at creation — there's no separate end-of-run validation pass
anymore): one citing `finding_ids` is re-verified via
`validator.check_finding_exists` exactly like the fixed-plan path, and its
confidence is derived from the underlying `Finding`'s own confidence — never
the LLM's self-reported certainty. A hypothesis citing only `locations` (a
business-logic-shaped lead with no matching deterministic rule) can reach
`open` after its locations are verified on disk (`validator.check_location`)
— never `confirmed`. One citing neither is rejected outright as an
unanchored claim. Malformed LLM output, an unknown tool name, or bad
arguments become a synthetic error Observation and the loop continues or
stops gracefully — it never crashes. The system prompt also carries one
worked example (an IDOR-shaped investigation strategy), explicitly framed as
"adapt this, don't follow it blindly" — priming without turning into a rigid
template the model just replays regardless of the actual objective.

**Requires a real LLM.** Unlike every other optional RepoMap feature,
`ReActInvestigation` refuses to run on `NullLLM` (raises `ValueError`) rather
than silently falling back to the fixed-plan algorithm — there is nothing to
choose without a real provider, and a silent algorithm swap would be more
surprising than a clear refusal. Records persist to the same
`investigations`/`hypotheses`/`agent_actions` tables as the fixed-plan path
(`family="dynamic"`), so `repomap investigation <id>` replays either mode
uniformly; `agent_actions` gains `thought`/`observation_full` columns
(NULL for fixed-plan actions) since the full transcript is this mode's actual
audit value — its own `result_summary` ("3 item(s)") is too terse for a human
reviewing *why* the LLM went down a given path.

## Safety rules (enforced by construction)

1–5. No invented file / function / line / flow / finding — the investigator only
surfaces what `query.py` returns and `validator.py` verifies on disk. The one
exception is an `ai-lead`'s own *statement* text (rule 5a below) — the
`file:line` it's anchored to is never exempt from this.
5a. An LLM may originate a claim (`kind="ai-lead"`) **only** when it cites a
real `file:line` RepoMap verifies exists — a hallucinated location gets the
hypothesis rejected, not downgraded — and that claim can never rise above
`open`. No LLM output of any kind reaches `confirmed` without an independent
deterministic check behind it.
6. Facts, inferences, hypotheses and confirmed findings are distinct object
kinds with distinct statuses.
7. Every confirmed hypothesis cites `file:line` evidence.
8. Unverifiable ⇒ `insufficient`, not `confirmed`.
9. Deterministic tool results beat LLM memory — the LLM never sees raw files,
only tool JSON and, on explicit request, a bounded snippet.
10. No source modification.
11. Fully auditable (`agent_actions`).
