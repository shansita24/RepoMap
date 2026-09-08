# Agentic layer (`repomap/agent/`)

Reaches RepoMap **only** through `repomap/query.py` (wrapped as tools in
`agent/tools.py`). Fully deterministic without an LLM; an optional
`LLM` (`agent/llm.py`, default `NullLLM`) re-ranks candidate lists and writes the
closing prose — it can neither add a fact nor change a validation result.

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

## Objective families (`agent/planner.py`)

`broken-access-control` · `injection` · `secrets` · `ssrf` · `general-audit`.
Classified from keywords; each has a fixed step template. The plan is data — the
investigator may stop early; an LLM may reorder candidates within a step.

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

## Safety rules (enforced by construction)

1–5. No invented file / function / line / flow / finding — the investigator only
surfaces what `query.py` returns and `validator.py` verifies on disk.
6. Facts, inferences, hypotheses and confirmed findings are distinct object
kinds with distinct statuses.
7. Every confirmed hypothesis cites `file:line` evidence.
8. Unverifiable ⇒ `insufficient`, not `confirmed`.
9. Deterministic tool results beat LLM memory — the LLM never sees raw files,
only tool JSON and, on explicit request, a bounded snippet.
10. No source modification.
11. Fully auditable (`agent_actions`).
