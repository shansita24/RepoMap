# Agentic layer (`repomap/agent/`)

Reaches RepoMap **only** through `repomap/query.py` (wrapped as tools in
`agent/tools.py`). Fully deterministic without an LLM; an optional
`LLM` (`agent/llm.py`, default `NullLLM`) re-ranks candidate lists and writes the
closing prose — it can neither add a fact nor change a validation result.

## LLM providers (`agent/llm.py`)

Open-source-model-first, per the project's own design goal — an agentic layer
on top of deterministic findings, using an open-source model either local or
via an API:

| `--llm` spec | Provider | Needs |
|---|---|---|
| *(omitted)* / `null` / `none` / `off` | `NullLLM` | nothing — fully deterministic, the default |
| `ollama:<model>` | `OllamaLLM` — a model running **locally** via [Ollama](https://ollama.com) | Ollama running (`OLLAMA_HOST`, default `http://localhost:11434`); no API key, no network beyond localhost |
| `api:<model>` | `OpenAICompatLLM` — any OpenAI-compatible `/chat/completions` API | env `REPOMAP_LLM_BASE_URL` (e.g. Groq's `https://api.groq.com/openai/v1`, Together.ai, Fireworks, OpenRouter, or a local vLLM/llama.cpp server in OpenAI-compat mode) + `REPOMAP_LLM_API_KEY`; unset -> `NullLLM` |

Both use stdlib `urllib` only (no new dependency) and **never raise** — an
unreachable host, timeout, or unparseable response degrades that one call to a
deterministic fallback (identity ranking / a templated summary noting the LLM
didn't return a usable response), exactly like every other opt-in tier in
RepoMap. Verified live against a real local model (`ollama pull qwen2.5:0.5b`)
narrating a real attack chain — see `llm-agent-attack-chain` below. A larger
model narrates far more reliably than a 0.5B one; the architecture doesn't
change, only response quality does.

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

`llm-agent-attack-chain` · `broken-access-control` · `injection` · `secrets` ·
`ssrf` · `general-audit`. Classified from keywords (checked in this order —
"prompt injection" must route to the LLM family before the generic
`injection` family's bare "inject" substring can claim it); each has a fixed
step template. The plan is data — the investigator may stop early; an LLM may
reorder candidates within a step.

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
