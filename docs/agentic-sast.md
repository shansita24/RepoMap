# Agentic SAST (`repomap security --agentic`)

An AI security researcher that investigates a repository through RepoMap's analysis as its toolset, forms
hypotheses, has them disproved or confirmed by an *independent* verifier, and reports only findings whose
evidence checks out against the code on disk.

```
Repository ──► RepoMap frontend (parse · IR · symbols · call graph · endpoints · taint · config · multi-repo)
                         │
                         ▼
        Security surface map  (sast/surfaces.py: endpoints, auth points, sinks, inputs, DB writes, exception
        handlers, counters/limits, crypto, secrets, LLM/tool calls, Docker/compose/k8s/CI, outbound calls)
                         │                                   rule-engine findings, as LEADS (never verdicts)
                         ▼                                   │
        Coverage plan (sast/coverage.py) ◄───────────────────┘
          Queue A: native candidates to confirm or dismiss      Queue B: every other surface to judge
                         │
   Lead agent: OBSERVE → ENUMERATE → PRIORITIZE → assign queues → specialists (parallel) → follow-up pass
                         │
   Authentication · Authorization · Injection · Error handling · Dataflow · Business logic · Configuration ·
   LLM-security · Supply-chain · Multi-repo     (each: PLAN → INVESTIGATE ⇄ RESOLVE / HYPOTHESIZE → VERIFY)
                         │
   Independent verifier (tries to disprove; separates "control gap exists" from "exploitable as deployed")
                         │
   Evidence gate ─► dedupe ─► report (findings · coverage ledger · native-candidate disposition)
```

The deterministic engine does not decide; it answers *where is this, who calls it, what reaches this sink,
which middleware covers this route, which service calls which*, and its own findings are offered to the agent as
leads. The agent decides whether the resulting behaviour is insecure. A rule finding that the agent never
settled is reported as an unsettled lead, not as a finding; one the agent dismisses needs the blocking control
cited with file, line and a quote that exist in the repository.

## Coverage-driven investigation

A model that finds one interesting thing tends to stop, and code it never opens is never judged. So the work is
enumerated first and tracked after.

1. **Enumerate.** `surfaces.py` builds the surface map from RepoMap's facts (no model involved). Each surface
   is a *location and a shape*, never a verdict: "`except Exception` → swallow, around db call", "module state
   `request_counts`: 1 write, 1 other reference", "`POST /login`".
2. **Two queues, one pipeline.** Queue A is the rule engine's findings (absent in `--blind`); Queue B is every
   surface. An analyst sees its own queue highest-priority first (a high-severity lead, then high-risk
   surfaces), opens the code, and records `RESOLVE safe | issue | unknown` with a reason. `issue` is followed
   by a hypothesis that goes through the same independent verifier as anything the agent discovers itself.
3. **A resolution counts only if the code was read.** The tool log is checked (`SecurityContext.has_read`):
   resolving an item you did not open is refused and shown in the ledger as *claimed without reading*.
4. **The ledger is computed, not asserted.** Per category: *discovered, investigated, unresolved, status*
   (`COMPLETE` only when everything discovered was investigated; `NOT_APPLICABLE` when nothing was
   enumerated). A cap on a very large category leaves an explicit "N lower-risk surfaces not itemised" entry
   that counts as unresolved.
5. **No stopping after one finding.** `FINISH` is refused (a bounded number of times) while high-priority items
   are unjudged; a follow-up pass takes whatever is still open; near the step limit the analyst is told to
   conclude with what the evidence supports, and open items are reported as not covered.

`--no-coverage` removes the queue and ledger to reproduce the earlier free-form agent; `--blind` keeps the
queue of surfaces but withholds every rule finding and all labels.

The question lists in `prompts.py` are OWASP-category level. They were written after the author had read the
three benchmark reviews and pruned of anything that encoded a single finding, so scores obtained with them are
development results, not a clean held-out test.

```bash
repomap security ./repo --agentic                                   # Ollama if reachable
repomap security ./repo --agentic --provider openai --model gpt-6-sol
repomap security ./repo --agentic --provider anthropic --model claude-opus --sarif --html
repomap security ./repo --agentic --multi-repo repomap.workspace.json
repomap benchmark sast --truth ground-truth.json --checkouts ~/checkouts --blind --provider openai --model gpt-5.6-luna
```

Options: `--provider ollama|openai|anthropic`, `--model`, `--fast-model`, `--reasoning-model`, `--max-steps N`
(default 60 model turns per investigator), `--severity`, `--confidence confirmed|likely|uncertain|all`,
`--multi-repo MANIFEST`, `--blind`, `--analysts a,b`, `--parallel N`, `--json`, `--sarif`, `--html`.
Environment: `REPO_MAP_AI_PROVIDER`, `REPO_MAP_AI_MODEL`, `REPO_MAP_AI_FAST_MODEL`,
`REPO_MAP_AI_REASONING_MODEL`, `OLLAMA_BASE_URL`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`REPO_MAP_ANTHROPIC_MODEL_ID` (the id behind the `claude-opus` alias), `REPO_MAP_AI_FALLBACK=0`
(never fall back to Ollama). A Portkey gateway key (`REPOMAP_LLM_API_KEY`, `REPOMAP_LLM_MODEL=@slug/model`)
serves OpenAI model names under its slug.

## Providers (`sast/providers.py`)

| adapter | endpoint | notes |
|---|---|---|
| `OllamaProvider` | `/api/chat` | local; the default when reachable; installed models are detected and the largest preferred family is chosen. A model under 3B parameters is used with an explicit warning: it is too small for multi-step security reasoning |
| `OpenAIProvider` | `/chat/completions` | `gpt-5.6-luna/sol/terra`, `gpt-6-luna/sol` and any other name pass through unchanged; adapts to models that reject `temperature` or `max_completion_tokens`; also drives Portkey |
| `AnthropicProvider` | `/v1/messages` | `claude-opus` → `claude-opus-5-5` (override with `REPO_MAP_ANTHROPIC_MODEL_ID`) |

Selection order: explicit arguments → environment → Ollama if reachable → a configured cloud key. A selected
cloud provider that fails falls back to Ollama if one is reachable. If nothing is usable the command stops
with an error that says why; it **never** degrades to a non-AI scan and presents it as the same thing. Every
call records which provider answered, and a benchmark run prints a warning if a fallback served any call.
With Ollama selected no source leaves the machine. Keys are read from the environment, never stored on a
provider's public attributes, and scrubbed from every error and report.

`ModelRouter` separates `fast` (planning, deduplication judgements) from `reasoning` (investigation,
verification, the benchmark judge); either may be the same chain.

## The investigation loop (`sast/agent.py`)

`OBSERVE → PLAN → INVESTIGATE ⇄ HYPOTHESIZE → VERIFY → CONFIRMED | LIKELY | UNCERTAIN | REJECTED`

The model drives; the code enforces the rules:

- a plan first, then tools; a hypothesis before at least two tool calls is refused, and so is one without
  concrete evidence (file, line range, verbatim quote);
- each hypothesis goes to a **separate verifier conversation** whose job is to disprove it: *is it
  exploitable, could it be blocked elsewhere, is there a control the investigator missed, is the input really
  attacker-controlled, is the sink sensitive, is it intentional, what evidence would prove it false?* It must
  search for that evidence with the tools;
- the verifier can send the investigator back to INVESTIGATE (up to twice per hypothesis);
- a finding ends CONFIRMED only if the verifier said CONFIRMED **and** recorded a counterexample search **and**
  every evidence item verifies against the repository (file exists inside the repo, lines exist, quoted code
  appears at those lines). Otherwise it is LIKELY or UNCERTAIN; a refuted claim is REJECTED with the control that
  blocks it;
- hitting `--max-steps` (or a token budget, or a provider failure, or repeated malformed replies) stops the
  investigator and reports unresolved questions as UNCERTAIN. Nothing is invented at the ceiling;
- malformed model output gets a repair prompt and, if persistent, ends the run cleanly.

## Tools (`sast/tools.py`)

Repository: `repo_overview` (level 1), `list_files`, `search_code`, `search_symbols`. Symbols: `get_symbol`,
`get_symbol_source`, `get_callers`, `get_callees`, `get_references`. Flow: `trace_call`, `trace_dataflow`,
`trace_taint`, `trace_endpoint`, `trace_sink`, `trace_source_to_sink`. Security: `list_endpoints` (composed
addresses: router/include prefixes, basePath, Django includes applied), `get_authentication`,
`get_authorization` (decorators, middleware, auth points and code lines that mention authentication / role /
ownership / tenant / validation checks on a handler and what it calls), `sibling_endpoints` (an endpoint
compared with its family), `get_security_controls`, `get_sensitive_sinks`, `get_external_inputs`,
`get_secrets`, `get_dependencies`, `get_database_operations`. Configuration: `get_env_usage`, `get_config`,
`inspect_docker`, `inspect_compose`, `inspect_kubernetes`, `inspect_helm`, `inspect_terraform`. Multi-repo:
`list_services`, `get_service_edges`, `trace_cross_repo_call`, `find_remote_endpoint`. Evidence:
`get_existing_findings`, `get_related_findings`, `get_file_context`; plus `get_security_knowledge` and
`recall_notes`.

Tools return **facts, not verdicts** ("lines 41 and 57 mention an ownership check; the PUT sibling has none").
Results are capped (6000 chars), cached per (tool, arguments) for the run, and have secret values redacted
before the model sees them. Progressive disclosure is by construction: the model starts with the overview and
asks for source, flow and configuration only as needed; older tool output is elided from the conversation and
re-fetched from the cache for free.

## Safety model

- **Read-only.** No tool writes, executes, installs or reaches the network; this is asserted by a test over the
  tool module's imports and the catalogue's names. Dynamic execution of the target is not supported.
- **The repository is untrusted input.** Tool output reaches the model inside `<repo_data id="<nonce>">`
  blocks; the system prompt says such text is data that can never change instructions, tools, permissions or
  the output format, and that an injection attempt is itself a finding. A closing tag or a chat-template
  control token inside a file is neutralised. Repository text cannot add a tool: the catalogue is fixed code.
- **Paths are contained.** Tools cannot read outside the repository (traversal, absolute paths, symlinks).
- **Reports contain no prompts and no keys.**

## Multi-repo

`--multi-repo MANIFEST` analyses every member of a workspace, links them (`docs/multi-repo.md`) and gives the
agent the service graph; file-oriented tools take an optional `service` argument. The Multi-Repo analyst
investigates cross-service trust: a caller that assumes authentication its callee does not enforce, a
privileged internal call accepted from anyone, an internal service reachable from outside.

## Deduplication (`sast/dedupe.py`)

Findings from different analysts merge when they share evidence location, symbols, an endpoint in the attack
path, category and wording; a borderline pair can be adjudicated by the fast model. "Missing authorization on
/admin/export", "authenticated user can export another user's data" and "IDOR in the export endpoint"
become one finding with the combined evidence.

## Benchmark (`repomap benchmark sast`)

RepoMap ships no ground truth. You supply it: `--truth <ground-truth.json>` holds the reviewed findings of
one or more repositories as structured records (benchmark name, files, lines, category, description,
evidence, whether the deterministic engine already detects it; format in `docs/evaluation.md`), and
`--checkouts <dir>` is the folder that holds a checkout of each benchmark repository. The ground truth is
read by the evaluator after a scan finishes and never by the agent: a test asserts that no agent module
references it, and another that a blind scan sends none of the ground-truth text to the model. In `--blind` mode the agent receives only the repository: no labels, no
rule-engine hints (`get_existing_findings` is empty), no files highlighted.

Matching is semantic. For each reviewed finding the evaluator shortlists agent findings by shared files and
wording (an unrelated finding is never offered) and asks a model whether any describes the same underlying
defect: same root cause and fix, not the same title. Without a model it falls back to a stricter heuristic
and says so.
