# RepoMap — target architecture (Agentic Security Code Intelligence Platform)

Three layers. The lower two are **fully deterministic** and independently usable.
The top layer is optional orchestration/reasoning; it consumes the lower layers
only through a stable tool API and always has a deterministic fallback.

```
┌─────────────────────────────────────────────────────────────┐
│  AGENTIC LAYER            repomap/agent/                     │
│  planner · investigator (Observe→Plan→Retrieve→Hypothesize  │
│  →Investigate→Evidence→Validate→Confidence→Stop) ·          │
│  hypotheses · confidence · validator · memory · llm(opt.)   │
│  → uses ONLY repomap/query.py tools                         │
├─────────────────────────────────────────────────────────────┤
│  SECURITY LAYER          repomap/{catalog,taint,rules,      │
│                          secrets,deps,securityscan,         │
│                          secgraph,report_security}.py       │
│  Source/Sink/Sanitizer catalog · intra+shallow-inter-proc   │
│  taint engine · deterministic rule engine (SQLi, cmd-inj,   │
│  path-traversal, SSRF, code-eval, deserialization, open-    │
│  redirect, weak-crypto, hardcoded-secret, missing-authz)    │
│  · auth/authz/db/external-service/test discovery ·          │
│  dependency manifest parsing · security knowledge graph     │
│  → produces Finding[] with evidence + confidence            │
├─────────────────────────────────────────────────────────────┤
│  REPOMAP CORE            repomap/{model,discovery,languages, │
│                          analyzers,graph,store,report_*}.py │
│  discovery · language detection · IR · analyzers · import/   │
│  call graph · cycles · SQLite knowledge store · cache       │
│  → produces deterministic repository intelligence           │
└─────────────────────────────────────────────────────────────┘
```

## IR extensions (Phase 1)

Added to `model.py`, all with `id`/`file`/`line`/`language`/provenance, all
JSON-serialisable and cached in `FileAnalysis`:

| Entity | Purpose |
|---|---|
| `Assign` | one value definition: `func`, `target`, `rhs` (text), `rhs_names` (identifiers referenced), `rhs_call` (callee_expr if RHS is a call), `line`. Emitted by analyzers. |
| `Param` binding | reuse `Symbol.params`; the taint engine treats handler params as seeds. |
| `DataFlowStep` | one hop in a path: `kind` (source/assign/arg/return/param/sink/sanitizer), `symbol`, `expr`, `file`, `line`. |
| `DataFlowPath` | ordered `DataFlowStep[]` + `source_category`, `sink_category`, `sanitized` (bool), `crosses_functions` (int hops), `confidence`, `id`. |
| `Finding` | `rule_id`, `title`, `severity`, `confidence`, `cwe`, `owasp`, `endpoint`, `file`, `line`, `source`, `sink`, `path` (DataFlowPath id), `evidence[]`, `reasoning`, `validation`, `remediation`, `related_tests[]`, `status`. |
| `Dependency` | `ecosystem`, `name`, `version`, `direct`, `manifest`, `line`. |
| `SecretLocation` | `file`, `line`, `kind`, `evidence` (**redacted**), `entropy`. |
| `AuthPoint` | `kind` (authn/authz/guard/role-check/ownership-check), `mechanism` (jwt/session/oauth/rbac/decorator/middleware), `symbol`, `endpoint?`, `file`, `line`. |
| `DbOperation` | `kind` (query/exec/raw/orm), `library`, `symbol`, `file`, `line`, `raw_sql` (bool). |
| `ExternalService` | `kind` (http/graphql/queue/cloud/webhook), `target` (url/host if static), `method`, `symbol`, `file`, `line`. |
| `TestCase` | `kind` (unit/integration/security/api), `name`, `file`, `line`, `covers` (symbol/endpoint ids, best-effort). |

`Call` gains `args: list[str]` (raw text per argument) — small, backward-compatible.

## New modules

| Module | Contents |
|---|---|
| `catalog.py` | Structured `Source` / `Sink` / `Sanitizer` records: `{id, category, subcategory, language, framework, pattern (regex), confidence}`. Loadable/extensible. `security.py` becomes a thin wrapper. |
| `taint.py` | `run(files, endpoints, symbols, call_edges, catalog) → (paths, nodes, edges)`. Intra-procedural tainted-identifier propagation to fixpoint per function; shallow (≤3 hop) inter-procedural chaining via **resolved** call edges only. Sanitizer on a path → `sanitized=True` (flow still recorded, not silently dropped). Over-approximation flagged per path. |
| `rules.py` | `Rule` protocol + registry. Each rule is a deterministic predicate over `DataFlowPath` / `SecurityLocation` / `Endpoint` + graph, emitting `Finding` with evidence + a **confidence computed from evidence** (source known, sink known, complete path, no sanitizer, no authz, static certainty, test present). |
| `secrets.py` | Regex + entropy secret detection over file bytes; redaction; config-file discovery. |
| `deps.py` | Manifest parsers: `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`, `*.csproj`, `composer.json` → `Dependency[]` + dependency graph. Architecturally ready for OSV lookup (not embedded). |
| `securityscan.py` | Orchestrates the security layer: run catalog scan → taint → auth/db/external/test discovery → deps/secrets → rules → security graph. Returns a `SecurityModel` dict. Deterministic. |
| `secgraph.py` | Security knowledge graph: nodes (Endpoint, Function, Source, Sink, DbOp, ExternalService, AuthPoint, Dependency, Finding) + typed edges (handles, calls, taints, reaches, guards, queries). Query helpers. |
| `query.py` | The **tool API** — pure functions over the `Store`: `search_symbols`, `get_symbol`, `get_file`, `get_function`, `get_callers`, `get_callees`, `get_imports`, `get_dependents`, `get_endpoints`, `get_security_locations`, `get_sources`, `get_sinks`, `trace_dataflow`, `find_source_sink_paths`, `get_authentication_points`, `get_authorization_points`, `get_database_operations`, `get_external_services`, `get_dependencies`, `get_tests`, `get_findings`, `explain_finding`. Returns compact JSON, never raw files unless asked. |
| `report_security.py` | Security Analysis Report (Markdown): exec summary → risk summary → attack surface → authn/authz → data flow → dependencies → findings (each with flow diagram, evidence refs, confidence, remediation). |
| `agent/tools.py` | Thin wrappers around `query.py` with JSON schemas — the agent's only interface to RepoMap. |
| `agent/planner.py` | Objective → ordered plan; adapts on findings. Deterministic default plans per objective family (broken-access-control, injection, secrets, ssrf, general-audit). |
| `agent/hypotheses.py` | `Hypothesis` (statement, target, evidence[], status ∈ {open, confirmed, rejected, insufficient}). Never forces a conclusion. |
| `agent/confidence.py` | Evidence → score (0–1) + band. Same scorer used by `rules.py`. |
| `agent/validator.py` | Deterministic checks first (does the source/sink/path/endpoint/authz/test actually exist in the store?), then optional LLM reasoning. |
| `agent/investigator.py` | The Observe→…→Stop loop. Budgeted. Emits an **investigation record** (plan, tool calls, hypotheses, evidence, rejected, findings, confidence, duration) → `investigations` / `hypotheses` / `agent_actions` tables. Runs fully deterministically; an optional `llm` steers hypothesis generation/prioritisation when configured. |
| `agent/llm.py` | Provider-agnostic client interface + a `NullLLM` default (deterministic mode). No hard dependency. |
| `agent/memory.py` | Repository memory (durable facts) vs investigation memory (per-run, traceable). Hallucinated facts never promoted to repository memory. |

## Store extensions

New tables (all `repo_id`-scoped, rebuilt per security run like the existing
derived tables): `assigns`, `data_flow_paths`, `data_flow_steps`, `findings`,
`finding_evidence`, `dependencies`, `secret_locations`, `auth_points`,
`db_operations`, `external_services`, `tests`, `security_graph_nodes`,
`security_graph_edges`, `investigations`, `hypotheses`, `agent_actions`,
`embeddings` (Phase 7, optional).

Cache key unchanged for `files`. New invalidation dimensions in `meta`:
`security_rules_version`, `taint_version`, `embedding_version` — a bump forces
the security pass to recompute (the *parse* cache is untouched).

## CLI (added; existing preserved)

```
repomap security      <repo> [--format md,json] [-o …]     deterministic SAST
repomap findings       <repo> [--severity high] [--rule sqli]
repomap attack-surface <repo>
repomap dependencies   <repo>
repomap trace          <repo> "<source>" "<sink>"          deterministic path search
repomap ask            <repo> "<question>"                 grounded Q&A (det. + opt. LLM)
repomap investigate    <repo> "<objective>" [--budget N] [--llm …]
repomap investigation  <id>                                audit record
```

`repomap analyze` stays exactly as-is (core only, no security pass).

## Determinism contract

| Command | LLM | Deterministic? |
|---|---|---|
| `analyze` | never | yes |
| `security`, `findings`, `attack-surface`, `dependencies`, `trace` | never | yes |
| `ask` | optional | yes without `--llm` (template answers from `query.py`) |
| `investigate` | optional | yes without `--llm` (fixed plans + rule engine); LLM only re-orders/prunes hypotheses, never invents facts |

## Non-goals (explicitly not this architecture)

- "LLM reads the repo and writes a security report." The LLM never sees raw
  files except targeted snippets it explicitly requests via a tool.
- The agent manipulating DB tables directly. It goes through `query.py`.
- Embedding a CVE database in source. `deps.py` is *ready* for OSV; the data
  stays external.
- Multi-agent orchestration before the single-agent loop + Phases 1–6 are stable.
