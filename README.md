# RepoMap

An **agentic security code-intelligence platform** in three layers:

```
AGENTIC     planner · investigator · hypotheses · validator · tools   (optional LLM)
SECURITY    Source/Sink/Sanitizer catalog · taint engine · rule engine ·
            security knowledge graph · dependency & secret analysis     (deterministic)
CORE        discovery · language detection · IR · analyzers · import/call
            graph · SQLite knowledge store · incremental cache          (deterministic)
```

The lower two layers are **fully deterministic** and independently usable. The
agent consumes them only through a stable tool API (`repomap/query.py`) and always
has a deterministic fallback — the LLM reasons and orchestrates, it is never the
source of truth.

## What it does

| Command | Deterministic? | Output |
|---|---|---|
| `repomap serve <repo>` | yes | local web dashboard — browse the analysis and run scans from a browser (stdlib HTTP server, binds `127.0.0.1`, no extra deps) |
| `repomap plan <repo>` | yes | the up-front triage decision: which files will be read/parsed, which are skipped (vendored / generated / minified / lockfile / binary / too-large) and why — **reads no file contents** |
| `repomap analyze <repo>` | yes | repository intelligence: symbols, imports, call graph, cycles, endpoints, security-relevant locations (Markdown + JSON + Mermaid) |
| `repomap security <repo>` | yes | SAST: tainted source→sink data-flow paths, evidence-backed findings (SQLi, command/code injection, path traversal, SSRF, open redirect, XSS, template injection, insecure deserialization, weak crypto, hardcoded secrets, missing authorization/IDOR), attack surface, dependencies, security knowledge graph |
| `repomap findings / attack-surface / dependencies / trace` | yes | focused queries over the last security run |
| `repomap ask <repo> "<question>"` | yes (LLM optional) | repository-grounded answer with evidence |
| `repomap investigate <repo> "<objective>"` | yes (LLM optional) | an auditable agentic investigation: plan → hypotheses → evidence → validation → confirmed findings |
| `repomap investigation <id>` | yes | replay a stored investigation |

Plus `status`, `languages`, `symbols`, `graph`, `clean`.

## Languages

Working analyzers: **Python** (stdlib `ast`), and via **Tree-sitter**:
JavaScript, TypeScript, Java, Go, Rust, C, C++, C#, PHP. Any other language is
recorded as file metadata (`status=unsupported`) and never crashes the scan.

## Install

```bash
cd repomap
pip install -e .
```

Python ≥ 3.10. Runtime deps: `tree-sitter` + `tree-sitter-language-pack`
(grammars cached on first use). SQLite is stdlib. **No LLM dependency in the core
or security layers.**

## Examples

```bash
repomap serve     ./myrepo                 # dashboard at http://127.0.0.1:8917
repomap analyze   ./myrepo
repomap security  ./myrepo
repomap plan      ./myrepo                 # what will/won't be read, and why
repomap findings  ./myrepo --severity high
repomap attack-surface ./myrepo
repomap trace     ./myrepo "HTTP input" "SQL execution"
repomap ask       ./myrepo "Where are authentication checks implemented?"
repomap investigate ./myrepo "Find broken access control vulnerabilities"
```

`repomap serve` is a single-file, dependency-free dashboard (stdlib `http.server`):
Overview · Triage · Files · Symbols · interactive Call graph · Endpoints /
attack surface · Findings (evidence chain + data-flow steps + highlighted
source) · Data flow · Dependencies · Secrets — and Analyze / Security-scan
buttons that run the deterministic pipeline and reload in place.

Sample `security` run (a small vulnerable Flask app):

```
sectest: 5 findings (critical:1 high:2 medium:2) | 3 flows (3 unsanitised) |
         3 endpoints (3 unguarded) | 1 secrets

[critical 0.90] command-injection  CWE-78  app.py:16
[high     0.95] sqli               CWE-89  app.py:10
[high     0.62] hardcoded-secret   CWE-798 app.py:24
[medium   0.90] open-redirect      CWE-601 app.py:22
[medium   0.50] missing-authorization CWE-862 app.py:7
```

## How the security engine works

- **Taint** (`taint.py`): intra-procedural tainted-identifier propagation to a
  fixpoint, plus shallow (≤3-hop) inter-procedural chaining across **resolved**
  call edges only. Sanitised flows are recorded and marked, never dropped.
  Certainty is `likely` / `possible` — never `proven`.
- **Rules** (`rules.py`): deterministic predicates over data-flow paths +
  structural context. Each `Finding` has an evidence chain of real `file:line`
  locations and a **confidence computed from evidence** (source known, sink
  known, complete path, no sanitiser, no authz, static certainty, test present).
- **Not a vulnerability oracle**: a finding is a *lead with evidence*. Flows
  through a detected sanitiser are `suppressed`; `missing-authorization` requires
  a parameterised route + a detected resource lookup + zero authz points.

## Scan triage & incremental analysis

`repomap` decides **what to read before it reads anything** (`plan.py`). For every
discovered path it classifies from the path + one `stat()` — no content read:

- **skip** — inside `vendor/` `third_party/` `node_modules/` … ; a lockfile
  (`package-lock.json`, `go.sum`, `Cargo.lock`, …); generated / minified output
  (`*.min.js`, `*_pb2.py`, `*.pb.go`, `*.generated.*`, `*.map`); a binary
  extension (images, archives, fonts, compiled objects, model weights, …); or
  larger than `--max-file-kb` (default 1500).
- **stub** — data / markup / config with no analyzer (kept for the security
  layer's manifest + secret scan, never parsed).
- **analyze** — real source with an analyzer, within budget.

`repomap plan <repo>` prints this decision. `--include-vendored` overrides the
vendored-dir skip.

Then, per analysed file:

1. **stat fast path** — unchanged `(size, mtime)` ⇒ rehydrate the cached IR;
   the file is never opened or hashed.
2. **content-hash fast path** — one `read_bytes()`, hash in memory; matches the
   stored hash ⇒ rehydrate (and the mtime is refreshed so step 1 hits next time).
3. **parse** — only now. `--jobs N` parses across N processes (`0` = one per
   CPU); it engages only above ~200 files to parse and falls back to a
   deterministic serial pass on any pool error.

## SQLite knowledge store

One file (`.repomap/repomap.db`). Parse-layer tables (`files` cache + `symbols`,
`imports`, `calls`, `endpoints`, `security_locations`, `assigns`) plus
security-layer tables (`data_flow_paths`, `findings`, `finding_evidence`,
`dependencies`, `secret_locations`, `auth_points`, `db_operations`,
`external_services`, `tests`, `security_graph_*`) and agent tables
(`investigations`, `hypotheses`, `agent_actions`). Content-hash incremental cache;
`analyzer_version` / `PIPELINE_VERSION` / `TAINT_VERSION` / `RULES_VERSION`
invalidation; multi-repo, multi-run.

## Docs

`docs/architecture-current.md` · `architecture-future.md` · `roadmap.md` ·
`ir.md` · `security-engine.md` · `taint-analysis.md` · `security-rules.md` ·
`agent-architecture.md` · `agent-tools.md` · `dependency-analysis` (in
`security-engine.md`) · `evaluation.md` · `performance.md` ·
`ai-memory-tools-survey.md`.

## Layout

```
repomap/
  core.py            pipeline: discover → triage → analyze (cache|parse) → graph → [security] → store → model
  model.py           the Common IR (parse-layer + security-layer entities)
  plan.py            up-front scan triage (read/skip/ignore decision, no content read)
  discovery.py languages.py hashing.py
  analyzers/         base · registry · python_ast · treesitter · specs   (only place with per-language code)
  graph.py           import graph · call resolution · cycles
  catalog.py         Source/Sink/Sanitizer patterns
  taint.py           data-flow / taint engine
  rules.py confidence.py   rule engine + evidence-based scoring
  secrets.py deps.py        secret + dependency-manifest analysis
  securityscan.py    security-layer orchestrator
  secgraph.py        security knowledge graph
  query.py           the stable read-only tool API
  server.py  web/    `repomap serve` — stdlib HTTP dashboard + single-file UI
  ask.py             deterministic grounded Q&A
  report_json.py report_md.py report_security.py
  agent/            llm · tools · planner · hypotheses · validator · investigator
  cli.py
tests/              50 tests · fixtures/poly (mixed-language) · fixtures/security/<lang>/{vulnerable,safe}
```
