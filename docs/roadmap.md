# RepoMap → Agentic Security Platform — roadmap

Each phase: inspect → design → implement → test → benchmark → document → integrate.
`pytest` green after every phase.

| Phase | Scope | Deliverables | Status |
|---|---|---|---|
| **1** | Strengthen core for security | IR: `Assign`, `DataFlowStep/Path`, `Finding`, `Dependency`, `SecretLocation`, `AuthPoint`, `DbOperation`, `ExternalService`, `TestCase`; `Call.args`; Python + tree-sitter emit assigns/args; store tables; version bumps; `docs/ir.md` | **done** |
| **2** | Deterministic taint engine | `catalog.py` (Source/Sink/Sanitizer), `taint.py` (intra-proc fixpoint + ≤3-hop inter-proc via resolved edges), `DataFlowPath` output, over-approximation flags, `docs/taint-analysis.md` | **done** |
| **3** | Security rule engine | `rules.py` + rules: sqli, command-injection, path-traversal, code-eval, insecure-deserialization, ssrf, open-redirect, weak-crypto, hardcoded-secret, missing-authorization/IDOR-lite; evidence-based `confidence.py`; `docs/security-rules.md` | **done** |
| **3.5** | Security context discovery | `secrets.py`, `deps.py`, auth/authz/db/external-service/test discovery in `securityscan.py`; `docs/dependency-analysis.md` | **done** |
| **4** | Security knowledge graph | `secgraph.py` — nodes + typed edges over the IR; graph queries (endpoints without authz, input→sink paths, admin endpoints, dangerous ops); Mermaid security graph | **done (v1)** |
| **5** | Query / tool API | `repomap/query.py` — all `get_*` / `trace_*` / `find_*` / `explain_*` tools; stable compact JSON; `docs/agent-tools.md` | **done** |
| **6** | Single security agent | `agent/` package: planner, hypotheses, confidence, validator, investigator (Observe→…→Stop, budgeted, auditable), `NullLLM` default; `repomap investigate` / `investigation`; `docs/agent-architecture.md` | **done (deterministic; LLM-pluggable)** |
| **7** | Hybrid retrieval + semantic memory | `sqlite-vec` `vec0` table in `repomap.db` (`repomap/memory.py`); embeds symbols/endpoints/findings; hash-gated re-embed (per-item text hash); local `fastembed` ONNX embedder by default + a dependency-free `hash` embedder; retrieval order structured→exact→semantic (LLM still optional in `ask`); `analyze --memory`, `repomap recall`; `docs/memory.md`. Backend swap to LanceDB/Qdrant still open. | **done (local, opt-in)** |
| **B** | Breadth fallback tier | `repomap/analyzers/ctags.py` — Universal Ctags for every code language without an exact analyzer (~40 ids); symbols only; auto-detected, degrades to `unsupported` when absent. | **done** |
| **C** | Precise overlay tier | `repomap/scip.py` + dependency-free `repomap/_scip_proto.py` — opt-in `analyze --scip`; runs installed SCIP indexers, ingests `index.scip` into `scip_*` tables + `model["scip"]` (precise defs, `resolved` calls/imports); heuristic graph untouched. | **done** |
| **11a** | External scanner ingestion | `repomap/external/` — Semgrep (bundled offline rule pack), Bandit, Gitleaks adapters behind one `ExternalScanner` interface; normalized into `Finding` with engine-namespaced `rule_id` + a shared `category`; `external/dedup.py` merges/corroborates against native findings (capped confidence bump, native stays primary); `security --external [engines]`, diagnostics in `security.external` + report §8b; `docs/external-scanners.md`. | **done (semgrep + bandit + gitleaks; OSV-Scanner/Trivy still open)** |
| **7'** | Coverage evaluation harness | Labelled fixtures (`vulnerable/safe/sanitized/ambiguous/unresolved` + `labels.json`) and a metrics runner: precision/recall/FP-rate/FN-rate, source/sink/call-resolution accuracy, **native vs. external vs. corroborated** breakdown, cost/latency per engine. | **planned** — the "best immediate next" work now that ingestion exists |
| **8** | Validation / sandbox | `agent/sandbox.py` — `run_tests`, `run_targeted_test`, `run_static_rule` in an isolated subprocess with resource limits, network off, cwd-scoped; opt-in. Static analysis unaffected when absent. | **planned** |
| **9** | Advanced dependency intelligence | `repomap/osv.py` — opt-in `security --osv` queries osv.dev (`querybatch` + capped per-vuln detail lookups) for each declared, versioned dependency; surfaces CVE/GHSA/PYSEC ids as findings (`osv:<id>`, `category="vulnerable-dependency"`, severity from CVSS when OSV provides one). Stdlib `urllib` only, no new dependency. **The only network call in RepoMap** — off by default, never enabled by the dashboard's "maximum coverage" preset. Still open: transitive resolution per ecosystem (today only declared/direct deps from the manifest are checked) and reachable-vulnerable-symbol correlation. | **done (direct-dependency OSV lookup); transitive resolution + reachability still open** |
| **12** | LLM-agent attack surface | `llm-excessive-agency` rule (`rules.py`) + LangChain/`@tool` detection (`analyzers/python_ast.py`) — models an agent "tool" as an `Endpoint` (`framework="langchain-tool"`) and flags one whose handler takes an identifier-shaped parameter with no authorization check, mapped to OWASP GenAI/LLM Top 10 LLM08:2025-Excessive Agency + CWE-862. Verified against a real prompt-injection CTF target (a LangChain tool with an unchecked `userId` argument feeding a raw SQL query — both the excessive-agency finding and the pre-existing `sqli` finding now fire, corroborated by Bandit). Python only; not attempted: prompt-injection-specific detection (LLM01) or JS/TS agent frameworks. | **done (Python, one rule)** |
| **10** | Multi-agent orchestration | `agent/orchestrator.py` — Recon / SAST / Dependency / Analyst / Validation agents sharing one knowledge layer; dedup + conflict resolution + merged report. **Not before 1–6 stable.** | **planned** |

## Evaluation (cross-cutting, Phase 3 onward)

`tests/fixtures/security/<lang>/{vulnerable,safe,sanitized,ambiguous,unresolved}/`
per language + `evaluation/` harness computing precision / recall / FP-rate /
FN-rate / source-detection / sink-detection / call-resolution / taint-path
accuracy. `docs/evaluation.md`.

## Determinism guarantee (unchanged through all phases)

`repomap analyze` and `repomap security` never call an LLM and produce
byte-stable output (modulo timestamps). Agentic commands degrade to deterministic
behaviour without `--llm`.
