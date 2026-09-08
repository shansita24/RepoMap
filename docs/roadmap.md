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
| **7** | Hybrid retrieval + semantic memory | `sqlite-vec` `vec0` table in `repomap.db`; embed functions/classes/endpoints/findings; hash-gated re-embed; retrieval order structured→exact→semantic→LLM; `docs/{memory,retrieval}.md`. Optional backend swap to LanceDB/Qdrant. | **planned** |
| **8** | Validation / sandbox | `agent/sandbox.py` — `run_tests`, `run_targeted_test`, `run_static_rule` in an isolated subprocess with resource limits, network off, cwd-scoped; opt-in. Static analysis unaffected when absent. | **planned** |
| **9** | Advanced dependency intelligence | transitive resolution per ecosystem; OSV/CVE lookup (external data, cached); reachable-vulnerable-symbol correlation. | **planned** |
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
