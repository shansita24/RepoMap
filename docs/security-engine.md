# The security layer

Deterministic. No LLM, no network. Entry point: `analyze_repo(..., security=True)`
→ `securityscan.run(files, graphs, repo)` → `SecurityModel` dict, also persisted
to the knowledge store and rendered by `report_security.py`.

```
IR (files) + graphs
   │
   ├─ catalog.py        Source / Sink / Sanitizer regex catalog (per language, per framework)
   ├─ security.scan()   → SecurityLocation[]  (points of interest — unchanged from v0.2)
   ├─ taint.run()       → DataFlowPath[]      (intra + ≤3-hop inter-procedural)
   │    + _dynamic_query_flows()  taint-free "dynamically built SQL" signal
   ├─ context discovery (in securityscan.py):
   │    AuthPoint[]  (decorators + call patterns, associated to endpoints)
   │    DbOperation[]  ExternalService[]  TestCase[] (covers = referenced symbols)
   ├─ deps.parse()      → Dependency[]  (9 manifest formats)
   ├─ secrets.scan_file() → SecretLocation[]  (regex + entropy, redacted)
   ├─ rules.evaluate()  → Finding[]   (evidence-based confidence)
   └─ secgraph.build()  → security knowledge graph (nodes + typed edges + Mermaid)
```

## Catalog (`catalog.py`)

`Pattern{id, category, subcategory, regex, confidence, languages, framework}`.
Three lists: `SOURCES`, `SINKS`, `SANITIZERS`. Matched case-insensitively against
an *expression string* (`Call.callee_expr`, an assignment RHS, an argument text).
Extend by appending to the lists or `Catalog(extra=[...])`.

- **Sources**: HTTP params/body/headers/cookies (Flask, Django, FastAPI, Express,
  Spring, Gin/Echo, ASP.NET, PHP superglobals), env vars, CLI args, file uploads,
  deserialised input.
- **Sinks**: sql-execution, command-execution, code-eval, path-traversal,
  file-write, ssrf, open-redirect, xss, template-injection,
  insecure-deserialization, weak-crypto, jwt-verification.
- **Sanitizers**: numeric cast, parameterised-query markers (`?`/`%s`/`:name`/`$1`),
  escaping (`shlex.quote`, `htmlspecialchars`, `bleach`), encoding, allowlists,
  path normalisation, schema validation.

## Determinism

Same file bytes + same `TAINT_VERSION`/`RULES_VERSION` ⇒ identical
`DataFlowPath` ids, `Finding` ids and confidences (test `test_determinism`,
`test_investigation_deterministic_and_auditable`). Timestamps are the only
varying output.
