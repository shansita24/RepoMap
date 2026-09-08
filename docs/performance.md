# Performance

Measured on Windows / Python 3.10, from a clean cache. `a` = `repomap analyze`
(core only), `s` = `repomap security` (core + full security layer).

| Repo | Files | Analyzed | `a` cold | `s` cold | `s` warm | findings | flows | endpoints | deps |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| `psf/requests` (Python) | 130 | 37 | 0.62 s | 0.71 s | 0.71 s | 5 | 1 | 0 | 12 |
| `expressjs/express` (JS) | 211 | 141 | 1.96 s | 3.2 s | 3.2 s | 7 | 7 | 387 | 44 |
| `gorilla/mux` (Go) | 27 | 17 | 1.8 s | 1.2 s | 1.0 s | 0 | 0 | 111 | 0 |
| `BurntSushi/aho-corasick` (Rust) | 122 | 40 | 5.2 s | 3.5 s | 3.7 s | 0 | 0 | 0 | 24 |
| security fixtures (`python/vulnerable`) | 1 | 1 | — | 0.08 s | — | 5 | 3 | 3 | 0 |

## Notes

- **Parse cache** is content-hash incremental as before: `s warm` re-parses
  nothing; the timing that remains is the security pass (taint + rules + context
  discovery + secret scan), which currently recomputes every run. A cache keyed
  by `(aggregate content hash, TAINT_VERSION, RULES_VERSION)` is a planned
  optimisation.
- **Blowup guards** in `taint.py`: `_MAX_PATHS=400` output cap, `_MAX_VISITS=8000`
  function-analysis cap, `_MAX_FN_ASSIGNS=400` skip. These took `express` from
  6.5 s → 3.2 s with no change to findings.
- Files are processed one at a time; only the IR (dataclasses) is held. The
  security pass additionally reads file bytes once for secret/manifest scanning.
- No O(n²) graph work: import/call resolution and cycle detection are linear in
  edges; the security graph is linear in the security context.

## Benchmark harness

`tests/` doubles as a micro-benchmark (the `security` fixtures run in ~0.1 s
each). A dedicated `evaluation/` harness (precision/recall over labelled
`vulnerable`/`safe` fixtures) is the Phase-3 evaluation deliverable — see
`docs/evaluation.md`.
