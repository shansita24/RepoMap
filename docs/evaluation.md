# Evaluation

## Fixture design

`tests/fixtures/security/<language>/<class>/` where class ∈
`vulnerable` · `safe` (and, as the corpus grows, `sanitized` · `ambiguous` ·
`unresolved`). Present today: `python`, `javascript`, `java`, `go` — each with a
`vulnerable` and a `safe` variant covering SQLi, command injection, open
redirect and hardcoded secrets. Remaining Tier-1 languages (`typescript`, `rust`,
`c`, `cpp`, `csharp`, `php`) reuse the multi-language `tests/fixtures/poly`
corpus for parser coverage and get dedicated security fixtures next.

## Metrics (target set)

| Metric | Definition |
|---|---|
| precision | confirmed-true findings / all reported findings |
| recall | vulnerable fixtures flagged / vulnerable fixtures total |
| FP rate | reported findings on `safe` fixtures / safe fixtures |
| FN rate | 1 − recall |
| source-detection accuracy | sources found / sources labelled |
| sink-detection accuracy | sinks found / sinks labelled |
| call-resolution accuracy | resolved edges correct / resolved edges (spot-checked) |
| endpoint-detection accuracy | endpoints found / endpoints labelled |
| taint-path accuracy | paths whose every step matches the labelled chain |
| agent success | objectives where the investigation confirms the seeded issue |

## What the current test-suite already asserts

- `test_security.py`: each `vulnerable` fixture yields the expected `rule_id`s
  with correct CWE/severity and an evidence chain at real lines; each `safe`
  fixture yields **no reported** `sqli`/`command-injection` (sanitised flows are
  allowed but must be marked `sanitized`).
- `test_no_fabricated_locations`: every `DataFlowStep.line` and `Finding.line` is
  within the real file.
- `test_determinism`: two scans of the same fixture produce identical
  `(rule_id, file, line, confidence)` sets.
- `test_query_agent.py`: the query API returns only stored facts; the
  investigation is deterministic run-to-run and every confirmed hypothesis cites
  `file:line` evidence.

## Planned `evaluation/` harness

A script that scans every fixture, compares findings to a per-fixture
`labels.json`, and prints the metrics table + a confusion matrix. Wired into CI
so a regression in precision/recall fails the build. Not to be tuned against the
demo fixtures alone — a held-out set (small real CVEs) is the real target.
