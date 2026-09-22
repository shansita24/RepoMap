# Evaluation

**Status: done** (`evaluation/`) — this doc originally specified a "planned"
harness; the harness below is that spec, implemented. Run it with
`python -m evaluation.run` (`--external semgrep,bandit,gitleaks,checkov` to
also score the corroborated path, `--json` for machine-readable output).
Wired into the normal test gate as `tests/test_evaluation_gate.py` — this
project's CI *is* `pytest`, so a precision/recall regression fails a test
rather than needing a separate pipeline.

## Fixture design

`tests/fixtures/security/<language>/<class>/`, each with a `labels.json`
(`{"class", "expect_present": [{file, line, rule_id, cwe?}], "expect_absent_rules": [...], "expect_secrets": [{file, line, kind}]}`)
extracted from what `tests/test_security.py` already asserted, so labelling
formalizes existing knowledge rather than inventing new claims. `class` ∈
`vulnerable` · `safe` · `ambiguous` (and, as the corpus grows, `sanitized` ·
`unresolved`). Present today: `python` (`vulnerable`, `safe`,
`sqli_credential`, `ambiguous`), `javascript` (`vulnerable`, `safe`), `java`
(`vulnerable` only), `go` (`vulnerable` only) — `java`/`go` `safe` fixtures
remain a real, open gap. Remaining Tier-1 languages (`typescript`, `rust`,
`c`, `cpp`, `csharp`, `php`) reuse the multi-language `tests/fixtures/poly`
corpus for parser coverage and get dedicated security fixtures next.

`python/ambiguous` is seeded from two real false positives found scanning
a real public repo (github.com/Mintplex-Labs/anything-llm) this session,
not synthetic ones: a `.env.example` template file and an i18n locale file
whose translated field label happens to contain the word "password" — both
previously flagged by `secrets.py`, both fixed (a filename/path heuristic,
not content-aware — see `docs/limitations.md`), both now labelled to catch
a regression.

## Metrics (target set)

| Metric | Definition |
|---|---|---|
| precision | confirmed-true findings / all reported findings | **implemented** (`evaluation/metrics.py`) |
| recall | vulnerable fixtures flagged / vulnerable fixtures total | **implemented** |
| FP rate | reported findings on `safe` fixtures / safe fixtures | **implemented** (pooled; per-fixture breakdown in `run.py`'s table) |
| FN rate | 1 − recall | **implemented** |
| source-detection accuracy | sources found / sources labelled | not yet — `labels.json` doesn't label sources/sinks individually |
| sink-detection accuracy | sinks found / sinks labelled | not yet |
| call-resolution accuracy | resolved edges correct / resolved edges (spot-checked) | not yet |
| endpoint-detection accuracy | endpoints found / endpoints labelled | not yet |
| taint-path accuracy | paths whose every step matches the labelled chain | not yet |
| agent success | objectives where the investigation confirms the seeded issue | not yet |

Current measured numbers (`python -m evaluation.run`, native rules only,
no external scanners): **precision=1.0, recall=1.0** across the 8 labelled
fixtures. Not a claim this generalizes to arbitrary real-world code — it's
the honest floor on a small, hand-labelled corpus; `tests/
test_evaluation_gate.py` keeps a 0.9 floor (not 1.0) so the corpus can grow
without every new edge case needing to be perfectly labelled on day one.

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

## The `evaluation/` harness

`evaluation/run.py` scans every labelled fixture, `evaluation/metrics.py`
compares findings to its `labels.json` and computes precision/recall/FP-
rate/FN-rate (no confusion-matrix output yet — TP/FP/FN counts per fixture
are printed in the table, which covers the same information for a binary
classification without the extra formatting work). `tests/
test_evaluation_gate.py` wires it into the pytest gate.

**Still open**: this harness is tuned against its own small, hand-built
fixture corpus, not a held-out set of real CVEs — the precision=1.0/
recall=1.0 numbers above describe "does RepoMap still behave the way it did
when these fixtures were labelled," not "how well does RepoMap generalize
to code it's never seen." A held-out real-CVE set is the genuine next step
here, same as this doc originally called for.
