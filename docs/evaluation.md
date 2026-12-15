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
a large open-source chat application, not synthetic ones: a `.env.example` template file and an i18n locale file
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

## Manual-review benchmark (`evaluation/benchmark.py`)

The fixture corpus above measures "does RepoMap still behave as labelled". This
second harness asks a different question: **of the defects a human reviewer
found in a real repository, how many did the tool report?** It scores a scan
against a labels file you write from your own manual review: one record per
reviewed finding, each labelled with a *kind* (`pattern` / `config` /
`absence` / `sibling` / `logic`), its root-cause locations, and the
`hit_rules` that diagnose the same defect. RepoMap ships no labels for any
real repository.

```
python -m evaluation.benchmark path/to/security.json --labels path/to/labels.json          # per-finding + by kind/severity
python -m evaluation.benchmark path/to/security.json --labels path/to/labels.json --extra  # medium+ findings in files the review never mentions
```

Scoring: **exact** = a reported finding in a labelled file whose rule is in
`hit_rules`; **partial** = another finding inside a labelled line range (+/-30
lines, the review's numbers drift against a newer checkout); **missed**. It
measures recall against one reviewer's list only — a real finding the reviewer
did not write down counts as neither hit nor false positive, hence `--extra`
for a human to judge.

Reproduce on your own repository: `python -m repomap security <checkout> -o out.json` then
`python -m evaluation.benchmark out.json --labels <your-labels>.json`.

### What the manual-review benchmarks showed

During development RepoMap was scored this way against manual reviews of three
real repositories: a large Express/React application (42 reviewed findings), a
deliberately vulnerable LLM training application (9) and a FastAPI service (9).
Those repositories, their labels and the per-version scores are not part of
RepoMap. What they showed is general:

- **A score on the repository the rules were written from is a fit, not a
  generalization estimate.** The Node/IaC rule packs (`web_rules`,
  `iac_rules`) were written while reading the first review and moved its exact
  matches from 2 of 42 to 20 of 42. The second repository had shaped several
  rules before it was scored (`flask-debug-enabled`,
  `flask-bind-all-interfaces`, `jinja-unsafe-output`, `secret-in-history`,
  `request.host` as an SSRF source), so a full score there confirmed those
  fixes still worked, nothing more. The third was labelled and frozen, with a
  predicted `capability` per finding, before any scan: 1 of 9 natively and 3 of
  9 with `--external bandit,checkov`, exactly the findings predicted reachable.
  Once rules were written after reading its review, it stopped being held out.
- **Where a deterministic engine stops.** `config` and `pattern` findings are
  found; `logic` and `sibling` findings mostly are not. What stays missed is
  cross-file business logic (a `||` fallback that keeps a leaked secret, an
  approval gate bound to a tool name only, a fail-open check over an empty
  result, a response body that defeats the product's own purpose) and sibling
  inconsistencies that depend on what a helper means. None has a shape a regex
  can carry without an unacceptable false-positive rate.
- **Better resolution and new analyzers move the score a little.** Better JS
  call resolution (internal resolution 15% -> 43%) found one more cross-file
  defect; the sibling-inconsistency analyzer found one more (an unguarded
  route among 51 of 57 guarded routes in the same file) and fired elsewhere on
  plausible leads and one known module-scope false positive (documented in
  `docs/limitations.md`).
- **A deterministic correlation beats an LLM asked about one line.** A
  Portkey-routed LLM investigation (`repomap investigate --dynamic --llm
  portkey:<model>`), run with real tool calls, concluded a JWT `||` fallback was
  *safe* when asked about the line in isolation: true of the fallback value,
  but the `||` usually never reaches it. The correlation rule
  `leaked-secret-preferred-over-fresh` (`correlate.py`) finds it by combining
  two facts by construction. On a business-logic finding the LLM's hypothesis
  was directionally correct but stayed `open`, by design: `agent/planner.py`'s
  `business-logic` family never auto-confirms, and investigation output is a
  review lead, not a `security.json` finding (`agent/llm.py`: "the LLM is never
  the source of truth").
- **Precision work does not move recall.** A second, independently-written
  review of the same repository was read for what RepoMap got wrong. Three
  false-positive causes were fixed (see `docs/taint-analysis.md`): fabricated
  "high" hardcoded-secret findings went from 3 to 0 and path-traversal/file-write
  findings at medium+ from 10 to 7, with the exact-match score unchanged. The
  same held for demoting `subprocess.run([...], input=tainted, ...)` without
  `shell=True`.
- **Rules written from the shape of single findings were removed.** Five such
  rules (`fail-open-validation-guard`, `missing-input-limit`,
  `agent-approval-auto-granted`, `static-health-check`,
  `unused-raw-sql-helper`) fired on nothing but the repositories they were
  written from; see `docs/security-rules.md`. The generalisation evidence for
  the rules that stayed is the false-positive census there: on repositories no
  rule was written against they produced only low-severity findings (real root
  containers, and `swallowed-exception` hits on best-effort status queries).
  That says they are not noisy; it does not say they would find something on an
  unseen repository.
- **A systemic false negative turned up.** The auth-middleware detector
  credited Python handlers merely *named* `login`/`create_session` with a guard
  they do not have, silently suppressing absence findings across a whole
  FastAPI/Flask/Django service (see `docs/security-rules.md`).

Closing what remains needs the agent layer reasoning about what code *means*,
with its conclusions independently verified (`agent/adversary.py`,
`docs/agent-architecture.md`), not more regex.

## Ground-truth file for the AI benchmarks

`repomap benchmark sast --truth <file>` and the evaluation scripts
`evaluation.detection_matrix`, `evaluation.reference_recall`,
`evaluation.token_benchmark` and `evaluation.triage_benchmark`
(`--truth <file> --benchmark <name>`) read one JSON file you supply. RepoMap
ships none.

```json
{"findings": [{"benchmark": "<name>", "finding_id": "...", "title": "...", "description": "...", "files": ["..."]}],
 "checkouts": {"<name>": "<glob under the checkout root>"}}
```

One file can hold several benchmarks; `benchmark` says which repository a
finding belongs to. `checkouts` is optional (default: a folder named `<name>`
under the checkout root). The other fields some tools read (`severity`, the
cited lines, category, evidence, `hit_rules`, the detection-matrix
descriptors) are described in `repomap/sast/benchmark.py` and in each
script's docstring.
