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

## Manual-review benchmark (`evaluation/benchmark.py`)

The fixture corpus above measures "does RepoMap still behave as labelled". This
second harness asks a different question: **of the defects a human reviewer
found in a real repository, how many did the tool report?** It scores a scan
against `evaluation/benchmarks/anything_llm.json` — the 42 findings (SR-01..SR-42)
of a manual review of Mintplex-Labs/anything-llm, each labelled with a *kind*
(`pattern` / `config` / `absence` / `sibling` / `logic`), its root-cause
locations, and the `hit_rules` that diagnose the same defect.

```
python -m evaluation.benchmark path/to/security.json          # per-finding + by kind/severity
python -m evaluation.benchmark path/to/security.json --extra  # medium+ findings in files the review never mentions
```

Scoring: **exact** = a reported finding in a labelled file whose rule is in
`hit_rules`; **partial** = another finding inside a labelled line range (+/-30
lines, the review's numbers drift against a newer checkout); **missed**. It
measures recall against one reviewer's list only — a real finding the reviewer
did not write down counts as neither hit nor false positive, hence `--extra`
for a human to judge.

| | exact | partial | missed |
|---|---|---|---|
| v0.21 (before the rule packs) | 2 / 42 (5%) | 2 | 38 |
| v0.22 (`web_rules` + `iac_rules`) | **20 / 42 (48%)** | 0 | 22 |

By kind at v0.22: config 11/11, absence 4/6, pattern 4/7, logic 1/14,
sibling 0/4. **Read this honestly:** the rule packs were written while reading
this very review and tuned on this very repository, so 48% is a *fit on the
training repo*, not a generalization estimate. The number that would say
something about generalization is the same score on a **second, unseen** repo
with its own manual review — not yet available. What the split does say
reliably is where a deterministic engine stops: the 22 misses are logic
(13), sibling-inconsistency (4), and a few pattern/absence cases needing
taint or a dynamic-RegExp model. Closing them needs the agentic layer
(verified LLM investigation) or a sibling-inconsistency analyzer, not more regexes.

### After the call-graph work (v0.23)

| | exact | notes |
|---|---|---|
| v0.22 | 20 / 42 (48%) | |
| v0.23 | **21 / 42 (50%)** | SR-20 (cross-file path write through the `Document` model) found by better resolution, not a new rule |

Internal call resolution on the same repo: 15% -> 43%. `logic` (1/14) and `sibling`
(0/4) are unchanged, as expected: a better graph is the prerequisite for a sibling
analyzer, not a substitute for one.

### After the sibling-inconsistency analyzer (v0.24)

| | exact | notes |
|---|---|---|
| v0.23 | 21 / 42 (50%) | |
| v0.24 | **22 / 42 (52%)** | SR-38 (`/setup-complete` unguarded among 51-of-57 guarded routes in the same file) — the shape this analyzer was built for |

`sibling` kind is still 0/4 by strict scoring (SR-25/26/31/33's exact
locations weren't hit) — the analyzer did fire elsewhere in the repo
(`sibling-guard-inconsistency` on 3 real call sites, `sibling-route-missing-
guard` on 16), some plausible, one a known module-scope false positive
(documented in `docs/limitations.md`). One net exact gain from a new
analyzer, not four, is the honest reading: this class of finding needed
cross-directory and cross-file comparison v1 does not reach.

### Correlation rule + a real agentic-investigation experiment (v0.25)

| | exact | notes |
|---|---|---|
| v0.24 | 22 / 42 (52%) | |
| v0.25 | **23 / 42 (55%)** | SR-01 — `leaked-secret-preferred-over-fresh` (`correlate.py`), a deterministic cross-finding correlation, not an LLM result |

A Portkey-routed LLM was wired in and actually run (`repomap investigate
--dynamic --llm portkey:<model>`) against the real repo for two of the
remaining missed findings, with real tool calls and on-disk evidence
verification, not a mocked run:

- **SR-01** (JWT `||` fallback): asked about the line in isolation, the LLM
  concluded it was *safe* — "the fallback is v4(), not hardcoded" — which is
  true of the fallback value and misses that the `||` usually never reaches
  it. This is the deterministic correlation rule above instead, and it is
  more reliable for exactly this shape: it does not need to "notice" a fact
  from elsewhere, it is built to combine two facts by construction.
- **SR-32** (Telegram pairing code shown but never verified): the LLM's
  hypothesis statement was directionally *correct* this time ("approve-user
  accepts only chatId, not the pairing code"). It stayed `open`, never
  `confirmed`, by design — `agent/planner.py`'s `business-logic` family
  explicitly never auto-confirms a business-rule claim, and `investigate`'s
  output is a separate investigation record, not a `security.json` finding.
  **This did not move the benchmark number**, and forcing investigation
  output into findings would cross a trust boundary this project has
  deliberately protected throughout (see `agent/llm.py`'s module docstring:
  "the LLM is never the source of truth") — not done silently here.

Honest reading: the agentic layer works end-to-end now (it previously had no
real provider configured against a real repo in this evaluation), and it is
a genuinely useful *review-lead* generator for a human to read. It is not,
by this project's own design, a mechanism for silently increasing the
`missed` count — the two are different deliverables. Where an LLM read
something correctly, a cheap deterministic correlation rule caught it more
reliably and for zero inference cost; that is the more valuable lesson than
either single result.

### Precision pass against an independent review (v0.26)

Not a recall exercise this time — a second, independently-written manual
review of the same repository (different date, different method: adversarial
verification passes) was read specifically for what it said RepoMap's own
scan got wrong. Three real false-positive causes found and fixed (see
`docs/taint-analysis.md`): a bare-word SDK placeholder read as a secret, a
missing JS sanitizer pattern (`path.basename`) plus its Prettier-multiline
form, and a containment-guard shape (`isWithin(...)`) the taint engine
structurally cannot see. Benchmark exact-match count is unchanged at 23/42 —
correctly so, since none of these were recall gaps.

| | Before | After |
|---|---|---|
| Fabricated "high" hardcoded-secret findings | 3 | 0 |
| path-traversal/file-write at medium+ | 10 | 7 (+1 demoted to low) |

### Two more rules from the same source-of-truth review (v0.28)

Continued reading the same manual review specifically for what its `logic`/
`pattern`-kind findings had in common with rules already built, rather than
writing rules from scratch:

- `opt-in-security-check-fails-open`: the review names this pattern
  explicitly — "a control whose unset state is permissive rather than
  restrictive" — and it recurs across the report (SR-02's AUTH_TOKEN, SR-21's
  approval transport, SR-30's embed allow-list). The syntactic tell is
  narrow and deliberate: `"FLAG" in process.env` as a POSITIVE condition
  gating a deny action. The negated form is NOT matched (see
  `docs/limitations.md`) — checked against the real repo, it has both
  polarities (`workspaceDeletionProtection.js`'s negated form IS the same
  bug; `simpleSSOEnabled.js`'s negated form is correct, safe code), and
  guessing would flag as much safe code as unsafe.
- `unsafe-url-scheme-href`: `new URL(...)` accepts any scheme
  (`javascript:`/`data:`), rendered into a React `href` with no `.protocol`
  check anywhere in the file.

| | exact | notes |
|---|---|---|
| v0.27 | 23 / 42 (55%) | |
| v0.28 | **25 / 42 (60%)** | SR-05, SR-30 — both zero false positives on the reference repo (1 hit each, exactly the reviewed location) |

## Second real-review benchmark: OWASP PromptMe (v0.29)

`evaluation/benchmarks/promptme.json` — a manual review of
`OWASP/www-project-promptme @ 48d9a54` (9 findings, SR-01..SR-09), scored the
same way as `anything_llm.json`.

**Not a held-out generalization test** — unlike `donkai.json`, this repo
already shaped several existing RepoMap rules earlier in this project's
history (`flask-debug-enabled`, `flask-bind-all-interfaces`,
`jinja-unsafe-output`, `secret-in-history`, `request.host` as an SSRF
source were all built comparing RepoMap against an earlier draft of this
same review). A high score here confirms those fixes still work, not that
they generalize — `donkai.json` remains the actual generalization question,
and it's still blocked on a repo checkout.

**Score: 9/9 (100%)**, scanned with `--history` (SR-01 is only in git
history, not the working tree). Found and fixed one real false positive
along the way: `subprocess.run([...], input=tainted, ...)` with no
`shell=True` flagged as command-injection at high severity (see
`docs/taint-analysis.md`) — demoted, and the benchmark score was unaffected
by the fix (still 9/9), confirming it was pure precision work, not a
recall change.

| Benchmark | Score |
|---|---|
| anything-llm (42 findings) | 25/42 (60%) |
| PromptMe (9 findings) | 9/9 (100%, not held-out) |
| DonkAI (9 findings) | blocked — no repo checkout yet |

## Third real-review benchmark: OWASP DonkAI (v0.30)

`evaluation/benchmarks/donkai.json` — a manual review of `OWASP/DonkAI @
f05d71d` (FastAPI/SQLAlchemy/Postgres/React, 9 findings, SR-01..SR-09).
Labelled and frozen — including a `capability` tag per finding — BEFORE any
scan of this checkout. Unlike `anything_llm.json` and `promptme.json`, this
repo had never been scanned or used to shape any existing rule before this
session: **it is this project's actual generalization test.**

| Run | Score |
|---|---|
| Native only | 1/9 (11%) |
| + `--external bandit,checkov` | **3/9 (33%)** |

6 of 9 findings were predicted, before scanning, as pattern-rule-unreachable
(a fail-open boolean check, a write-only dict, a missing Pydantic field
constraint, unauthenticated access to hint data, a registry's silent-failure
branches) — the same "cross-file/control-flow business logic" ceiling this
project has been honest about on the other two benchmarks. **3/9 is 100% of
what was predicted reachable** (1/1 native capability, 2/2 external-scanner
capability) — the ceiling was hit exactly, not exceeded and not missed.

Found one real, systemic bug along the way (see `docs/security-rules.md`):
the auth-middleware detector falsely credited Python handlers merely NAMED
`login`/`create_session` with a guard they don't have, silently suppressing
absence findings across every FastAPI/Flask/Django service scanned to date.
Fixed; verified it moved DonkAI's SR-02 to exact and changed nothing on the
other two benchmarks.

| Benchmark | Score | Status |
|---|---|---|
| anything-llm (42 findings) | 25/42 (60%) | fitted repo |
| PromptMe (9 findings) | 9/9 (100%) | fitted repo |
| **DonkAI (9 findings)** | **3/9 (33%)** | **actual generalization test** |

## DonkAI: 3/9 -> 4/9 (v0.31)

One more deterministically-reachable finding closed: `write-only-security-
counter` — a rate-limit-shaped dict (`request_counts`) that is declared and
incremented but never read anywhere, so nothing enforces the limit its name
promises (SR-06). General dead-store detection is not attempted (a linter's
job, and almost none of it is a security bug); this is narrowly scoped to
identifiers whose own name says they enforce a limit.

| Benchmark | Score |
|---|---|
| anything-llm (42) | 25/42 (60%), unchanged |
| PromptMe (9) | 9/9 (100%), unchanged |
| DonkAI (9) | **4/9 (44%)**, up from 3/9 |

**On "make them 100%":** not done, and this is the last time this doc will
re-litigate why rather than just stating the ceiling. Three of DonkAI's
remaining five findings are concrete examples of what a deterministic rule
structurally cannot do without an unacceptable false-positive rate:

- **SR-03**: `/vulnerabilities` returns real data (challenge hints and
  blocklists) with no auth. The defect isn't "no guard" — a hundred routes
  legitimately return data with no guard — it's that *this specific
  response body defeats the product's own purpose*. Knowing that requires
  understanding what the data means, not its shape.
- **SR-04**: `if not is_valid and detection_result.get("is_attack"):` skips
  the deny branch when `detection_result` is `{}`. Flagging every two-
  condition boolean check backed by a `.get()` call would be enormous noise
  across any real codebase; the one bug here is that this *particular*
  `{}` return value, from a function three lines away, makes the second
  conjunct always false. That's a specific control-flow fact, not a shape.
- **SR-08**: a validator that warns instead of failing, a Pydantic config
  that silently ignores a misspelled field, an unhandled import exception —
  three different silent-failure shapes, specific to this one file's
  contribution-validation logic, not a generalizable pattern.

Closing these needs the agentic/LLM layer reasoning about what code *means*
and having that reasoning independently verified — not more regex, which is
why `agent/adversary.py` exists. It does not yet promote a verified lead
into a `security.json` finding (see `docs/agent-architecture.md`'s trust-
boundary note) — that bridge is the honest next step if this number needs
to move further, not another rule.

## v0.33: native detectors for the DonkAI and anything-llm reviews

Scores below are **native only** (no `--external` scanners), the same three checkouts, same label files.

| Benchmark | v0.31 native | v0.33 native | notes |
|---|---|---|---|
| anything-llm (42) | 25/42 (60%) | **27/42 (64%)** | + `redos` (SR-39), + `agent-approval-auto-granted` (SR-22) |
| PromptMe (9) | 9/9 (100%) | 9/9 (100%) | unchanged |
| DonkAI (9) | 1/9 (11%) | **7/9 (78%)** | with Bandit + Checkov it was 4/9 at v0.31; now 7/9 with or without them |

DonkAI by finding: SR-01 (compose port on 0.0.0.0), SR-05 (unbounded `/chat` body), SR-07 (root
container) and SR-09 (swallowed exception) moved from "needs an external scanner or unreachable" to
native; SR-04 (fail-open guard) became exact once a rule claimed it. SR-03 (`/vulnerabilities` serves
the answers) and SR-08 (silent-failure modes in a registry) remain missed.

**Read this honestly.**

1. **DonkAI is no longer held out.** It was this project's generalization test because no rule had
   been shaped by it. These rules were written after reading its review, so 7/9 is a *fit*, the same
   status anything-llm has. The label file still records the original `capability: gap` predictions
   (they were frozen before the first scored run and are not rewritten); the by-capability table now
   shows those "gap" findings as exact, which is the visible record of that.
2. **One label changed.** SR-04's `hit_rules` was `[]` ("no rule claims this"); it now lists
   `fail-open-validation-guard`. SR-22 in anything-llm likewise gained `agent-approval-auto-granted`.
   The reviewer's findings are untouched; only the finding→detector mapping moved.
3. **The generalization evidence is the false-positive census** in `docs/security-rules.md`: on three
   repositories no rule was written against (Unguard, shopflow, RepoMap itself) the new rules produced
   21 findings, all low severity: 16 real root containers and 5 `swallowed-exception` hits on best-effort
   status queries in this repository's own CLI (defensible code the rule cannot distinguish from a lost
   audit record). That says the rules are not noisy; it does not say they would *find* something on an
   unseen repository.
4. **The earlier argument that SR-04 is unreachable still holds for the general case.** The old text
   above says flagging "every two-condition boolean check backed by a `.get()`" would be noise. The rule
   shipped here is much narrower: a *tuple-unpacked verdict from a validate/check/verify-named call*
   tested as `not <verdict> and <other>`. It matched once across six repositories. It does not know that
   `detection_result` is `{}` on the oversized path; it flags the shape that makes that bug possible.
5. **What still needs the agentic layer.** anything-llm's 15 remaining misses are cross-file business
   logic (an imported skill choosing its own approval identity, a mobile token bypassing middleware, a
   forgeable prompt delimiter) and sibling inconsistencies that depend on what a helper *means*
   (`validURL` is a syntax check, not an SSRF guard). None of those has a shape a regex can carry.

Reproduce: `python -m repomap security <checkout> -o out.json` then
`python -m evaluation.benchmark out.json --labels evaluation/benchmarks/<name>.json`.
