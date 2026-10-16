# Token optimization benchmark (PromptMe, 4,388 LOC)

Measured 13-15 October 2026, free tiers only (Gemini Flash family, Gemini lite, Cloudflare llama-3.3-70b; local Qwen 2.5 7B). Raw reports and per-call logs are in
`docs/token_optimization_runs/`. **Measured**, **estimated** and **projected** are marked on every figure. Hosted tokens only: local Qwen is listed apart.

## 1. Where the tokens went (measured, standard pipeline)

| Fact | Value | Source |
|---|---|---|
| Input share of all hosted tokens | 93% (214,403 in / 15,460 out) | `promptme_full_v2`, 10 candidates |
| Tokens per investigated candidate | about 22,600 (hypothesis about 15,000, verifier about 8,800) | pooled over 18 candidates |
| Findings that are their own evidence (tier 0) | 20 of 36 candidates, each still given a tool loop and an adversarial verifier at 19,000 to 30,000 tokens | `promptme_full_v2` analyses |
| System prompt re-sent on every turn | about 910 tokens (hypothesis) and 905 (verifier), 4 to 5 turns per finding | prompt sizes, measured by character count / 4 (an estimate) |
| Provider prompt caching | not reported by the providers used (`cached_in` is 0 or absent in every call) | `usage_calls.jsonl` |

The bottleneck is not the number of scanner findings (189 raw, 36 reach a model): it is the repeated prompt and code of a tool loop spent on findings that need no loop.

## 2. What changed

| File | Change |
|---|---|
| `repomap/triage/lean.py` (new) | Batched single-pass assessment (5 findings per call, no tools), shared code de-duplicated inside a prompt, refutations through the verifier's acceptance rules, a refutation must quote the flagged lines, escalation of anything unsettled |
| `repomap/triage/config.py` | `profile: lean`, `LeanConfig`, `CacheConfig`, new budgets (`max_tool_calls_per_finding`, `max_run_seconds`, `max_pr_tokens`, `compact_prompts`) |
| `repomap/triage/pipeline.py` | lean pass, per-call labels, verdict-cache pass, per-investigation cap from the remaining run budget, flow-aware PR scope, funnel and accounting metrics |
| `repomap/triage/usage.py`, `llm.py`, `sast/providers.py`, `cfchat.py` | per-call accounting (`usage_calls.jsonl`), cached-input tokens where a provider reports them, per-call seconds |
| `repomap/triage/cache.py` (new) | verdict cache keyed on file hashes, models, prompt hash, logic version, thresholds |
| `repomap/triage/hypothesis.py`, `verifier.py` | compact system prompts (same rules, about 430 and 340 fewer tokens per turn) |
| `repomap/triage/facts.py`, `verifier.py` | git-tracked fact for committed files; a purpose-based refutation is rejected in an intentionally vulnerable project for every family (logic version 3) |
| `evaluation/reference_recall.py` (new) | model-free recall check against the nine reviewed PromptMe references, with what a Clef cutoff would lose |

## 3. Full repository (PromptMe)

| | Original pipeline | Standard pipeline today | Lean profile |
|---|---|---|---|
| Hosted tokens | about 3.7M, **measured** (input / output not recorded) | about 815,000, **projected** from 18 measured candidates (best partial run: 229,863 for 10 of 36 candidates) | **312,492 measured, complete run** (input 284,207, output 28,285) |
| Per candidate | about 57,000 | about 22,600 | about 8,700 (312,492 / 36) |
| Hosted provider calls | 669 | about 300, projected | **121** (4 assessor, 62 hypothesis, 55 verifier; 10 retried or failed) |
| Tool calls | 1,372 | 66 for 10 candidates | **72** |
| Wall clock | 37.5 min | not measured end to end | **1,069 s** (537 s local Qwen, 872 s in hosted calls) |
| Per candidate p50 / p95 | not recorded | not recorded | **9,158 / 20,048 tokens; 17.8 / 51.5 s** |
| Cached input tokens | not recorded | not reported | 0 reported |

The lean run was stopped by its own 300,000-token budget (it overshot by about 12,000 tokens of work already in flight): 5 findings ended `UNVERIFIED`, 2 for the budget and 3
because the hypothesis cited no evidence that verified. **The 300,000-token target was reached in a complete run, and by construction: the budget is what ended it.**
The 36 candidates were not all treated equally: 20 were assessed in a single pass at about 850 tokens each, the rest got the full pipeline (4 high-severity confirmations also got the adversarial verifier).

Savings by stage, standard to lean (measured per candidate, different models in the verification stage, so not a like-for-like comparison):

| Stage | Standard, tokens per investigated candidate | Lean |
|---|---|---|
| Single-pass assessment | not used | about 850 per finding (20 findings, 17,020 tokens) |
| Hypothesis | about 15,000 | 7,700 (22 findings) |
| Verifier | about 8,800 | 5,500 (23 findings) |

## 4. Pull request (the simulated 1,150-changed-line branch)

| | Standard, **measured** | Lean, **measured** |
|---|---|---|
| Hosted tokens | 96,779 (89,952 in / 6,827 out) | **11,979** (9,512 in / 2,467 out) |
| Hosted provider calls | 42 | **6** |
| Time | 331 s | **145 s** (including the scan) |
| Candidates to the AI | 5 | 5 (4 assessed in one call) |

Caveats that matter: the lean PR run used only the two Gemini lite models, because the other quotas were spent that day; one finding ended `UNVERIFIED` because the pool then ran out of
quota; and the run **wrongly refuted an unpinned-CI-action finding** by quoting a different, pinned action on a nearby line. That is a false negative. Since the run, a single-pass refutation must quote
the flagged lines (tested), but the PR run was not repeated with it. The PR benchmark is a simulated, finding-dense change set.

## 5. Detection quality (nine manually reviewed references, `evaluation/reference_recall.py`)

| Run | Settled (confirmed or reported) | Held for a person | Wrongly dismissed | Notes |
|---|---|---|---|---|
| Old standard run (`promptme_split2`) | 1 | 6 | **2** (SR-03, SR-05) | the run that motivated verification logic v2 |
| First lean run (`promptme_lean1`, tiers 0-1 single pass, partial) | 6 | 3 | 0 | but it confirmed an `os.execv` call the tool verifier had refuted: single pass is not safe for flows |
| Lean profile as benchmarked (`promptme_lean2`, complete) | 6 (SR-01, 03, 04, 05, 08, 09) | 1 (SR-02) | **2** (SR-06, SR-07) | both are false negatives |
| After the safeguards, partial re-check of the six affected families (`promptme_lean3_safeguards`) | SR-07 settled | SR-06 held | 0 | not a complete run; SR-06 then needed the tracked-file evidence added afterwards (unit-tested, not re-run) |

Documented false-positive candidates from the original Luna/Sol review (refuted there with evidence): in the lean run none was confirmed (`os.execv` `NEEDS_REVIEW`, the `Popen` and the redirect refuted, the `int`-converter XSS `NEEDS_REVIEW`).
There is no labelled set of false positives, so no false-positive rate is claimed. n = 9 references: these are counts, not rates.

## 6. Confidence cutoff (not enabled)

At each Clef threshold, the share of the reviewed references that would still reach a model (lean run): T=0.2 keeps 8 of 9, T=0.3 keeps 7 of 9 (loses SR-05 `curl | bash` and SR-06), T=0.4 and above keeps 5 of 9.
A cutoff would silently lose real findings. It stays off until there are enough labelled findings to choose one.

## 7. Scaling

Linear from the measured lean run (312,492 tokens / 4.388K LOC = 71.2K tokens per 1K LOC). **Projections, not benchmarks.**

| Repository size | Lean, projected | Your 300K-run target |
|---|---|---|
| 4,388 LOC | 312,492 measured | 300,000 |
| 100K LOC | 7.1M | 6.84M |
| 250K LOC | 17.8M | 17.1M |
| 500K LOC | 35.6M | 34.2M |
| 1M LOC | 71.2M | 68.4M |

Cost follows candidates, not lines, and PromptMe is a vulnerable lab (about 8.7 candidates per 1K LOC reach a model). A normal repository will usually cost less. A single `--token-budget` caps any run regardless.
Pull requests: about 10,400 tokens per 1K changed lines from one measured sample (very high variance).

## 8. Tests

Full suite after the final change: 1,351 passed, 0 failed, 4 skipped (4 skips: Ctags and scip-python not installed; two opt-in live checks). New tests: 3 files, 46 tests (lean profile and its safeguards, per-call accounting, verdict cache, budgets, PR scope, recall scorer).
The verdict cache was validated by tests only (hit, miss on a changed dependency, model, prompt and logic version; never caches an outage). A live second run was not done, so no live cache-hit rate is claimed.

## 9. Limits, risks and the next step

* The final code (safeguards and tracked-file evidence) was not re-benchmarked as one complete run: the free quotas were spent. Re-run `promptme_lean` after the reset to confirm the target and the recall together.
* A tier-0 single pass is one model's judgement without tools; the report says so. High-severity confirmations are still verified adversarially, but a medium-severity single-pass confirmation is not.
* The verification model changed during the run (Cloudflare, then Gemini lite once its Neurons ran out), which affects verdict quality and independence.
* Provider prompt caching showed no measurable use, so nothing here relies on it.
* **Next optimization (from the accounting):** the deep path still re-sends its full transcript every turn (about 2,500 input tokens per hypothesis call, about 2,100 per verifier call). Replacing old tool outputs in the history with a one-line summary, and recording the saving per stage, is the largest remaining lever.
