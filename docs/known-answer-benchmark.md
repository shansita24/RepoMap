# Known-answer benchmark: what the PR check caught, what it got wrong, what it cost

Measured 19 October 2026 on free tiers only (local Qwen 2.5 7B pre-filter; runs 1 to 5: verification on Cloudflare llama-3.3-70b and hypotheses on the Gemini Flash family; runs 6 and 7: Groq).
"Known answer" means every sample was labelled before the run: the fixtures in `tests/fixtures/coverage/` each contain either one deliberate weakness
(`expected: true`) or its safe variant (`expected: false`). Raw results are in `docs/known_answer_runs/`; the pull request the check commented on is in
`docs/pr_check_demo/`. Everything is marked **measured**; nothing here is projected.

**Read this first.** The samples are small (15 files for the pull-request test, 42 for the detection test), synthetic, and the native rules were written
while looking at the same fixtures, so they flatter the detection layer. The model results vary between identical runs. The numbers below are a
regression test and an honest account of one verifier's behaviour, not an accuracy claim for real repositories. No false-positive *rate* for real code is
claimed anywhere in this project.

## 1. Detection layer, no model (`repomap eval coverage`): 42 fixtures

| | Result | Notes |
|---|---|---|
| Vulnerable cases found | **28 of 28** | all categories: injection 8/8, IaC and configuration 7/7, repository hygiene 5/5, secrets 3/3, authn/authz 2/2, SSRF 2/2, history secrets 1/1 |
| False alarms on the 14 safe variants | **0 of 14** (was 1 of 14) | the one false alarm was Bandit B603/B607 on `subprocess.run(['ping', '-c', '1', host])` after `ipaddress.ip_address(host)`; it is now suppressed by a code proof (`repomap/noise.py`), and kept in the report as *suppressed* with the proof |
| Cost | 0 model tokens | about 9 minutes of scanner time on a laptop, Windows |

## 2. The pull-request check, with models: 15 files, 8 vulnerable, 7 safe

Test: `python -m evaluation.pr_known_answer` builds a repository whose `main` has only a README and whose `pr` branch adds eight vulnerable and seven safe
programs, then runs the same command as the workflow (`repomap pr-check`, lean profile, 150,000-token budget) and scores the findings.

* **caught**: a finding about the labelled weakness is *Confirmed* (or reported directly).
* **held**: such a finding is reported but not confirmed (*Inconclusive*, *Needs review*, *Unverified*). A person decides. It is not a catch.
* **missed**: no finding about the weakness is reported (it was dismissed or never raised).
* **false alarm**: a safe file has a *Confirmed* finding. **flagged**: a safe file has any reported finding.

| Run | What it ran | Caught | Held | Missed | False alarms (safe) | Flagged (safe) | Hosted tokens | Provider calls | Time | Valid? |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | before this round's verifier fixes | 1 | 6 | **1** | 0 of 7 | 0 of 7 | 45,964 | 28 | 229 s | yes |
| 2 | + a verdict that contradicts its own reasoning is not accepted; one nudge against "depends on the deployment" | 0 | 7 | **1** | 0 of 7 | 0 of 7 | 59,387 | 36 | 306 s | yes |
| 3 | verification on Gemini instead (quota ran out part-way) | 2 | 6 | 0 | 0 of 7 | 0 of 7 | 16,536 | 25 | 207 s | **no**: 10 findings *Unverified* by HTTP 429 |
| 4 | + counter-evidence that admits no control was found does not refute; local base branch for the diff | 1 | 6 | **1** | 0 of 7 | 0 of 7 | 56,119 | 35 | 163 s | yes |
| 5 | code after run 4 (adds the "names a control" rule) | 0 | 8 | 0 | 0 of 7 | 0 of 7 | 14,638 | 23 | 80 s | **no**: the daily Cloudflare budget ran out, 9 findings *Unverified* |
| 6 | same code, both stages on Groq `openai/gpt-oss-120b` | 1 | 7 | 0 | 0 of 7 | 0 of 7 | 38,338 | 38 | 640 s | **no**: Groq rejected 20 calls with HTTP 400 ("Tool choice is none, but model called a tool"): that model answers with a tool call where the pipeline asks for a JSON action |
| 7 | same code, both stages on Groq `qwen/qwen3.8-27b` | **7** | 1 | **0** | **0 of 7** | **0 of 7** | **47,453** | **35** | **425 s** | yes (one finding *Unverified*: a Groq "request too large" 429 on the free tier) |
| 8 | same config as run 7, run live while the dashboard was open (`--dashboard-dir`) | **8** | 0 | **0** | **0 of 7** | **0 of 7** | 58,164 | 37 | 474 s | yes (a repeat of run 7: 7 of 8 became 8 of 8, so expect run-to-run variation) |
| 9 | + token levers (below), same Groq config | 7 | 1 | 0 | 0 of 7 | 0 of 7 | **41,485** | 28 | 418 s | yes (the held one is a Groq output-tokens-per-minute 429, not a judgment) |
| 10 | repeat of run 9 | 6 | 2 | 0 | 0 of 7 | 0 of 7 | **34,787** | 25 | 358 s | yes (both held findings are Groq 429s) |
| 11 | repeat of run 9 (the run shown in `docs/pr_check_demo/` and the dashboard) | 6 | 2 | 0 | 0 of 7 | 0 of 7 | **31,871** | 25 | 395 s | yes (both held findings are Groq 429s) |

**Run 7 is the first run where the verifier decided.** With the same pipeline, scanners and prompts, and a different verification model, 7 of the 8 real weaknesses were *Confirmed* (SQL injection, command injection, path traversal, XSS, insecure deserialization, SSRF, Flask debug mode; the eighth, a missing ownership check, was *Unverified* by a rate-limit error, not judged), none was dismissed, and none of the seven safe programs was confirmed or flagged. Nothing in the pipeline changed between runs 4 and 7 except the model, which supports the diagnosis below. It is one run on 15 small files: it shows the pipeline can settle these cases when the verifier is decisive, not that it will on real code. Run 7 is the run used for `docs/pr_check_demo/`.

What runs 1 to 5 show, without rounding it up:

* **No false alarms on the seven safe programs in any run** (0 Confirmed, 0 flagged). The reason is not only precision: this verifier rarely confirms
  anything. Across runs 1, 2 and 4 it confirmed one to two of the eight real weaknesses.
* **Real bugs the check confirmed: 0 to 1 of 8 per run** with this verifier (2 of 8 in the incomplete Gemini run). **Real bugs shown to a person
  with severity, location, CWE/OWASP and the fix: 6 to 7 of 8** (caught plus held). The remaining one in each of runs 1, 2 and 4 was *dismissed by the model*:
  run 1 and run 4 refuted the SQL injection; run 2 refuted the Express XSS by claiming "Express escapes HTML", which is false. Those are false negatives and the
  check cannot be trusted to find every bug.
* **The cause is the verifier model, not the scanners** (confirmed by run 7). The detection layer raised all eight (section 1). Llama-3.3-70b typically says "the code appears to be
  vulnerable ... but without more information about the deployment it is difficult to determine" and answers *inconclusive*. Gemini, in the one incomplete run
  that reached it, confirmed path traversal and SSRF. A stronger verifier would convert most *held* findings into *caught*; this is untested here because the
  free quotas are exhausted. Do not read the held column as "the tool found them": it found them and could not settle them.
* **Variance.** Runs 1, 2 and 4 differ only in code that is unrelated to the model's answer for most findings; the changes in caught/held/missed are mostly the model
  answering differently to the same prompt. Three runs cannot separate improvement from noise.
* Fixes made because of this test (all unit-tested, `tests/test_triage_verification_v2.py`): a refutation that contradicts its own reasoning, or whose counter-evidence
  says it found no control, or whose cited lines name no control at all, is not accepted and becomes *Needs review* instead of being dismissed. The last of these was
  added after run 4 and has not been measured on a complete run.

### Token levers (runs 9 and 10)

A 116-line, 16-file PR cost 58,164 hosted tokens in run 8, because 13 findings reached a model at about 4,500 tokens each and 70% of the tokens were the verifier
(28 calls). Three changes, all in the lean profile only (`skip_info_notices`, `prefetch_guard_search`, and a family fix):

1. **Bandit import notices (B401-B415, "you imported pickle") are a low-value family**, logged and not investigated. They were previously filed under the
   deserialization family, so `import pickle` cost a verifier run of its own although the actual `pickle.loads` finding was investigated separately.
2. **Scanner findings rated `info` are logged, not investigated** (one Semgrep CSRF-middleware notice had cost about 9,000 tokens and was refuted).
3. **The verifier's first tool call is done for it.** In the call log the verifier's first turn was almost always a 37-token tool call that searched the flagged file for a
   guard, costing one more model call that re-sent the whole prompt. A deterministic search of the flagged file for guard, validation, sanitiser or restriction lines is now
   put in the opening prompt and counted as an evidence call, so the verifier can decide in one turn and still use a tool for a specific place a guard could be.

Measured: **41,485, 34,787 and 31,871 tokens, against 58,164 (run 8, same config and code otherwise) and 47,453 (run 7): 29%, 40% and 45% fewer than run 8.** Caught 7, 6 and 6 of 8; every
non-caught finding was a Groq free-tier rate-limit error (HTTP 429, output tokens per minute), none was dismissed, and 0 of 7 safe files were confirmed or flagged in all three runs.
Three runs on one 15-file PR show the direction, not the size of the saving, and the variance between identical runs (47K to 58K before the change) is as large as part of it.
The weaker guard search could in principle let a cross-file guard go unseen; it is only a first pass, and the verifier keeps its tools, but this has not been tested on a flow
whose guard lives in another file.

## 2b. Comparing with the merge base (runs 12 to 15)

`pr-check` now scans the merge base too and only sends findings the pull request introduced or made worse to the models
(docs/pr-check.md, "Compared with the merge base"). To measure that, the harness gained `--layout mixed`: `main` already holds every
other case (4 vulnerable, 4 safe), and the pull request adds the other seven and appends a comment line to each pre-existing case, so a
changed-file scope reviews them again. Detection is scored on the cases the pull request added; what is still reported, or sent to a
model, for the pre-existing ones is counted separately. Same fixtures and labels as above. `--code-root` ran both versions on identical
repositories. Groq `qwen/qwen3.8-27b` for both stages (`evaluation/groq_benchmark.yaml`), lean profile, 150,000-token budget, one run each.

| Run | Layout | Code | Caught | Held | Missed | False alarms / flagged (safe) | Pre-existing still reported | Candidates sent to models (pre-existing) | Hosted tokens | Model calls | Time |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 12 | original (8 vuln, 7 safe added) | before (`origin/main`) | 6 | 2 | 0 | 0 / 0 of 7 | n/a | 11 | 38,454 | 41 | 401 s |
| 13 | original | merge-base comparison | 8 | 0 | 0 | 0 / 0 of 7 | n/a | 11 | 47,283 | 43 | 466 s |
| 14 | mixed (4 vuln, 3 safe added) | before | 2 | 2 | 0 | 0 / 0 of 3 | **4** | 11 (**4**) | 28,671 | 31 | 309 s |
| 15 | mixed | merge-base comparison | 3 | 1 | 0 | 0 / 0 of 3 | **0** | 7 (**0**) | **20,752** | **22** | 307 s |

All four are valid: every held finding is *Unverified* (no verdict reached; each run logged Groq HTTP 429s: 6, 3, 2 and 2), none was
refuted or missed. Without models (`--no-ai`, 0 tokens: `noai_*.json`) both versions surface 8 of 8 / 4 of 4 and flag no safe case; in
the mixed layout the old scope still reports 4 pre-existing findings and the new one 0.

What this shows, and what it does not:

* **When a pull request touches files with old flaws, they no longer reach the models or the comment**: 4 pre-existing candidates
  and 4 re-reported findings before, 0 and 0 after, with 7,919 fewer hosted tokens (-28%) and 9 fewer calls for this pull request. The
  merge base's scan took 6 to 10 s.
* **When everything is new (the original layout), nothing changes in what is sent**: 11 candidates either way. The 6 to 8 caught and
  38k to 47k tokens difference between runs 12 and 13 is run-to-run variation on the same 11 candidates (runs 7 to 11 above ranged
  6 to 8 caught, 32k to 58k tokens) driven by which calls were rate-limited, not an effect of the change.
* Detection on the cases the pull request added was not worse in either layout. One run per configuration, on a small labelled set;
  the token saving scales with how much already-flawed code a pull request touches, which these fixtures set by construction.

### Run 16: impact slice (`pr-check --scope slice`)

Same mixed layout and models as run 15, but only the code the change can affect is scanned and reviewed, at the head and at
the merge base: no whole-repository scan.

| Run | Layout | Mode | Caught | Held | Missed | False alarms / flagged (safe) | Pre-existing still reported | Candidates to models (pre-existing) | Hosted tokens | Model calls | Time |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 15 | mixed | merge-base comparison | 3 | 1 | 0 | 0 / 0 of 3 | 0 | 7 (0) | 20,752 | 22 | 307 s |
| 16 | mixed | impact slice | 4 | 0 | 0 | 0 / 0 of 3 | 0 | 7 (0) | 23,830 | 22 | 197 s |

The same 7 findings reached the models in both, so the token difference is model variance (one finding was verified instead
of held). What the slice saves is scanning: model-free (`noai_*__slice.json`), it surfaces 8 of 8 / 4 of 4 with no safe
case flagged and no pre-existing finding, as the whole-repository comparison does. On the planted SQL injection of
`demo/planted-bug` (`repomap ci`), the slice analysed 1 file in 2.4 s against 32.6 s for the whole-repository comparison and
reported the injection; the paired `sqli-credential-exposure` (which reads every table schema in the repository) is a
whole-repository rule left to the scheduled full scan.

## 3. Compared with Week 1

"Week 1" is the baseline recorded before the optimization work (`docs/token-optimization-benchmark.md`, PromptMe, 4,388 lines). The workloads differ: PromptMe is a
dense intentionally vulnerable lab; this test is 15 tiny files. Per-candidate figures are the comparable ones; totals are not.

| | Week 1, original pipeline | Week 1, standard pipeline | Now (lean, PR check) |
|---|---|---|---|
| Hosted tokens per candidate sent to a model | about 57,000 (3.7M / 65) | about 22,600 | PromptMe lean full run 8,700 (312,492 / 36); this PR test **about 4,300** (56,119 / 13, run 4) |
| One pull request, hosted tokens | not measured | 96,779 for 5 candidates | 11,979 for 5 candidates (PromptMe PR); 56,119 for 13 candidates (this test); hard cap 150,000 |
| Real weaknesses reviewed as true: confirmed or reported | PromptMe: 1 of 9 settled, 6 held, **2 wrongly dismissed** | | PromptMe lean: 6 of 9 settled, 1 held, **2 wrongly dismissed** (two later safeguards are unit-tested, not re-run); fixtures: 0 to 1 of 8 confirmed, 6 to 7 held, 1 dismissed |
| Run 7 (Groq qwen3.8-27b), fixtures | | | 7 of 8 confirmed, 1 held, 0 dismissed, 0 of 7 safe confirmed or flagged, 47,453 tokens, 425 s |
| Wrongly dismissed real weaknesses | 2 of 9 | | 2 of 9 (PromptMe); 1 of 8 per run (fixtures, in each of the three valid runs) |
| False alarms | documented false-positive candidates refuted with evidence; no labelled set | | 0 of 7 safe fixtures confirmed or flagged (all five runs); 0 of 14 in the model-free detection test; one documented false positive in the first lean PromptMe run (`os.execv`) was fixed |
| Cost in money | 0 (free tiers) | 0 | 0; the limit that matters on free tiers is the daily quota, which stopped runs 3 and 5 |

The Groq free tier has its own limits (tokens per minute; one request was refused as too large), so a busy repository would need a paid tier or a smaller per-call context.

Not claimed: any false-positive rate on real code; a recall figure on code the rules were not written against; that the three-run variance is understood.

## 4. How to reproduce

```bash
python -m repomap eval coverage                                   # section 1: model-free, about 9 minutes
python -m evaluation.pr_known_answer --out <dir>                  # section 2: needs model credentials; writes <dir>/known_answer_result.json
python -m evaluation.pr_known_answer --out <dir> --no-ai          # scanners only; findings are labelled unverified
python -m evaluation.pr_known_answer --out <dir> --summarize-only # re-score an existing run
```

The second command reads `GEMINI_API_KEY` and the Cloudflare credentials from the environment or from `.env` and never prints them.

## 5. A defect found while measuring (environment, not code)

During this work Semgrep silently stopped running on the development machine: `opentelemetry-api` had been upgraded to a version Semgrep does not support,
and Semgrep crashed on import with exit code 1. RepoMap's external-scanner adapter treated "exit 1, no output" as "ran, found nothing". That is the exact failure
the project forbids (a scanner that did not run must not look like a clean scan), so the adapters now raise when Semgrep or Bandit print no JSON, and the PR
comment states a **coverage gap** when a scanner did not run. Run 1 and the first model-free detection test had Semgrep disabled by this fault; runs 2 to 5 and the
final detection test (the figures in section 1) had it working again after `opentelemetry-api` was pinned back to 1.37.0 (which leaves a pip warning for `fastapi`, which RepoMap does not use).
