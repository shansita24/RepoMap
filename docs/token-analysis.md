# Token consumption baseline (PromptMe)

Measured on 12-15 October 2026 with Gemini Flash models (hypothesis) and Cloudflare llama-3.3-70b (verification), free tiers.
Hosted tokens only: the local Qwen pre-filter, the scanners and git checks cost no hosted tokens.

## 1. Repo size

PromptMe: about 4,400 non-blank lines of code (Python 1,587; HTML 1,655; CSS 970; JavaScript 128; Dockerfiles 48), excluding docs, data text and
lockfiles. Python and JavaScript alone are about 1,700 lines. Raw scanner findings: 189 (about 43 per 1K LOC), because PromptMe is an
intentionally vulnerable lab.

## 2. Measured token use

| Run | Candidates investigated | Input | Output | Total |
|---|---|---|---|---|
| `promptme_full_v2` (repo-level, partial) | 10 of 36 | 214,403 | 15,460 | 229,863 |
| `promptme_v2` + `promptme_v2b` (4 findings) | 3 | 75,141 | 5,308 | 80,449 |
| `pr_demo_ai` (PR-level, complete) | 5 | 89,952 | 6,827 | 96,779 |
| Pooled | 18 | 379,496 | 27,595 | 407,091 |

Pooled cost per investigated candidate: about 22,600 tokens (21,100 in, 1,500 out). Input is about 93% of all tokens.

## 3. Repo-level estimate (a complete run of 36 candidates; extrapolated, not measured end to end)

36 candidates x 22,600 = about 815,000 tokens (about 760,000 in, 55,000 out), about 300 model calls.
Tokens per 1K LOC = 815,000 / 4.388 = about 185,700.

| Repo size | Linear from PromptMe | 3 candidates per 1K LOC (assumption) | 1 candidate per 1K LOC (assumption) |
|---|---|---|---|
| 100K LOC | 18.6M | 6.8M | 2.3M |
| 250K LOC | 46.4M | 17.0M | 5.7M |
| 500K LOC | 92.9M | 33.9M | 11.3M |
| 1M LOC | 185.7M | 67.8M | 22.6M |

The linear column is the upper bound: PromptMe has about 8.7 candidates per 1K LOC reaching the models. The other two columns assume a lower
density and have not been measured on a normal repository.

## 4. PR-level (measured, complete run)

Branch with 38 changed files and about 1,150 changed lines (+865 / -285). 16 findings in the changed files, 5 sent to the AI, 2 reported without AI.

| Stage | Input | Output | Total |
|---|---|---|---|
| Hypothesis | 54,555 | 4,191 | 58,746 |
| Verifier | 35,397 | 2,636 | 38,033 |
| Total | 89,952 | 6,827 | 96,779 |

42 model calls, 29 tool calls, 331 seconds. About 19,400 tokens per candidate and 84 tokens per changed line (84,000 per 1K changed LOC).
Context cited by the findings: 3 files, about 290 lines; about 6 tool calls per candidate (lines read were not recorded).
The deterministic `repomap ci` check costs 0 tokens.

| Changed LOC | Estimated tokens |
|---|---|
| 100 | 8,400 |
| 500 | 42,000 |
| 1,000 | 84,000 |
| 5,000 | 420,000 |

A better driver than lines is findings reaching the AI: about 19,000 tokens per candidate, and 0 for a PR with none.

## Assumptions and levers

- Run caps: `--token-budget` (default 2M) and 120,000 tokens or 24 calls per finding. Larger repos hit the cap and leave findings `UNVERIFIED`.
- Clef thresholds are not calibrated, so every scored finding is investigated. Clef rated 7 high, 9 medium, 22 low; investigating only high and
  medium would cut about 58% of the model work.
- Provider prompt caching is not used. Input is 93% of tokens, so it is the biggest lever.
- A cheaper hypothesis model would cut the largest stage (about 60% of tokens), with a quality risk.
- Already applied: duplicate merging, grouping, framework filter, low-value policy, tool-result cache, compact verifier packet.
- Retries and rate-limit errors add tokens. Dollar cost = tokens x the chosen models' prices; these runs were on free tiers ($0).

## After optimization (estimates, not measured)

Two levers, applied to the measured baseline above. Neither has been run yet.

1. Calibrated Clef cutoff: investigate only findings Clef rates high or medium. In the 38-candidate run that was 16 of 38 (42%), so tokens fall to
   about 0.42x. Recall risk: two of the four findings known to be real had low Clef scores (bind-all 0.13, curl piped to a shell 0.24), so a cutoff
   chosen this way would have skipped them. It needs labelled data before it is used.
2. Prompt caching: tokens are still sent, but the repeated prefix is billed at a lower rate. Assumption: 50% of input is cacheable and billed at
   10%, so billed input falls to 0.55x and total billed-token-equivalents to about 0.58x (output counted as one token each).

| | Raw tokens | Billed-token-equivalents |
|---|---|---|
| PromptMe complete run, today | about 815,000 | about 815,000 |
| Caching only (no recall risk) | about 815,000 | about 470,000 |
| Clef cutoff only | about 342,000 | about 342,000 |
| Both | about 342,000 | about 198,000 |

Repo-level scaling after the Clef cutoff (raw tokens): linear from PromptMe 7.8M / 19.5M / 39.0M / 77.9M for 100K / 250K / 500K / 1M LOC;
at 3 candidates per 1K LOC 2.9M / 7.1M / 14.2M / 28.5M; at 1 candidate per 1K LOC 0.95M / 2.4M / 4.7M / 9.5M.
PR-level after the cutoff: about 41,000 tokens for the measured PR (about 35 per changed line): 100 / 500 / 1,000 / 5,000 changed LOC is about
3,500 / 17,700 / 35,300 / 176,000 tokens.

## Final summary: before and after optimization

"Before" = the old Luna/Sol run of the original pipeline (`RepoMap_Agentic_SAST_Report_PromptMe.html`): measured, one complete run.
"After" = the current optimized pipeline (budgets, tool cache, compact verifier packet, low-value policy, framework filter, grouping), measured per candidate.

| | Before (old Luna/Sol pipeline) | After (current pipeline) |
|---|---|---|
| Repo-level, one run | 3.7M tokens measured (hypothesis 1.63M, verification 2.07M; input/output not recorded); 65 candidates, about 57K each; 669 model calls, 1,372 tool calls, 37.5 min | about 815K tokens projected (36 candidates x 22.6K measured per candidate); 78% fewer |
| Repo-level, per 1K LOC (4,388 LOC) | about 843K | about 186K |
| 100K / 250K / 500K / 1M LOC | 84.3M / 210.8M / 421.6M / 843.2M | 18.6M / 46.4M / 92.9M / 185.7M |
| PR-level, one PR (1,150 changed LOC) | about 593K tokens estimated (about 10 candidates x 57K) | 96,779 tokens measured (89,952 in, 6,827 out); 5 candidates |
| PR-level, per 1K changed LOC | about 516K | about 84K |
| 100 / 500 / 1,000 / 5,000 changed LOC | 51.6K / 258K / 516K / 2.58M | 8.4K / 42K / 84K / 421K |

The "before" PR figure is an estimate: the old pipeline was not run on the PR. It assumes the old filter sent 65% of findings to the AI (65 of 100)
and 57K tokens per candidate. Further optimizations not yet implemented (Clef cutoff, prompt caching) are estimated above under "After optimization".

## Optimization result (measured 13-15 October 2026)

A full PromptMe run with the lean profile used 312,492 hosted tokens (284,207 in / 28,285 out), 121 hosted calls and 1,069 s, against a projected 815,000 for the standard pipeline and a measured 3.7M for the original one. The matching pull-request run used 11,979 tokens against 96,779. Detection quality, caveats and the false negatives found are in [token-optimization-benchmark.md](token-optimization-benchmark.md). The tables above remain the standard-pipeline baseline.
