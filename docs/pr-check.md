# RepoMap pull-request check

An advisory security review that runs by itself on every pull request, reviews only what the pull request changed, posts its findings as one
comment, keeps to a spending limit, and cannot block a merge.

Status of this document: everything below is implemented and covered by tests in this repository (`tests/test_pr_check.py`,
`tests/test_triage_standards.py`, `tests/test_triage_report.py`). **The GitHub workflow itself has never run on GitHub**: the repository had not been
pushed when this was written, so the workflow file is validated as YAML and its logic is tested locally, not exercised by GitHub. The first real run is
the first end-to-end test of the GitHub-specific steps (checkout depth, token permissions, comment posting).

## How it works

```
pull_request ─► checkout (full history) ─► repomap pr-check
                                              │  1. base = the PR's base branch; changed files = git diff base...HEAD
                                              │  2. scanners (Semgrep, Bandit, Gitleaks, Checkov, RepoMap's own rules) on the repository
                                              │  3. the same analysis + scanners on the merge base (a temporary worktree, no model): keep
                                              │     findings this change introduced or made worse (wherever they are); pre-existing ones are
                                              │     recorded with their reason and cost no model call; where the change was not fully
                                              │     analysed, the comment says so first (see "Compared with the merge base" below)
                                              │  4. deterministic filters: tests/vendored/generated code, duplicates, framework mismatch, proven-inert reports
                                              │  5. models (lean profile): batched single-pass assessment, tool-using investigation only where needed,
                                              │     adversarial check of high-severity refutations
                                              │  6. report: HTML/JSON/SARIF/Markdown + pr-comment.md        (always exit 0)
                                              ▼
                        sticky comment on the PR (updated in place on every push) + artifact with the full report
```

Each finding in the comment and in the full report carries:

| Field | Source |
|---|---|
| exact file and line | the scanner's location, re-checked against the file; a grouped finding lists every location |
| severity | the scanner's, adjusted only by deterministic rules (never by a model alone) |
| confidence (label and 0–1 score, with its basis) | High for facts the program established itself (git history, tracked secret file, known-vulnerable dependency); otherwise the verifier's own confidence; a finding with no verdict is never above Medium and says so |
| CWE and OWASP Top 10 (2021) | the scanner's own value when it gave one; otherwise derived from the CWE, otherwise the category default, and the report says which (`category default`) |
| how to fix | the model's remediation when one was produced, otherwise the category's standard fix |

Statuses: **Confirmed** (a verifier checked the evidence in the repository), **Direct report** (established without a model),
**Needs review** (a model tried to dismiss it but its evidence did not hold; not cleared), **Inconclusive** (the verifier says what is missing),
**Unverified** (no verdict: quota, budget or outage; not a statement about the code). Refuted findings are not listed, but are kept in the run record.

## Compared with the merge base

Before any model call, the run scans the merge base (what the branch started from) with the same RepoMap analysis and the same
scanners, and classifies every scanner finding exactly as `repomap ci --scope new` does (docs/ci-integration.md):

* **new** (not at the merge base) and **worsened** (suppressed there, e.g. sanitised, or reported at a lower severity) go on to the
  models, tagged with why they are attributed to this change (`metadata.pr_tier`, `metadata.pr_reason`);
* **pre-existing** findings, including ones in code the change edits, are dropped with `drop_reason: PRE_EXISTING` and their reason.
  They are not this pull request's to fix, and they spend no tokens;
* places where the change was **not fully analysed** (a changed source file not parsed, the taint engine's budget, remote input passed
  into a call RepoMap could not resolve) open the comment as *"Incomplete analysis, so this is not a clean result"*. An empty findings
  table is never presented as a clean bill.

Matching never uses line numbers, so code that only moves is not new. If there is no merge base, or the base scan fails (a scanner
that runs on the head but not on the base, for example), the run says so and falls back to the changed-file scope. The base scan costs
scanner time, not tokens, and counts against `--max-seconds`; RepoMap's parse cache is reused for files the change did not touch.
Attack-surface candidates (generated, so they have no base counterpart) keep the changed-file rule.

### `--scope slice`: no whole-repository scan

`repomap pr-check --scope slice` (the agentic command: `security --agentic --changed-since <base> --pr-scope slice`) scans and
reviews only the change's **impact slice**: the functions it touches, their callers up to the entry points, their callees down
to the sinks, what a changed decorator wraps, and the module a call goes through when the call graph could not resolve it
(`repo.query(...)` after `from app import repo`). The slice's files at the head and at the merge base are written to two small
trees; the scanners, RepoMap's analysis and the models only ever see those. Meant for repositories whose backlog a scheduled
full scan owns; see docs/ci-integration.md (`--scope slice`) for the rules, caps and what is left to the full scan.

**Removed controls.** In both modes, a route that had an authentication or authorization guard at the merge base and has none
now is reported first in the comment (`Security check removed by this change`), whether or not a scanner rule fires.

## Scanner preflight

A scanner that is installed is not necessarily a scanner that works: Semgrep once answered `--version` and then crashed the moment it scanned, which looked like "ran, found nothing".
`repomap preflight` starts Semgrep, Bandit and Gitleaks on a tiny probe file that contains a known finding and requires them to find it (Checkov: its version command, since it only reads
IaC files). `repomap pr-check` runs it first; a scanner that fails is named in the comment as a **coverage gap** and in the dashboard, and the review still runs and still exits 0.
`repomap preflight` itself exits 1 when a required scanner is broken, so a pipeline can gate on it. The workflow pins `semgrep`, `bandit` and `checkov`, installs Gitleaks from a pinned
release with a verified checksum (it was not installed in CI before, which would have been a silent coverage gap) and prints the preflight in the job summary.

The preflight also checks the Semgrep registry (`semgrep-registry` line): whether semgrep.dev answered, which packs the repository's languages
need, where each came from (`registry`, `cache`, `stale-cache`, `missing`) and how old the cache is. It warms the cache the scan then uses and
never fails the check. If Semgrep fails on the head or the merge base, it is dropped from both sides and its findings on the change are left
out (`SCANNER_FAILED_ON_BASE`), so a pre-existing Semgrep finding is never sent to the models as new. See
[external-scanners.md](external-scanners.md#semgrep-rule-packs).

## Never blocks a merge

* `repomap pr-check` always exits 0: a crash, a missing model, a scanner failure or a pipeline error is caught and turned into a comment saying the
  review could not complete. It never passes `--fail-on`.
* Every job in the workflow is `continue-on-error: true`.
* A failed or cancelled run reports a grey/red check on the PR but a check blocks a merge only if it is listed as a **required status check** in the
  branch protection rules. **Do not add the RepoMap checks to that list.** That setting lives in GitHub, not in this repository, so it cannot be
  enforced from here.
* To turn it into a gate later (not recommended until the false-positive rate on your code is known): add `--fail-on high` to `repomap ci`.

## Spending limit

* `--token-budget N` (workflow variable `REPOMAP_TOKEN_BUDGET`, default **150,000** hosted-model tokens) is a hard cap. Before every model call the
  pipeline reserves the call's estimated tokens against the cap; if the reservation does not fit, the call is not made. Findings not reached are
  reported **Unverified** with the reason `budget_exhausted`. The budget also bounds each finding (40,000 tokens, 12 model calls) so one hard finding
  cannot consume the run.
* `--max-seconds S` (variable `REPOMAP_TIME_LIMIT`, default 900) stops new investigations after S seconds; the job has a 25-minute timeout.
* Only changed files are reviewed, and an unchanged re-run of the same code reuses cached verdicts (SHA-256 of the dependency files, models, prompts and
  rules) at no model cost.
* Local Qwen (the pre-filter) costs no hosted tokens. On the free tiers the monetary cost is 0; the limit exists because the free tiers have daily
  quotas, and because a paid model would otherwise make cost unbounded.
* A new push cancels the review still running for the previous push (`concurrency`), so one branch pays for one review at a time.

## Setup

1. Copy `.github/workflows/security.yml` into the repository (`docs/ci/repomap-github-actions.yml` is an identical copy). It installs RepoMap with
   `pip install -e .`, which works in this repository; in another repository install it from wherever you host it
   (`pip install "repomap[triage] @ git+https://github.com/<owner>/repomap"`) and drop the `-e .`.
2. Nothing else is required: with no secrets the check still runs the scanners and comments their findings, labelled **unverified**.
3. For model verification add repository **secrets** (Settings → Secrets and variables → Actions): `GROQ_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`
   and/or `OPENAI_API_KEY` (`GROQ_API_KEY` with `REPOMAP_*_PROVIDER=groq` and a model such as `qwen/qwen3.8-27b` gave the best measured results, see the benchmark); optional **variables**: `REPOMAP_HYPOTHESIS_PROVIDER/MODEL`, `REPOMAP_VERIFICATION_PROVIDER/MODEL`, `REPOMAP_TOKEN_BUDGET`,
   `REPOMAP_TIME_LIMIT`. Never commit a key; if one was ever pasted into a chat, rotate it.
4. Settings → Actions → General → Workflow permissions: leave the default read access; the workflow asks for `pull-requests: write` itself.
5. Do **not** make the check required.

Fork pull requests receive no secrets and a read-only token: the review runs without models and the comment step fails harmlessly (`continue-on-error`);
the same text is written to the job summary and the artifact.

Run it locally exactly as CI does:

```bash
repomap pr-check . --base origin/main --token-budget 150000 -o repomap-pr     # writes repomap-pr/pr-comment.md and the full report
```

## Demo: a pull request, reviewed

`docs/pr_check_demo/` holds the output of the check on a pull request built for this purpose (branch `pr` adds 15 small programs to a repository that had only a
README; 16 files changed, scope taken from `git diff main...pr`): the comment exactly as the workflow would post it (`pr-comment.md`), the full report
(`triage-report.html`, `triage-report.json`) and the per-call token log. It is run 11 of `docs/known-answer-benchmark.md` (Groq qwen3.8-27b, optimized lean profile): 31,871 hosted tokens of the 150,000 budget, 395 seconds, 10 findings sent to the models out of 36 scanner findings, 11 findings listed (6 of 8 planted bugs confirmed, the other two held by Groq rate-limit errors). The files are the run's own output, not re-rendered.

**This is not a demo on GitHub.** The repository has not been pushed, so no pull request exists on GitHub and the workflow has not run there. To produce that demo:

```bash
git remote add origin https://github.com/shansita24/repomap.git
git push -u origin feat/full-stack-tiers        # then: open a pull request into main on GitHub
# Settings -> Secrets and variables -> Actions: add GEMINI_API_KEY (and optionally the Cloudflare/Anthropic/OpenAI secrets)
```

The check then runs by itself on the pull request and posts the comment shown in `pr_check_demo/pr-comment.md`. Keep the first runs as fixtures.

## What it cannot do

Read these before relying on the check.

* **It does not guarantee zero false positives, and it does not find every vulnerability.** It reduces false positives with deterministic filters, a
  verifier that must quote evidence, and a rule that a refutation cannot rest on documentation or on the project's purpose; and it reports what it could
  not settle as *Needs review* or *Unverified* instead of guessing. Its measured numbers (`docs/known-answer-benchmark.md`) are from a small, labelled
  set. No labelled false-positive corpus large enough to put a rate on real code exists yet.
* **Models can be wrong in both directions.** A confirmation can be mistaken (a false positive) and so can a refutation (a false negative; one dismissed
  a real finding in an early run, which is why refutations now need verified counter-evidence and are escalated).
* **The comparison is only as good as the scanners at each commit.** A finding introduced anywhere is caught when a scanner reports it at the head and
  not at the merge base, including one in an unchanged file that the change made reachable. But if the engine reports the same flow at both commits
  (for example, it does not credit a sanitizer applied to an argument passed into another function), removing that sanitizer is seen as pre-existing,
  not worsened. A pull request that only changes configuration is checked only for what the scanners know about that configuration.
* **Languages and rules are bounded by the scanners.** Python is covered best (native taint rules plus Bandit); JavaScript/TypeScript, Go, Java and
  others rely on Semgrep rules and RepoMap's pattern rules. A weakness no scanner rule describes is never a candidate, so a model never sees it
  (the "attack-surface" hypothesis mode can propose some, off by default for cost).
* **No dynamic testing.** Nothing is executed or exploited; "Confirmed" means a verifier found the vulnerable code path and no control in the files,
  not that an exploit was run.
* **Business-logic and design flaws** (a wrong price rule, a missing approval step) are out of reach.
* **Model quotas and availability.** On free tiers a quota can run out mid-review; the affected findings are *Unverified*, never silently clean.
* **Secrets in history** are found only when full history is checked out (`fetch-depth: 0`); a shallow clone silently narrows this.
* **Intentionally vulnerable projects** (labs, CTFs) are detected from their own README/layout and reported as *by design*; a vulnerable-looking
  production project that happens to say "CTF" in its README could be misclassified.
* **The comment shows the ten highest findings;** the rest are in the full report.

Measured results are in `docs/known-answer-benchmark.md`; see `docs/next-steps.md` for what to build next.
