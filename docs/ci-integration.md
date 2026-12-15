# CI integration (`repomap ci`)

`repomap ci` is an advisory, PR-scoped security review meant to run inside
GitHub Actions on every pull request. It runs the same deterministic taint +
rule engine as `repomap security`, but:

- only re-parses files changed since the diff base (cache fast-path — see
  `--since` on `repomap security`, which `repomap ci` uses internally),
- also scans the merge base and surfaces only findings the PR **introduced**,
  wherever they are, with a collapsed FYI list of pre-existing ones in code the
  PR edits (the repo's backlog, and old issues in unrelated parts of a file the
  PR happens to touch, don't show up as PR noise; see "What counts as this
  pull request's finding" below),
- emits GitHub workflow annotations (inline `::warning`/`::error` on the
  diff) and a Markdown job summary, and
- **exits 0 by default regardless of findings** — advisory, not blocking,
  until you opt in with `--fail-on <severity>`.

That last point matches this project's brief directly: an agentic reviewer
should earn the right to block merges only after it's shown low false
positives, acceptable latency, and engineer trust on the repo it's watching —
not assume that trust on day one.

## No network call beyond what you explicitly ask for

`repomap ci` itself makes no network call unless you invoke it in a way
that asks for one: the opt-in dependency lookup (`--osv`, off by default),
cloning/fetching `path` if you passed a git URL there instead of the local
checkout the CI runner already has (`docs/git-sources.md` — in a GitHub
Actions job you'll normally already be on a checked-out local path, so this
doesn't apply), and now `--post-comment` (also off by default — see below).
Without any of those three flags, `repomap ci` writes an artifact
(`ci.json`), a step summary, and console annotations, and stops there —
same trust boundary as every other RepoMap feature: nothing leaves the
machine unless you explicitly asked for that.

## Posting the PR comment yourself, or letting `repomap ci` do it

By default, posting an actual PR comment is left to the calling workflow,
which already has a `GITHUB_TOKEN` (e.g. via `gh pr comment` or the
`actions/github-script` action reading `$GITHUB_STEP_SUMMARY`).

`--post-comment` (`repomap/github.py`) is an opt-in alternative: RepoMap
posts the same Markdown it already writes to the step summary, directly,
via the GitHub REST API (stdlib `urllib` only, no new dependency). Each run
**updates the comment an earlier run left** (found by its first line,
`<!-- repomap-ci -->`, across every page of the PR's comments) instead of
adding another; `repomap pr-check`'s comment has its own marker and is never
touched. It needs three things, none of which RepoMap ever stores or logs:
- `GITHUB_TOKEN` in the environment (GitHub Actions sets this
  automatically for the default `GITHUB_TOKEN` secret; `permissions:
  pull-requests: write` must be set on the job for it to have comment
  permission)
- the repo slug — `GITHUB_REPOSITORY`, or `--repo-slug owner/name`
- the PR number — parsed from `GITHUB_REF` (`refs/pull/<N>/merge`, the
  standard shape for a PR-triggered job), or `--pr-number`

Missing any of these is **advisory, not fatal** — `repomap ci` prints why
it skipped posting and continues; the rest of its output (`ci.json`, the
step summary file, annotations, `--fail-on`) is completely unaffected
either way.

## Minimal workflow

```yaml
# .github/workflows/security.yml
name: RepoMap security review
on:
  pull_request:

permissions:
  contents: read

jobs:
  repomap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # repomap ci needs the diff base's history

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      # Install from a pinned tag of this repository, never `pip install repomap`: RepoMap is not published on PyPI, so that name
      # would install someone else's package. Simplest: the composite action (`uses: shansita24/RepoMap@v1.0.0`,
      # docs/ci/consumer/repomap.yml), which does this for you.
      - run: >
          pip install -c https://raw.githubusercontent.com/shansita24/RepoMap/v1.0.0/constraints.txt
          "repomap[external] @ git+https://github.com/shansita24/RepoMap@v1.0.0"

      - name: repomap ci
        run: >
          repomap ci . --base origin/${{ github.base_ref }}
          --external semgrep,bandit

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: repomap-ci-report
          path: .repomap/ci.json
```

`$GITHUB_STEP_SUMMARY` and `$GITHUB_ACTIONS` are set automatically by
Actions — `repomap ci` detects both with no extra flags. Locally, pass
`--step-summary <path>` to get the same Markdown without the environment
variable.

## Optional: posting a PR comment

`ci.json` (`model["security"]["findings"]`, plus `model["analysis"]
["changed_files"]`) has everything needed to post a single PR comment instead
of relying on annotations alone. A `github-script` step, reading the artifact
this same job just wrote, keeps the token in the workflow's hands:

```yaml
      - uses: actions/github-script@v7
        if: always()
        with:
          script: |
            const fs = require('fs');
            const model = JSON.parse(fs.readFileSync('.repomap/ci.json', 'utf8'));
            const fresh = new Set((model.ci && model.ci.new) || []);
            const findings = (model.security.findings || [])
              .filter(f => fresh.has(f.id));
            if (findings.length === 0) return;
            const body = `**RepoMap: ${findings.length} new finding(s) in this PR.** ` +
              `See the job summary for detail.`;
            const { data: comments } = await github.rest.issues.listComments({
              ...context.repo, issue_number: context.issue.number });
            const mine = comments.find(c => c.user.type === 'Bot' && c.body.startsWith('**RepoMap:'));
            if (mine) {
              await github.rest.issues.updateComment({ ...context.repo, comment_id: mine.id, body });
            } else {
              await github.rest.issues.createComment({ ...context.repo, issue_number: context.issue.number, body });
            }
```

This is deliberately not built into `repomap ci` itself — see "No network
call of its own" above.

## What counts as this pull request's finding (`--scope`)

A pull request's author should hear about what their change did, not about
old issues in parts of a file they happened to open and may not own. So by
default (`--scope new`, `repomap/prscope.py`) `repomap ci` scans the head and
the **merge base** with identical options (the base in a temporary
`git worktree`, always removed) and puts every head finding in one tier:

| tier | meaning | where it shows | blocks with `--fail-on`? |
|---|---|---|---|
| **new** | not present at the merge base | annotations, summary detail, SARIF, `--post-comment` | yes |
| **worsened** | present at the base but suppressed there (e.g. sanitised) and reported now, or reported at a higher severity | same as new, with why it is attributed to this PR | yes |
| **touched** | present at the base, and the PR edits its line, a line on its source-to-sink path, or the function containing it | one collapsed FYI list in the summary, with the reason | no |
| **backlog** | present at the base and untouched | only counted in the summary; full detail in `ci.json` | no |

Reported base findings with no head counterpart are listed as **fixed**. A
confidence change alone never makes a finding *worsened*, unless it crosses
the reporting threshold (which is a suppressed finding becoming reported).

**Inconclusive** lists where the analysis of the change itself was incomplete,
so that "no new finding" there is not evidence of safety:

- a changed source file that was not analysed (parse error, a language with no
  analyser, over `--max-file-kb`); docs, config and lockfiles are not gaps;
- the taint engine stopped early (its visit or path budget), or more functions
  were too large for it than at the merge base;
- remotely controlled data (an HTTP request, an upload, deserialised input),
  unsanitised, passed on a changed line into a call RepoMap could not resolve:
  a sink behind that call would not be seen.

Tests, fixtures, examples and docs paths are never gaps. With any gap the
summary says *"no new or worsened findings were found, but the analysis of
this change is incomplete; this is not a clean result"*, never just "no new
findings". Inconclusive never blocks (`--fail-on` stays on new and worsened).
Everything is in `ci.json` under `model["ci"]` (`new`, `worsened` and
`touched` with reasons, `inconclusive`, `backlog` count, `fixed`, and
`baseline` with the base scan's seconds and cache counters).

Comparing scans rather than diff lines matters in both directions. A route the
PR adds that sends input into an *unchanged* helper is **new**, although the
finding is anchored in a file the PR never touched. Removing a sanitizer the
engine recognises is **worsened**, although the sink line is unchanged (see Limits). Code that only moves (lines
shifting, a renamed file) is **not** new: matching never uses line numbers
(`Finding.id` contains one), only the rule, the file (following renames), the
source and sink kinds, and the normalised text of the flagged line, falling
back to the first four for a finding whose own line the PR edited (the same
defect, reworded: *touched*, not new).

**Removed security controls.** Besides findings, the guards RepoMap recognises
on each endpoint are compared: a route that had an authentication or
authorization guard at the merge base (a decorator, middleware, a check) and has
none of that kind now is reported as *worsened* (`security-control-removed`,
high), with the guard it had. Removing `@login_required` from one route usually
makes no rule fire on the head alone; "it was guarded and is not any more" is
close to certain. A guard rewritten into a form RepoMap does not recognise also
looks removed, which is why the finding says to check the route.

### Scheduled full scan + `REPOMAP_PR_SCOPE`

`.github/workflows/full-scan.yml` (copy: `docs/ci/repomap-full-scan.yml`) scans
the whole repository and its git history on the 1st of every month and on demand,
with AI: `repomap security --agentic --history --discovery --run-id
monthly-<year>-<month> --retry-failed`. It stops at its time limit, its token
budget or 80% of a Claude subscription window. The run state is cached, so
dispatching again with the same run id resumes it without paying again for
finished findings. Verified findings go to code scanning (category
`repomap-full-scan`) and the report is kept as an artifact for 90 days. It is
advisory, and it owns the backlog.

The pull-request review in `security.yml` analyses only the change's impact slice
(below) by default: no whole-repository security scan per pull request. The
repository variable `REPOMAP_PR_SCOPE=new` switches back to the merge-base
comparison of the whole repository (two whole-repository scans per pull
request). The slice default was set after the replays below (79 real pull
requests, no verdict difference).

What a slice run still does over the whole repository is the structural index
(parse + call graph, no security analysis), needed to find what the change can
reach. Parse results are cached by file content in `.repomap/`, which the jobs
keep between runs with `actions/cache` (keyed by RepoMap's version and branch,
falling back to the base branch's and then to the monthly full scan's). With a
warm cache only the files a pull request changed are parsed again; a cold
runner parses everything once, still without any security analysis.

### `--scope slice`: no whole-repository scan per pull request

For repositories with a scheduled full scan (which owns the backlog), `--scope
slice` analyses only the code a change can affect, at the head and at the merge
base (`repomap/prslice.py`):

1. a structural index of the head (symbols and the resolved call graph, no
   security pass; parse results cached by content);
2. the **impact slice**: the functions the change touches (all of a file's when
   module-level code changed), their callers up to the entry points, their
   callees down to the sinks, and what a changed decorator wraps. The two
   directions are kept apart (going down from a caller would pull in everything
   else it does), and the slice is capped by `--slice-max-files` (200) and
   `--slice-max-depth` (12 calls);
3. the slice's files as they are now and as they were at the merge base, in two
   small temporary trees, analysed by the normal engine and classified exactly
   as `--scope new` does.

Rules about a service or the repository as a whole (route counts, git history,
every tracked file: `prslice.WHOLE_REPO_RULES`) are left out on both sides and
left to the full scan. Reported as *inconclusive*, never as clean: a reached
cap, and a changed configuration or data file (the slice does not trace which
code reads a key).

A call the graph could not resolve does not end the slice silently: a call
through an imported module (`repo.query(...)` after `from app import repo`)
follows that module, and a bare name follows its import or up to three
same-named functions. A method on an object of unknown type is not guessed at;
if remote data reaches one, the taint engine's dead-end check reports it as
inconclusive during the slice's analysis.

Measured on this repository: a 13-file change through `cli.py` (a hub): 85 of
~320 files, 543 functions, same new/worsened verdict as `--scope new`, 18 s
against 30 s warm. The planted SQL injection on `demo/planted-bug`: 1 file,
2.4 s against 32.6 s, the injection reported; its paired
`sqli-credential-exposure` (which reads every table schema in the repository)
is a whole-repository rule, left to the full scan. On the test suite's pull-request
scenarios (new flaw, untouched old flaw, shifted lines, new caller of an
unchanged sink, removed sanitizer, fix) the two modes agree exactly
(`tests/test_prslice.py`).

**Replayed on a real history:** every commit of a small, deliberately
vulnerable open-source application (49 with a parent) as a pull request against its parent, `--scope new` vs `--scope
slice`: 48 identical new/worsened verdicts, 1 differing only by a
whole-repository rule (`compiled-bytecode-committed`, left to the full scan by
design), 0 real differences; 392 s vs 124 s in total. The first replay found
the slice's one real gap, since fixed and tested: changed files with no
functions (a Dockerfile, a workflow, a `.env`, a JSON config, a log) were left
out, so their own checks never ran. Every changed file is now in the slice, and
the slice trees are git repositories, so "is this file committed?" checks see
them.

**At scale:** the 30 most recent commits of a large open-source JavaScript
application (several thousand tracked files) replayed the same way: 30 identical
new/worsened verdicts, 0 differences, including the 3 commits that introduced
findings (one an SSRF, with a slice of 130 files). Slices held 1 to 130 files,
median 14. 6,216 s vs 627 s in total: about 3.5 minutes against 21 seconds per
pull request, 9.9x faster. The harness is `evaluation/replay/`.

Not followed by the slice (so left to the full scan): middleware registered in
another file that protects routes the change did not touch, values read from
configuration, and calls RepoMap cannot resolve.

`--scope files` keeps the older behaviour: every finding whose file the PR
touched. If the baseline cannot be scanned (no merge base, a worktree error),
`repomap ci` says why and falls back to it rather than failing the job.

Cost: one more deterministic scan, of the merge base. Files unchanged since
the merge base are copied byte-for-byte from the head checkout into the base
worktree and reuse the head's parse results (on this repository: 306 of 317
files); what remains is the whole-repository security pass, which runs on both
sides. Measured on this repository: 102 s cold / 97 s warm for `--scope new`
against 75 s / 68 s for `--scope files`. External scanners (`--external`) run
on both sides, so their time doubles.

Limits: a finding's tier is only as good as the engine's finding at each
commit. For example, the taint engine does not credit a sanitizer applied to
an argument passed into another function (`run_tool(shlex.quote(x))`), so it
reports that flow at both commits, and deleting that `shlex.quote` shows up as
*touched*, not *worsened*. The unresolved-call gaps ignore two catalog source
patterns that match far too broadly (`src.http.fastapi` matches any `Path(`
call, `src.file-upload` any `.file` attribute) until the catalog enforces
frameworks.

## `--fail-on`: moving from advisory to blocking

Once the team trusts the signal on a given repo:

```bash
repomap ci . --base origin/main --fail-on high
```

Exits 1 if any **new** finding is `high` or `critical` (with `--scope files`,
any finding in a changed file). Pre-existing findings never block a pull
request, including ones in code it edits. A run with no diff base (the
default branch) has nothing to compare with and gates on every finding, so
`--fail-on` there fails on the existing backlog. Recommended
progression: run advisory-only for a few weeks, review what fires against
what a reviewer would actually flag, then turn on `--fail-on` at the severity
where the false-positive rate is low enough not to block real work — per the
project brief's own maturity model (`README.md` doesn't repeat it; see the
brief's "Bronze/Silver/Gold Age" table if you have it).

## Ad-hoc reviews outside CI

`repomap ci` is for the automated, every-PR path — and is deliberately
deterministic only (no LLM), matching the "70% deterministic, AI for the
harder 30%" cost split: the automated path stays cheap, and
`repomap investigate <repo> "<objective>" --llm ...` is where you reach for
an LLM, ad hoc, against a specific repo/service/attack-surface, when the
deterministic pass alone isn't enough. See `docs/agent-architecture.md`.

## A GitHub branch (push) and the choice of base

`repomap ci` no longer needs `--base`. The default, `--base auto`, picks what to review:

| Where it runs | Reviews |
|---|---|
| a pull-request job (`GITHUB_BASE_REF`) | the files the PR changed against `origin/<base branch>` |
| a push to a feature branch | the files the branch changed against the default branch (`origin/HEAD`, else `main`, `master`, `develop`; override with `REPOMAP_DEFAULT_BRANCH`) |
| a push to the default branch | the whole repository |
| no base can be found (a shallow clone: use `fetch-depth: 0`) | the whole repository, and the log says why |

`--sarif PATH` writes the in-scope findings as SARIF 2.1.0 for `github/codeql-action/upload-sarif`, so they appear in the repository's
code-scanning tab. `--fail-on <severity>` still gates on the branch's own changes only (a flaw already on `main` does not fail a feature branch).
`.github/workflows/security.yml` (copy: `docs/ci/repomap-github-actions.yml`) is the ready-made workflow: deterministic job on every PR and branch
push, plus the pull-request review (`repomap pr-check`: changed files only, hard token and time budget, always exit 0; see [pr-check.md](pr-check.md)).

## The agentic review in CI

> The workflow uses `repomap pr-check`, which wraps this command with the lean profile, a default 150,000-token budget and a 15-minute limit, falls back to
> scanner-only findings when no model is available, and never fails. The flags below are for running the pipeline by hand or building a stricter gate.

`repomap security . --agentic --changed-since auto` investigates and verifies only the findings in files the branch changed; every other finding is
recorded as `OUT_OF_SCOPE` and costs no model call. Combine it with `--token-budget N` (a hard stop) and, once you trust it, `--fail-on <severity>`:
the exit code is 1 only for CONFIRMED or directly reported findings at or above that severity; inconclusive, by-design and unverified findings never
fail a build. Model credentials come from repository secrets (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) and the model choice from
repository variables (`REPOMAP_HYPOTHESIS_PROVIDER`/`_MODEL`, `REPOMAP_VERIFICATION_PROVIDER`/`_MODEL`); nothing is stored in the repository.

## The full report and the findings on every pull request

Every agentic run writes the same files into its run folder, from the same templates: `triage-report.html` (the formal, monochrome report), `triage-report.json` (the
machine-readable record it is rendered from), `triage-report.sarif`, `triage-report.md` and `triage-summary.md` (a few lines of numbers: the counts, hosted tokens, model calls, time, findings by severity, and a
warning if anything has no verdict yet).

GitHub does not let a bot attach a file to a pull-request comment, so the workflow in `docs/ci/repomap-github-actions.yml` does the equivalent in two steps:

1. **Attach the report to the run:** `actions/upload-artifact` stores the HTML, JSON, SARIF and summary for 30 days (`retention-days`), under a name that carries the run id.
2. **Comment the findings:** `actions/github-script` posts `pr-comment.md` (the summary plus a table of the ten highest findings: severity, confidence, `file:line`, CWE and OWASP, how to fix) on the pull request, with the pull request's own numbers (`#N, files, +added / -removed lines`, read from GitHub's event, nothing typed by hand) and a link to that artifact. The comment carries a hidden marker, so a new push
   updates the same comment instead of adding another.

To keep the HTML permanently reachable instead of for 30 days, publish it from the same job to GitHub Pages or a release asset and put that link in the comment. A pull request from a fork
gets a read-only token: the comment step is marked `continue-on-error`, and the report is still attached to the run. This workflow has not been run on GitHub yet; the YAML is valid and the report
and summary files it relies on are produced and tested locally.
