# Rolling RepoMap out to an organization

A plan in four steps. Each step is something people in the organization do. Nothing here is done by RepoMap itself or by an
agent on anyone's behalf. Do not start a step until the one before it is signed off.

## 1. Security sign-off

Give the security owner these facts to review. Each one can be checked in this repository.

| Question | Answer | Where to check |
|---|---|---|
| What leaves the runner? | Function source and its callees, sent to the model provider (Claude, on the organization's subscription), plus Semgrep registry downloads. No Semgrep metrics (`--metrics=off`), no telemetry from RepoMap. | `repomap/triage/discovery.py` (`user_prompt`), `repomap/triage/scanners.py` (`--metrics=off`) |
| Where does the token live? | Only in the `CLAUDE_CODE_OAUTH_TOKEN` repository or organization secret. It goes to the action as an input and to Claude Code as an environment variable. It is never written to a file, a log, a report or a cache. | `action.yml` (the `run` step's `env`), `repomap/redact.py` |
| Can it change code or the repository? | No. Both modes run with `contents: read`. The review job's only write is `pull-requests: write`, used for its single comment. The full scan's only write is `security-events: write`, used for the SARIF upload. | `docs/ci/consumer/repomap.yml` |
| Can it block a merge? | No. Both jobs are `continue-on-error`; `pr-check` always exits 0. Do not add the check to required status checks. | `docs/pr-check.md` |
| Can a fork's pull request read the secret? | No. GitHub does not pass secrets to `pull_request` runs from forks. The review then lists scanner leads marked as not verified. | GitHub's documentation on `pull_request` and secrets |
| Can repository text steer the model? | Code reaches the model only inside `<repo_data>`, as data. A claim is reported only when its quote is found within three lines of the line it cites, and only after a separate model verifies it with its own reads. | `discovery.SYSTEM`, `discovery.check_citation`, `repomap/triage/verifier.py` |
| What does it cost? | Each run is capped by `token-budget` and `time-limit`. On a subscription it also stops at `max-usage` (80% of the 5-hour or 7-day window), so it never uses the last 20% that people need. | `repomap/usage_guard.py`, the run summary in every report |
| How is the action pinned? | By a full commit SHA. RepoMap and every scanner are installed from that commit's `constraints.txt`, and gitleaks is checked against its SHA-256. | `action.yml`, `tests/test_release.py` |
| Is anything stored between runs? | The actions cache holds the parse index, Semgrep rules, verdicts, discovery answers (the model's proposals, including the short code quotes they cite), the usage window state, and a full scan's run state. It stays in the repository's own cache, under its retention. | `action.yml` (cache steps) |

Sign-off means a named person agrees in writing that these answers hold. Record it in the organization's usual place.

## 2. The organization's copy of RepoMap

- Fork or mirror RepoMap into a repository the organization owns. Protect its default branch, and require review from its owners.
- Tag a release and note its commit SHA. Consumers pin that SHA, never a branch or a tag.
- Run `action-selftest.yml` and the test suite on that commit before anyone uses it.
- Updates flow the same way: review the upstream diff, merge, tag, and bump the SHA in each consumer.

## 3. Pilot

- **Pick one or two repositories.** Choose ones whose owners volunteer, with active pull requests, and that are not the most
  sensitive code.
- **Set it up.** Add `docs/ci/consumer/repomap.yml` with the pinned SHA. Store the subscription token as a secret of that repository
  only. Leave every variable at its default.
- **Run it for four weeks.** That is about a hundred pull requests and one monthly full scan.
- **Measure:**
  - For each comment: was it right? Track confirmed findings that a person agreed with, and false confirmations.
  - Missed issues that a later review or incident found.
  - Tokens and time per pull request, from each report's run summary.
  - How often the usage guard stopped a run, and whether the next run resumed it.
- **Exit criteria:** the owners say the comments are worth reading; false confirmations are rare enough that people do not ignore
  the comment; no run stopped other people's use of the subscription.

## 4. Rollout

- **Add repositories in small batches.** Each batch starts with the review job only. Add the monthly full scan once its first
  pull requests look right.
- **Use an organization-level secret** only when many repositories use it, and limit it to the selected repositories.
- **Stagger the monthly full scans** by choosing a different minute and day in each repository's `cron`, so they do not all use the
  subscription window at the same time.
- **Agree who triages.** Each repository's owners read the comments and the full-scan report. Security reviews confirmed Critical
  and High findings.
- **Review the plan every quarter:** the token budgets, `max-usage`, the pinned SHA, and the pilot measures above.

## Rollback

Any repository can stop at any time:
- delete or disable its workflow file;
- remove the secret.

Nothing else in the repository depends on RepoMap.
