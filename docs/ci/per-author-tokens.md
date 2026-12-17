# Per-author CI: each developer's PR reviewed on their own Claude Code token

Two GitHub Actions workflows that run RepoMap in a repository without anyone having to add
flags or a shared budget:

| Workflow | Trigger | Scope | Token |
|---|---|---|---|
| [`consumer/repomap-pr-review.per-author.yml`](consumer/repomap-pr-review.per-author.yml) | every pull request | only the changed code (`pr-check`) | the **PR author's own** Claude Code token |
| [`consumer/repomap-full-scan.yml`](consumer/repomap-full-scan.yml) | monthly + manual | the **whole repository** + git history | one shared/service token |

Both are **advisory**: every job is `continue-on-error`, the commands always exit 0, and neither
uses `--fail-on`. They never block a merge unless you add them to branch protection's required
checks (don't, until you know the false-positive rate on your code).

> Prefer one token for the whole repo? Use [`consumer/repomap.yml`](consumer/repomap.yml) instead —
> it combines PR review and the monthly scan on a single `CLAUDE_CODE_OAUTH_TOKEN` secret. The
> per-author files in this doc are for teams that want each developer's PR charged to, and verified
> on, that developer's own Claude subscription.

---

## How a PR is reviewed on the author's token

Each developer stores one repository secret:

```
CLAUDE_CODE_OAUTH_TOKEN_<THEIR_GITHUB_LOGIN>
```

The value comes from `claude setup-token` (a Claude Code subscription token — **not** an Anthropic
API key; RepoMap drives the `claude` CLI). GitHub stores secret names upper-cased and matches them
case-insensitively, so login `shansita24` → secret `CLAUDE_CODE_OAUTH_TOKEN_SHANSITA24`.

The PR workflow selects the right one by the pull request's author:

```yaml
env:
  CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets[format('CLAUDE_CODE_OAUTH_TOKEN_{0}', github.event.pull_request.user.login)] }}
```

Only that one secret is ever resolved — the workflow never dumps the whole secrets context. When
`shansita24` opens a PR, the review runs on **their** subscription; when someone else does, on
theirs. RepoMap then posts a single sticky comment on the PR (updated in place on every push) and
attaches the full HTML/JSON/SARIF report as a run artifact.

If there is **no** matching secret — a new developer, a **fork** PR (forks get no secrets at all),
or a login that contains `-` (see below) — the token is empty and `pr-check` **degrades to a
scanner-only review**: it still comments, labels every finding as unverified, and still exits 0.

---

## Setup

1. **Add the workflows.** Copy both files into each repository's `.github/workflows/`:
   - `repomap-pr-review.per-author.yml`
   - `repomap-full-scan.yml`

2. **Point the install line at your RepoMap.** RepoMap is not on PyPI, so both files install it
   from git. Edit the `pip install` line in each:
   ```yaml
   pip install "repomap[triage,external] @ git+https://github.com/<owner>/RepoMap@<ref>"
   ```
   Pin `<ref>` to a release tag or commit SHA. If the RepoMap repo is **private**, store a
   read-only PAT as the secret `REPOMAP_INSTALL_TOKEN` and use the commented `x-access-token`
   variant. (Long term, publishing RepoMap to an internal package index is simpler than git installs.)

3. **Developers add their own token secret.** Each dev, once:
   ```bash
   claude setup-token            # prints the token
   ```
   then **Settings → Secrets and variables → Actions → New repository secret**, named
   `CLAUDE_CODE_OAUTH_TOKEN_<THEIR_LOGIN>`. Store it only as a secret — never in a file or a log.

4. **Add the service token for the monthly scan.** One shared secret `CLAUDE_CODE_OAUTH_TOKEN`
   (a dedicated security/service account's `claude setup-token`) drives the scheduled whole-repo
   scan, which isn't tied to any PR author.

5. **Workflow permissions.** Leave the default read access; the PR job requests `pull-requests: write`
   itself, and the monthly job requests `security-events: write` to upload to code scanning.

6. **Do not make the checks required** in branch protection.

Optional repository **variables** (both workflows read them, with the defaults shown):
`REPOMAP_PR_SCOPE` (`new` | `slice`), `REPOMAP_TOKEN_BUDGET` (`150000`), `REPOMAP_TIME_LIMIT` (`900`),
`REPOMAP_MAX_USAGE` (`0.8`; `0` = no cap).

---

## What each run does

**PR review** (`repomap pr-check`): diffs against the merge base, runs the scanners
(Semgrep, Bandit, Gitleaks, Checkov, RepoMap's own rules) on the change and on the base, keeps only
what the PR introduced or worsened, then investigates and adversarially verifies with the author's
models (`sonnet` hypothesis ↔ `opus` verifier). Bounded by `--token-budget` and `--max-seconds`; a
new push cancels the in-flight review (`concurrency`).

**Monthly full scan** (`repomap security .`): the whole repository plus git history, AI discovery and
verification, resumable (dispatch again with the same `run-id`). Uploads SARIF to GitHub code
scanning and a 90-day report artifact. Because the defaults are now "complete scan", the bare
`repomap security .` runs the AI pipeline + external scanners and degrades on its own if the token
is missing.

---

## Security notes

- **Fork PRs get no secrets.** Using the `pull_request` trigger (not `pull_request_target`) means a
  fork PR simply has no token and degrades to a scanner-only review. This is the safe behavior — do
  not switch to `pull_request_target` to "fix" it.
- **The job never executes the PR's code.** RepoMap is installed as a package and the target repo is
  only parsed and read, never built or run. Keep it that way: do **not** add a `pip install -e .` of
  the checked-out PR or any step that runs code from the PR — that is what would turn secret access
  into a supply-chain risk.
- **Hyphenated logins.** GitHub secret names cannot contain `-`, so `CLAUDE_CODE_OAUTH_TOKEN_<login>`
  cannot exist for a login like `jane-doe`, and the one-line lookup returns empty (that author gets a
  scanner-only review). To cover every login, the PR file includes a commented drop-in step that
  sanitizes the login (`-` → `_`, upper-cased) and selects from `toJSON(secrets)`; it exposes all
  secrets to that one step (masked in logs), which is safe only because the job never runs PR code.
- **A token is an identity.** Reviewing a PR on the author's token spends the author's own Claude
  usage and acts as them. Store tokens only as secrets, and rotate any token that was ever written to
  a file, a log, or a chat (`claude setup-token` issues a new one).
