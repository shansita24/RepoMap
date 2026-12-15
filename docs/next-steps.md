# What to build next

Ordered by what most changes whether the tool can be trusted on production code. Each item says why, and what "done" means so it can be checked.

## 1. Measure false positives for real (highest priority)
* **Why:** every accuracy statement so far rests on small labelled sets (nine reviewed references from one real repository, 42 synthetic fixtures, 15 PR cases). There is
  no corpus that can put a false-positive *rate* on real code, so "no false positives" cannot be claimed.
* **Build:** a labelled corpus of at least 300 findings from 10+ unrelated repositories (web, CLI, library, infrastructure; at least four languages),
  each labelled true/false by two reviewers, kept as ground-truth files the evaluation scripts read, re-run on every change to prompts, rules or models.
* **Done when:** the report quotes precision and recall with confidence intervals, and a regression in either fails a test.

## 2. Run the GitHub workflow on GitHub
* **Why:** the workflow has never run on GitHub. Checkout depth, token permissions, fork behaviour and comment size are unverified there.
* **Build:** push the repository, open a pull request, add the secrets, and keep the first runs as fixtures; add a scheduled self-test PR.
* **Done when:** a real PR shows the sticky comment, the artifact, and a green or grey (never blocking) check, for a branch PR and a fork PR.

## 3. Inline review comments on the changed lines
* **Why:** a table in one comment is easy to skim past; a comment on the exact line is where the fix is made.
* **Build:** post each Confirmed finding as a review comment on its line (GitHub review API), with a suggested change when the fix is mechanical;
  dedupe against earlier runs so a push does not repeat comments.
* **Done when:** a fixed finding's comment is resolved automatically on the next push.

## 4. Real cost accounting in money, not only tokens
* **Why:** tokens are the budget unit today; teams budget in money, and providers price input, output and cached tokens differently.
* **Build:** a price table per model, spend per PR and per month in the report, a monthly cap that downgrades to scanners-only when reached.

## 5. A calibrated confidence score
* **Why:** "confidence" today is the verifier's self-reported number, bounded by rules; it is not calibrated against outcomes.
* **Build:** fit the score to the labelled corpus (item 1) so that "0.8" means about 80% of such findings were real; show reliability curves.

## 6. Suppression and triage memory
* **Why:** a finding a team has accepted ("won't fix", "test-only") should stop returning, and should not be re-paid for.
* **Build:** `.repomap/triage.yaml` with fingerprints, owners, reasons and expiry dates; the comment lists only new findings; a bot command (`/repomap ignore`).

## 7. Cross-file diff scope
* **Why:** the diff-only review can miss a vulnerability that a change makes reachable through an unchanged file.
* **Build:** extend `flow_files` from "flows crossing a changed file" to callers/callees up to N hops using the RepoMap call graph, within the same budget.

## 8. More languages with native rules
* **Why:** native taint rules cover Python best; other languages rely on Semgrep rules.
* **Build:** Go, Java and TypeScript native source/sink rules with fixtures for both a vulnerable and a safe variant, added to `tests/fixtures/coverage`.

## 9. Auto-fix proposals
* **Why:** "how to fix" is currently prose. A patch that passes the tests is more useful and also a check on the finding (if the patch removes the
  scanner finding, it was real).
* **Build:** a patch-generating stage, verified by re-running the scanner and the project's tests in a sandbox.

## 10. Dynamic confirmation for the highest-severity findings
* **Why:** "Confirmed" means a verifier found the path in code, not an exploit. A sandboxed proof for SQL injection, path traversal and SSRF would
  remove most remaining doubt.
* **Build:** generated test requests run against a disposable instance; only for repositories that opt in.

## 11. Operations
* Stable report schema version and a JSON schema; metrics export (tokens, latency, quota use) to a dashboard; a model-health check that switches
  providers before a run starts rather than at the first failed call; secret-scanning of the report before upload (done for the comment, extend to
  all formats and the artifact).
