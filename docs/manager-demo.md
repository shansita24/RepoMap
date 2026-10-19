# Demo script for your manager (about 10 minutes)

Two ways to show it. **A** works today, offline, with real recorded output. **B** is the live version on GitHub; it needs the repository pushed first.

## A. Today: the recorded demo (nothing to set up, no model quota needed)

1. Start it (opens the browser):
   ```bash
   python -m evaluation.dashboard_demo
   ```
2. **The dashboard (2 min).** Two rows appear. The first is a finished review of a pull request; the second says *queued*, then moves through the real pipeline stages (scan, scope, filter,
   confidence, assessment, investigation) with a token bar against the 150,000 budget, and completes. Say: "this is what appears the moment a PR is raised."
   Be upfront that the second row is a *replay* of a recorded real run (its title says so); the stages, counts, tokens and findings are the recorded ones.
3. **Open the finished review (2 min).** Point at what each finding carries: exact file and line, severity, confidence with its score, CWE and OWASP, status, and the fix.
   Click "open the full report" for the formal report.
4. **The pull-request comment (1 min).** Open `docs/pr_check_demo/pr-comment.md` (or paste it in a Markdown viewer): this is the comment the check posts on the PR: counts, cost, the ten highest findings
   in a table, and "advisory only, never blocks a merge".
5. **The numbers (3 min).** Open `docs/known-answer-benchmark.md` and show these, in this order:
   * **No model:** 28 of 28 planted weaknesses found, 0 of 14 safe files flagged (42 labelled files).
   * **With a model, on a 15-file PR (8 vulnerable, 7 safe):** best run **7 of 8 real bugs confirmed, 0 of 7 safe files flagged, 47,453 tokens, about 7 minutes**.
   * **Cost, against Week 1:** about 57,000 tokens per finding sent to a model originally, about 22,600 with the standard pipeline, about 4,000 to 9,000 now. All on free tiers: 0 in money.
6. **What it cannot do (1 min).** Say these before they are asked: it is a small test, not an accuracy rate on real code; a weaker verifier model confirmed only 0 to 1 of 8 and the pipeline then
   hands the rest to a person as "needs review" (it never calls them safe); it can miss things, and models can dismiss a real bug; the workflow has not yet run on GitHub.

Do not say: "no false positives", "works perfectly on all repos", or any accuracy percentage for real code. The honest claim is: it caught 7 of 8 planted bugs in a labelled test, raised no false alarm on
the 7 safe files, ran for free, never blocks a merge, and has a dashboard; the next step is a larger labelled test on real repositories (`docs/next-steps.md`).

## B. Live on GitHub (do this once beforehand, 15 minutes)

1. Push and open a pull request into `main`:
   ```bash
   git remote add origin https://github.com/shansita24/repomap.git
   git push -u origin feat/full-stack-tiers
   ```
2. Repository settings, Secrets and variables, Actions: add the secret `GROQ_API_KEY` (and optionally `GEMINI_API_KEY`). Set the variables `REPOMAP_VERIFICATION_PROVIDER=groq`,
   `REPOMAP_VERIFICATION_MODEL=qwen/qwen3.8-27b`, `REPOMAP_HYPOTHESIS_PROVIDER=groq`, `REPOMAP_HYPOTHESIS_MODEL=qwen/qwen3.8-27b`.
   Do not make the check a *required* status check.
3. For the dashboard to see GitHub's runs it must be reachable from the internet: host `repomap dashboard` (see `docs/dashboard.md`) and set the variable `REPOMAP_DASHBOARD_URL` and the secret
   `REPOMAP_DASHBOARD_TOKEN`. Skip this if you only want the PR comment.
4. Live demo: create a branch that adds a file with a planted weakness (for example `cur.execute("SELECT * FROM users WHERE name = '" + name + "'")` fed from `request.args`), open a PR, and show
   (a) the check starting by itself, (b) the dashboard row going queued to running to completed, (c) the sticky comment with the finding, and (d) that the merge button is not blocked.
   Push a second commit and show the comment updating in place instead of a new one.

Have the recorded demo (A) ready as the fallback: a live run depends on the network, GitHub and the model's free-tier quota.

## Checklist before the meeting

- [ ] `python -m evaluation.dashboard_demo` opens and the second row completes.
- [ ] You can open `docs/pr_check_demo/triage-report.html` and `docs/known-answer-benchmark.md`.
- [ ] Keys: rotate any key ever pasted into a chat; keep keys only in `.env` / GitHub secrets, never in the repository.
- [ ] If doing B: the first Actions run has been done once, so you know it works before the meeting.
