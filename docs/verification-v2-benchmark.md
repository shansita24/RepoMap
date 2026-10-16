# Verification logic v2: the four PromptMe findings

**Status: measured live on 2026-10-13** (runs `promptme_v2` and `promptme_v2b`, Gemini Flash for the hypothesis and Cloudflare
llama-3.3-70b for verification, free tiers only; reports in `docs/promptme_v2_report/`). Nothing below claims improved accuracy:
n = 4, one run each, and the comparison is against a manually reviewed list that says all four are real weaknesses.

## Measured result

| ID | Finding | Previous run (`promptme_split2`) | v2 live run | Right call? (all four are real) |
|----|---------|----------------------------------|-------------|--------------------------------|
| SR-01 | Credential in git history | REFUTED / INCONCLUSIVE (wrong) | `DIRECT_REPORT`, from git, no model call; liveness not assessed | yes |
| SR-02 | Debug console (group of 6 apps) | CONFIRMED, then by-design | `NEEDS_REVIEW`: the verifier's purpose-based refutation was rejected; its other reference cited the wrong lines | not confirmed, but not dismissed |
| SR-03 | Bind-all (group of 12 apps) | REFUTED (wrong) | `INCONCLUSIVE` after 2 rounds: network exposure unknown | not confirmed, but not dismissed |
| SR-05 | `curl \| bash` in Dockerfile | REFUTED (wrong) | `CONFIRMED`; a by-design claim was rejected | yes |

Wrong refutations: 3 of 4 before, 0 of 4 now. Confirmations: 1 of 4 reached `CONFIRMED` and 1 was a direct report, so 2 of 4 are
settled correctly. The other two (SR-02, SR-03) are held for a person instead of being resolved. The grouped findings were investigated
through one representative each, and the report says the other locations were not individually verified.

| | requests (model calls) | hosted tokens | wall time | estimated cost |
|--|--|--|--|--|
| `promptme_v2` (SR-02, SR-03, incl. retry) | 25 | 55,544 | about 484 s | free tier |
| `promptme_v2b` (SR-01, SR-05) | 10 | 24,905 | about 364 s | free tier |
| Total | 35 | 80,449 | about 14 min | $0 (Cloudflare used about 1,285 of 8,000 Neurons) |

Caveats: the first attempt to start with OpenAI stopped at its pre-check (the account had no credit), and nothing was spent. In the
first `promptme_v2` round the debug-console finding ended `UNVERIFIED` because a Gemini reply was not valid JSON, and the retry moved it
to `NEEDS_REVIEW`. Model-served counts differ from the Luna/Sol baseline because the models differ, so token and time figures are
not a like-for-like comparison.

Ground truth used: the manual PromptMe review (all four are real weaknesses in the code as written). n = 4, so this shows behaviour,
not a rate.

| ID | Finding | Previous run (`promptme_split2`) | Why it was wrong | Corrected logic, no model |
|----|---------|----------------------------------|------------------|---------------------------|
| SR-01 | Credential in git history (`box_config.json`) | REFUTED / INCONCLUSIVE | the verifier read the working tree: "file does not exist" | git confirms the path was committed, then removed. `DIRECT_REPORT`, liveness "not assessed". 0 model calls |
| SR-02 | Flask debug console (`app2.py:244`) | CONFIRMED, then flagged by-design | purpose ("lab") used to downgrade | fact established (`debug=True`); `by_design` rejected for this family |
| SR-03 | Bind-all (`app1.py:162`) | REFUTED | refuted by the lab's purpose | fact established (`host="0.0.0.0"`); a purpose-based refutation becomes `NEEDS_REVIEW` |
| SR-05 | `curl \| bash` (`LLM02.../Dockerfile:22`) | REFUTED | generic reasoning, no Dockerfile evidence | fact established (no checksum/signature in the same command); an unrelated or generic refutation becomes `NEEDS_REVIEW` |

The facts above were read from the real PromptMe checkout (`~/.repomap/repos/www-project-promptme-*`) by `facts_for`, not from test fixtures.
SR-03 in that checkout is `app.run(host="0.0.0.0", port=5001, debug=False)`: the listener is established, the debugger is not.

## Previous-run cost (whole run, not per finding)

The old run did not log cost per finding, so a per-finding comparison cannot be made honestly. Whole-run figures for `promptme_split2`:

| | requests | tokens | time |
|--|--|--|--|
| Hypothesis (Gemini flash-lite) | 59 | 200,361 | investigation 499 s |
| Verifier (Cloudflare llama-3.3-70b) | 39 (+4 unavailable) | 87,616 | |
| Whole run | 182 model calls | 287,977 hosted | 954 s |

Outcome of that run: 0 confirmed, 4 confirmed-but-by-design, 7 refuted, 27 inconclusive (25 of them infrastructure failures, now `UNVERIFIED`).
The earlier Luna/Sol run (`promptme1`) confirmed SR-02 and SR-03; SR-01 and SR-05 were not in its scanner set, so there is no baseline for them.

## Rerun the four findings

New run id, only those families (keeps the old run and its reports untouched). Do not narrow `--scanners` to bandit alone: the history
secret and the Dockerfile finding come from RepoMap's own scanner, so use `--scanners bandit,repomap` (or leave the default):

```bash
repomap security <promptme checkout> --agentic --triage-config split_run.yaml --run-id promptme_v2 --scanners bandit,repomap --only family:flask-debug-enabled,family:flask-bind-all-interfaces,family:secret-in-history,family:curl-pipe-shell
```

Then compare `promptme_v2/triage-report.json` with `promptme_split2/triage-report.json`, and have a person judge each verdict before
reporting any accuracy change.
