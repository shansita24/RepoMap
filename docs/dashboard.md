# Admin dashboard

`repomap dashboard` shows every pull-request review from the moment the PR is raised to the finished result: queued, running (live stage, tokens spent
against the budget), completed (each finding with file and line, severity, confidence, CWE/OWASP, status and the fix, plus the full report), or failed.

Status: implemented and tested locally (`tests/test_dashboard.py`, 12 tests). **Not yet exercised from GitHub Actions**: no pull request has been raised on
GitHub, so the workflow's "PR raised" step has not run. The local path (below) has been run end to end.

## Run it

```bash
python -m evaluation.dashboard_demo          # demo: a recorded real review plus a replayed one that moves queued -> running -> completed
repomap dashboard --dir .repomap-dashboard   # the real dashboard on http://127.0.0.1:8765
```

## How a review reaches it

```
PR raised ─► workflow step 1: POST /api/events {start}        row appears: "PR raised, review queued"
          ─► repomap pr-check ...                              POST {stage} as the pipeline reports progress (scan, scope, filter, assess, verify) + tokens used
          ─► finished                                          POST {finish}: counts, findings, tokens, the full HTML report
```

* Events are keyed `<owner/repo>#<pr>@<head sha>`, so a new push to the same PR is a new row and the workflow's first step and `pr-check` meet in one record.
* On one machine, `repomap pr-check --dashboard-dir DIR` writes straight into the registry and no server is needed to record (the server only displays it).
* `pr-check` never fails because of the dashboard: every send is wrapped, a dead dashboard only means no row.

## Hosting it so GitHub can reach it

GitHub's runners must be able to reach the dashboard's URL, so it needs a host with a public address (a small VM, a container, an internal server) or a tunnel.

```bash
export REPOMAP_DASHBOARD_ADMIN_TOKEN=<long random string>     # to view
export REPOMAP_DASHBOARD_INGEST_TOKEN=<another long random string>   # for the workflow to post
repomap dashboard --dir /var/lib/repomap --host 0.0.0.0 --port 8765    # put TLS (a reverse proxy) in front of it
```

Then in the GitHub repository: variable `REPOMAP_DASHBOARD_URL` (for example `https://repomap.example.com`) and secret `REPOMAP_DASHBOARD_TOKEN` (the ingest token).
Open `https://repomap.example.com/login?token=<admin token>` once; the browser then keeps a cookie. The workflow's dashboard step is skipped when the variable is unset.

## Security properties (tested)

* Everything shown comes from the repository under review and is untrusted: the page writes it with `textContent` only (no `innerHTML`), under a Content-Security-Policy with
  `default-src 'none'` and `frame-ancestors 'none'`; the stored full report is served with `Content-Security-Policy: sandbox`.
* Binding to anything but 127.0.0.1 is refused unless both tokens are set. Tokens are compared in constant time, never logged, never stored in the registry. The admin token
  cannot post events and the ingest token cannot read them.
* A registry key is sanitised before it becomes a file name; a key such as `../../x` cannot leave the registry directory. Bodies over 2 MB are refused.
* The workflow passes pull-request text (title, author, branch) to its shell step only through environment variables, never by `${{ }}` substitution into the script
  (a test enforces this for every step), because a PR title is attacker-controlled.

## Limits

* It is a viewer of what `pr-check` reports: it does not start reviews, re-run them, change settings or manage users. One shared admin token, no per-user accounts.
* The registry is JSON files on disk: fine for hundreds of reviews, not a database. No retention policy yet (delete old files under `runs/` and `reports/`).
* Stage text is the pipeline's own progress line; there is no percentage because the number of model calls is not known in advance (tokens against the budget is the progress bar).
* Plain HTTP unless you put TLS in front of it.
