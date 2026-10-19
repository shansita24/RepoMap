### RepoMap security review
repo · run `live2`

| Result | Count |
|---|---:|
| Confirmed vulnerabilities | 8 |
| Reported without AI (git history, known-vulnerable dependency) | 0 |
| Need review (a person must decide) | 0 |
| Undecided or unverified | 3 |
| Refuted (not listed) | 0 |

**By severity:** 1 critical, 7 high, 3 medium, 0 low

**Scope:** the scan produced 36 findings and 10 went to AI review.

**AI cost:** 31,871 tokens, 25 model calls, 395 seconds.

**Highest finding:** Critical: OS command injection (`CMD-001/app.py:7-7`)

> **Not cleared:** 3 findings have no verdict yet (a quota, a budget or an outage). They are not cleared.


**Full report:** `triage-report.html` (readable) and `triage-report.json` (machine-readable), in the same folder as this summary.