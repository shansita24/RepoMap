### RepoMap security review
repo · run `pr-check`

| Result | Count |
|---|---:|
| Confirmed vulnerabilities | 11 |
| Reported without AI (git history, known-vulnerable dependency) | 0 |
| Need review (a person must decide) | 0 |
| Undecided or unverified | 2 |
| Refuted (not listed) | 0 |

**By severity:** 1 critical, 7 high, 3 medium, 1 low

**Scope:** the scan produced 36 findings and 13 went to AI review.

**AI cost:** 47,453 tokens, 35 model calls, 425 seconds.

**Highest finding:** Critical: OS command injection (`CMD-001/app.py:7-7`)

> **Not cleared:** 2 findings have no verdict yet (a quota, a budget or an outage). They are not cleared.


**Full report:** `triage-report.html` (readable) and `triage-report.json` (machine-readable), in the same folder as this summary.