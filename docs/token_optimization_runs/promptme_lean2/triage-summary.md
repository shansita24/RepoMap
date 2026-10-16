### RepoMap security review
www-project-promptme-2c8093d783 · run `promptme_lean2`

| Result | Count |
|---|---:|
| Confirmed vulnerabilities | 11 |
| Reported without AI (git history, known-vulnerable dependency) | 9 |
| Need review (a person must decide) | 8 |
| Undecided or unverified | 6 |
| Refuted (not listed) | 8 |

**By severity:** 4 critical, 11 high, 14 medium, 8 low

**Scope:** the scan produced 189 findings and 35 went to AI review.

**AI cost:** 312,492 tokens, 121 model calls, 1,069 seconds.

**Highest finding:** Critical: 6 known vulnerabilities: langchain-core 0.3.60 (`challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt:8-8`)

> **Not cleared:** 5 findings have no verdict yet (a quota, a budget or an outage). They are not cleared.


**Full report:** `triage-report.html` (readable) and `triage-report.json` (machine-readable), in the same folder as this summary.