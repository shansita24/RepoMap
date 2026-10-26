<!-- repomap-review -->
### RepoMap security review
demo_run · run `pr-check`

**Review status: Action required**

#### Findings attributed to this pull request

**6 open finding(s)** (3 new, 3 worsened) · verification: 5 confirmed, 1 unverified · severity: 1 critical, 2 high, 3 medium
From 7 scanner detection(s) attributed to this change: 2 merged as duplicates of the same issue, leaving 5 unique finding(s): 5 still open, 0 refuted by the verifier (not listed), 0 filtered or deprioritised before review (reasons in the full report). Plus 1 removed security control(s), found by comparing guards rather than by a scanner.

#### Highest priority

- **Critical · Confirmed · Worsened:** OS command injection (`demo_pr_scope/app.py:27`)
- **High · Confirmed · New:** Server-side request forgery (`demo_pr_scope/fetch.py:10`)
- **Medium · Confirmed · Worsened:** SQL injection (`demo_pr_scope/store.py:19`)

#### Removed security controls (1)

- **POST /users/<int:uid>/delete** at `demo_pr_scope/app.py:12`: at the merge base POST /users/<int:uid>/delete was protected by `@login_required` (decorator); this pull request leaves it with no authentication guard. Callers who could not reach POST /users/<int:uid>/delete before this change can now. Classified as *worsened*; a fact from comparing the guards at the merge base and the head; no model reviewed it.

**AI usage:** 36,752 hosted tokens, 20 model calls, 277 s.

#### Findings (6)

| # | Severity | Verification | PR | Finding | Location | CWE · OWASP |
|---|---|---|---|---|---|---|
| 1 | Critical | Confirmed | Worsened | **OS command injection**<br>`command-injection` | `demo_pr_scope/app.py:27` | CWE-78 · A03:2021 |
| 2 | High | Confirmed | New | **Server-side request forgery**<br>`ssrf` | `demo_pr_scope/fetch.py:10` | CWE-918 · A10:2021 |
| 3 | Medium | Confirmed | Worsened | **SQL injection**<br>`sqli` | `demo_pr_scope/store.py:19` | CWE-89 · A03:2021 |
| 4 | Medium | Confirmed | New | **Missing function-level authorization**<br>`missing-authorization` | `demo_pr_scope/app.py:12` | CWE-862 · A01:2021 |
| 5 | Medium | Confirmed | New | **Service exposes routes with no authentication**<br>`service-without-authentication` | `demo_pr_scope/app.py:12` | CWE-306 · A07:2021 |
| 6 | High | Unverified | Worsened | **Authentication check removed from POST /users/<int:uid>/delete**<br>`security-control-removed` | `demo_pr_scope/app.py:12` | CWE-306 · A07:2021 |

<details><summary>Details: why each finding belongs to this pull request, evidence, verification, fix</summary>

**1. OS command injection** (`demo_pr_scope/app.py:27`)
- Why this pull request: at the merge base this was suppressed (low, confidence 30%); this pull request makes it reportable
- Evidence: demo_pr_scope/app.py:26-27: Shows direct concatenation of user input into a shell command executed with shell=True. (checked by the verifier); demo_pr_scope/app.py:24-28: The 'host' query parameter is read directly from the request and concatenated into a shell command string executed with shell=True.…
- Verification: Confirmed, a verifier checked the evidence in the repository
- Fix: Use subprocess.run with a list of arguments (e.g., ['ping', '-c', '1', host]) and validate the host format to prevent shell interpretation.

**2. Server-side request forgery** (`demo_pr_scope/fetch.py:10`)
- Why this pull request: not present at the merge base b00470f9b2fc
- Evidence: demo_pr_scope/fetch.py:9-10: Shows direct use of user-provided URL in an HTTP GET request without any validation. (checked by the verifier); demo_pr_scope/fetch.py:7-10: The 'url' query parameter is passed directly to requests.get() with no validation, allowlist, scheme/host restriction, or authenti…
- Verification: Confirmed, a verifier checked the evidence in the repository
- Fix: Validate and restrict the URL to allowed domains or schemes, and block requests to internal IP ranges and metadata endpoints.

**3. SQL injection** (`demo_pr_scope/store.py:19`)
- Why this pull request: at the merge base no remote input reached this sink; now http-parameter does (demo_pr_scope/app.py:33): this change makes it reachable
- Evidence: demo_pr_scope/app.py:31-34: User-controlled 'table' query parameter flows directly into export_rows with no sanitization (checked by the verifier); demo_pr_scope/store.py:18-19: f-string interpolation of table into SQL query allows injection (checked by the verifier)
- Verification: Confirmed, a verifier checked the evidence in the repository
- Fix: Validate the table name against a whitelist of allowed table names, or use parameterized queries where the database driver supports table-name binding.

**4. Missing function-level authorization** (`demo_pr_scope/app.py:12`)
- Why this pull request: not present at the merge base b00470f9b2fc
- Evidence: demo_pr_scope/app.py:11-14: No auth decorator, no middleware, no ownership check; the handler directly deletes the user. (checked by the verifier); demo_pr_scope/app.py:1: The file is explicitly a demo/test module with planted issues, not production code. (checked by the verifier); demo_pr_scope/app.py:8: The Flask app is created with no before_request hooks, no auth middleware, and no login_required decorator anywhere in the file. (check…
- Verification: Confirmed, a verifier checked the evidence in the repository
- Fix: Add authentication and authorization checks (e.g., require an authenticated admin role and verify the caller owns or is authorized to delete the target user) before invoking store.delete_user.

**5. Service exposes routes with no authentication** (`demo_pr_scope/app.py:12`)
- Why this pull request: not present at the merge base b00470f9b2fc
- Evidence: demo_pr_scope/app.py:1: The module docstring explicitly states this is a demo service for testing, not production code. (checked by the verifier); demo_pr_scope/app.py:11-14: The route has no authentication or authorization decorator, no middleware, and no in-function check. Any caller can delete any user…; demo_pr_scope/app.py:8: No before_request hook, no login_required, no API key check anywhere in the file. The Flask app is created with no auth configuration.…
- Verification: Confirmed, a verifier checked the evidence in the repository
- Fix: No remediation needed for this demo file; if this pattern appears in production code, add authentication middleware or decorators to all routes.

**6. Authentication check removed from POST /users/<int:uid>/delete** (`demo_pr_scope/app.py:12`)
- Why this pull request: at the merge base POST /users/<int:uid>/delete was protected by `@login_required` (decorator); this pull request leaves it with no authentication guard
- Evidence: demo_pr_scope/app.py:15 — at the merge base: @login_required; demo_pr_scope/app.py:12 — now: POST /users/<int:uid>/delete with no authentication guard detected
- Verification: Unverified, a fact from comparing the guards at the merge base and the head; no model reviewed it
- Fix: Restore the authentication check on POST /users/<int:uid>/delete, or confirm the route is meant to be public and protected elsewhere.

</details>

#### Pre-existing findings and backlog

2 pre-existing issue(s) in code this pull request edits and 3 elsewhere were present at the merge base (`b00470f9b2fc`). They were not re-investigated by AI in this review and are not necessarily safe or fixed; the scheduled full scan tracks them.

<details><summary>2 pre-existing issue(s) in code this pull request edits (FYI)</summary>

- `demo_pr_scope/app.py:27` subprocess injection: this pull request edits the flagged line
- `demo_pr_scope/store.py:15` SQL injection: this pull request edits `report`, which its source-to-sink path runs through (demo_pr_scope/app.py:20)

</details>

#### Fixed findings

None: no finding present at the merge base is gone after this change.
- Not fixed, replaced by a worse finding: `demo_pr_scope/app.py:15` Resource looked up by identifier with no ownership check is now `missing-authorization`

