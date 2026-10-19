<!-- repomap-review -->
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

#### Findings (13)

| Severity | Confidence | Location | Standard | How to fix |
|---|---|---|---|---|
| Critical | High (0.98) | `CMD-001/app.py:7` | CWE-78 · A03:2021 | **OS command injection**<br>Use `subprocess.run` with a list of arguments and `shell=False`, or validate/sanitize the input strictly. |
| High | High (1.00) | `CFG-001/app.py:6` | CWE-489 · A05:2021 | **Debug mode enabled on a dev server**<br>Disable debug mode in production environments or use a production-grade WSGI server. |
| High | High (0.98) | `DESER-001/app.py:7` | CWE-502 · A08:2021 | **Insecure deserialization**<br>Use a safe serialization format like JSON or implement strict validation and allowlisting for pickle data. |
| High | High (0.98) | `SQLI-001/app.py:9` | CWE-89 · A03:2021 | **SQL injection**<br>Use parameterized queries or prepared statements to separate SQL logic from data. |
| High | High (0.95) | `CFG-001/app.py:3` | CWE-489 · A05:2021 | **avoid hardcoded config SECRET KEY**<br>Load the secret key from an environment variable or a secure configuration file. |
| High | High (0.95) | `PATH-001/app.py:8` | CWE-22 · A01:2021 | **Path traversal**<br>Validate and normalize the file path, ensuring it stays within the intended BASE directory, or use a secure file serving mechanism. |
| High | High (0.95) | `SSRF-001/app.py:7` | CWE-918 · A10:2021 | **Server-side request forgery**<br>Validate and restrict the URL to a whitelist of allowed domains or protocols, and block internal IP ranges. |
| High | High (0.95) | `XSS-002/server.js:4` | CWE-79 · A03:2021 | **Cross-site scripting**<br>Use a templating engine with auto-escaping (e.g., EJS, Pug) or manually escape the input using a library like `escape-html` before inserting it into the HTML string. |
| Medium | High (0.90) | `XSS-002/server.js:2` | CWE-693 · A05:2021 | **No CSP or standard security headers set**<br>Use the helmet middleware or manually set security headers like Content-Security-Policy, Strict-Transport-Security, and X-Content-Type-Options. |
| Medium | Low (0.50) | `AUTHZ-001/app.py:8` | CWE-639 · A01:2021 | **Resource looked up by identifier with no ownership check** _(unverified)_<br>Look the object up with the caller's identity (for example `Order.query.filter_by(id=id, owner_id=current_user.id)`) and return 404/403 when it is not theirs. |
| | | | | _3 more in the full report_ |