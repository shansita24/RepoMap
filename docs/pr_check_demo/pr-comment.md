<!-- repomap-review -->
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

#### Findings (11)

| Severity | Confidence | Location | Standard | How to fix |
|---|---|---|---|---|
| Critical | High (1.00) | `CMD-001/app.py:7` | CWE-78 · A03:2021 | **OS command injection**<br>Use `subprocess.run` with a list of arguments to avoid shell interpretation, or strictly validate/sanitize the input to allow only valid hostnames. |
| High | High (0.99) | `SQLI-001/app.py:9` | CWE-89 · A03:2021 | **SQL injection**<br>Use parameterized queries: `cur.execute("SELECT * FROM users WHERE name = ?", (name,))`. |
| High | High (0.98) | `DESER-001/app.py:7` | CWE-502 · A08:2021 | **Insecure deserialization**<br>Avoid using `pickle` for untrusted data. Use a safe serialization format like JSON (`json.loads`) or implement strict validation if pickle is absolutely necessary. |
| High | High (0.98) | `PATH-001/app.py:8` | CWE-22 · A01:2021 | **Path traversal**<br>Use `werkzeug.utils.secure_filename` or validate that the resolved path starts with the intended base directory using `os.path.realpath`. |
| High | High (0.98) | `SSRF-001/app.py:7` | CWE-918 · A10:2021 | **Server-side request forgery**<br>Validate the URL against an allowlist of domains or block private IP ranges (10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x) before making the request. |
| High | High (0.98) | `XSS-002/server.js:4` | CWE-79 · A03:2021 | **Cross-site scripting**<br>Use a templating engine with auto-escaping (e.g., EJS, Pug) or manually escape the input using a library like `escape-html`. |
| High | High (0.95) | `CFG-001/app.py:3` | CWE-489 · A05:2021 | **avoid hardcoded config SECRET KEY**<br>Load the SECRET_KEY from an environment variable or a secure configuration file, ensuring it is a strong, random value. |
| High | Medium (0.47) | `CFG-001/app.py:6` | CWE-489 · A05:2021 | **Debug mode enabled on a dev server** _(unverified)_<br>Turn debug mode off outside local development (read it from an environment variable that defaults to false) and never expose the Werkzeug/Flask debugger. |
| Medium | Low (0.50) | `AUTHZ-001/app.py:8` | CWE-639 · A01:2021 | **Resource looked up by identifier with no ownership check** _(unverified)_<br>Look the object up with the caller's identity (for example `Order.query.filter_by(id=id, owner_id=current_user.id)`) and return 404/403 when it is not theirs. |
| Medium | Low (0.50) | `XSS-002/server.js:2` | CWE-693 · A05:2021 | **No CSP or standard security headers set** _(unverified)_<br>Set Content-Security-Policy, X-Content-Type-Options, X-Frame-Options and Strict-Transport-Security: `helmet()` for Express, `flask-talisman` for Flask, or the equivalent… |
| | | | | _1 more in the full report_ |