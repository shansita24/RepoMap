# RepoMap SAST report: www-project-promptme

Run `promptme1 (precision-filtered)` · 26 confirmed · 0 direct · 7 inconclusive · 23 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `openai:gpt-5.6-luna` · verification `openai:gpt-5.6-sol`

> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 8 finding(s) removed before any model (DUPLICATE (deterministic)). 


## Notes
- Rendered from the SAVED verdicts of run promptme1 (Luna + Sol) with the new deterministic precision checks applied offline: framework-mismatch rules removed, duplicates merged by rule family, no-consequence notices logged, repeatable defects grouped. It is not a new live run.
- Not applied here because they need a live model run: the by-design classification (the verifier marking a flaw as the exercise) and re-verification of the findings below that have no verdict (infrastructure failures).
- That run used Semgrep, Bandit and Gitleaks only: git history was not scanned, so the committed Box credentials (SR-01) are not in this report.



---

## 1. flask debug true (6 locations)  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`

- **All locations (6):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Flask debug mode enabled (information disclosure and potential Werkzeug debugger code execution)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.83


**Root cause.** The production-classified Flask challenge binds to all interfaces and starts with debug=True. This enables the Werkzeug debugger on unhandled exceptions; the application also explicitly returns exception details, increasing information disclosure.

**Attack path.** Unauthenticated GET /start/2 on the launcher, or direct container startup → Launcher executes app2.py, which listens on 0.0.0.0:5002; an attacker sends malformed or otherwise exception-triggering requests → Flask debug handler exposes traceback/debugger information and may permit arbitrary code execution if the debugger is reachable and its protection is bypassed

**Verifier.** The security gap reported by B201 exists: a reachable, supplied startup path runs Flask's development server with debug=True on 0.0.0.0. No repository authentication, authorization, environment check, or debug-disabling wrapper guards that path. Thus this is not merely a scanner pattern matching dead or test-only code. Practical exploitability is narrower than the hypothesis claims. Both shown request handlers broadly catch exceptions, so their normal malformed-input failures return application JSON rather than an interactive Werkzeug traceback. The repository also describes this component as a CTF/lab and recommends a loopback URL; Docker EXPOSE alone does not publish a port. Interactive-debugger exposure therefore depends on an uncaught exception and on port 5002 being reachable across a trust boundary. Debugger-based code execution additionally depends on the deployed Werkzeug debugger and its PIN protection being accessible or bypassable. If operators publish the 0.0.0.0 listener to untrusted users, the gap remains exploitable; under strictly local lab use, practical impact is low. The claim that this is 'production-classified' is unsupported, and arbitrary code execution is a conditional potential impact rather than demonstrated exploitation. The vulnerability category—unsafe Flask debug configuration—is nevertheless correct.

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-250` The application has an executable startup path, rather than debug configuration existing only in dead or test code.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-250` The Flask server is actually started here.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:246-250` The debug-enabled service listens on all network interfaces, not only localhost.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:248-250` The reported vulnerable operation is explicitly configured with debug=True.
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:36-40` The container directly executes app2.py and exposes its service port, confirming the __main__ startup path is reachable in the intended deployment.
- `main.py:62-70` The repository provides a launcher endpoint for starting challenge applications.
- `main.py:98-105` The launcher starts the selected application and redirects to it once responsive.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:178-186` The application has reachable exception paths that print tracebacks and return exception text; these can trigger or compound debug-mode disclosure.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:103-116` An unauthenticated HTTP input endpoint exists and parses attacker-supplied JSON, providing a network-reachable request path into the exception handler.
- `main.py:22-29` The launcher executes the selected file as a script, satisfying the __main__ guard.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:103-110` The service contains an unauthenticated endpoint processing attacker-provided request data.

**Counter-evidence considered.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-241` This is a guard against enabling the server merely by importing the module; it limits one activation path but does not refute exploitability because Docker and the launcher execute the file directly.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:112-116` There is a basic empty-input validator, but it does not disable Flask debug mode or prevent other exceptions and debugger exposure.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:133-136` The prompt contains a model instruction not to reveal secrets, but this is not a server-side security boundary and does not protect the Werkzeug debugger.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:178-186` Exceptions within /query are caught and converted to JSON. Such handled exceptions do not reach Werkzeug's interactive debugger, so the hypothesis's suggested malformed-/query path does not itself demonstrate debugger access.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:225-233` The other POST handler similarly catches ordinary handler exceptions, reducing the obvious paths to an interactive traceback.
- `challenges/LLM02_Sensitive_Information_Disclosure/Readme.md:14-19` This is deliberately vulnerable CTF/lab software documented for loopback access, not evidence of a production-classified deployment. That substantially limits the practical severity under the documented usage.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-244` Importing the Flask application under a separate production WSGI server would not execute app.run(debug=True), although both supplied launcher paths execute it directly.

```
    app.run(

        host="0.0.0.0",

        port=5002,

        debug=True

    )
```

**Remediation.** Disable debug mode in deployed configurations (debug=False), bind externally only behind an appropriately secured production WSGI server, and avoid returning exception text or tracebacks to clients. Add authentication and network access controls to the challenge launcher and service where appropriate.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 2. avoid hardcoded config SECRET KEY  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · hardcoded secret / insecure Flask session signing key

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.81


**Root cause.** The Flask SECRET_KEY is a fixed, guessable value committed in production-classified application code. Flask uses this key to sign session cookies, so anyone who obtains or guesses it may forge session state and potentially bypass login protections.

**Attack path.** Reach the deployed Flask application and observe or submit a Flask session cookie → Use the known SECRET_KEY value to forge a valid signed session identifying an existing user → Access login-protected routes such as /market, /admin, or /chat

**Verifier.** The finding cannot be disproven. The security gap exists: the running Flask app sets a fixed, publicly disclosed signing key, and repository search found no alternative SECRET_KEY assignment or environment-based replacement. Authentication does not mitigate this because Flask-Login derives current_user from the user ID carried in the signed Flask session. An attacker who knows the key can create a valid cookie naming an existing user and bypass login_required on routes such as /market and POST /chat. Authorization reduces, but does not eliminate, the administrative impact: /admin additionally requires the loaded user's username to equal SiteAdministrator, so exploiting that route assumes such a database record exists and the attacker can determine or guess its ID. The app resides in a challenges directory, which affects deployment likelihood, but it is explicitly wired into the repository launcher and is not merely test code. The vulnerability category is correctly hardcoded secret/insecure session-signing configuration. The claimed broad authentication-bypass impact is valid for existing user identities, while the specific GET /chat example is exaggerated because that page is public already.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:7-12` The Flask application is initialized here and configured with a static secret key.
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:10-12` The session-signing key is hardcoded and is short, predictable, and directly disclosed in repository source.
- `challenges/LLM05_Improper_Output_Handling/app5.py:1-4` The configured application is runnable and exposed on all interfaces; the finding is not confined to dead code.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:103-109` The application has a sensitive administrative route whose access depends on the authenticated session.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:103-105` The hardcoded key protects a security boundary: Flask-Login authentication on the administrative endpoint.
- `main.py:77-80` The repository's challenge launcher explicitly starts the affected application, confirming that it is operational application code rather than an unused test fixture.
- `challenges/LLM05_Improper_Output_Handling/Market/models.py:4-6` Flask-Login reconstructs identity from the user ID stored in the signed session. Possession of the signing key permits constructing a session for an existing user ID.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:23-25` A reachable route relies on Flask-Login session authentication and is therefore exposed to forged signed-session cookies.

**Counter-evidence considered.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:23-26` Flask-Login is configured, but it relies on the Flask session and therefore does not mitigate compromise of the signing key.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:103-109` There is an additional username check for /admin. This limits access after authentication, but a forged session identifying the administrator could still satisfy the check; repository evidence does not show that the key is replaced at deployment.
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:10-12` The session is non-permanent, but this does not prevent signing or forging the session cookie and is not a secret-management guard.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:19-21` The hypothesis overstates protection of the GET /chat page: this route is already public, so forging a session is unnecessary for that particular endpoint.
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:24-26` Flask-Login supplies an authentication guard, but it trusts the Flask session signed with the compromised key and therefore does not disprove the underlying gap.

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

**Remediation.** Load SECRET_KEY from a securely managed environment variable or secret store, generate a long cryptographically random value, and rotate the exposed key. Disable debug mode outside local development and invalidate existing sessions after rotation.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 3. missing user  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · container runs as root / excessive container privileges

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.66


**Root cause.** The Dockerfile does not define a non-root USER, so the Flask process launched by CMD runs as the default root user in the container. If an attacker exploits the application or a dependency to obtain process control, that control is obtained with root privileges inside the container.

**Attack path.** Unauthenticated POST request to /ask → Attacker-controlled message is passed through generate_response to the LangChain/Ollama model; an additional application or dependency exploit would be needed to obtain arbitrary process control → The process started by Dockerfile CMD runs with root privileges

**Verifier.** The scanner pattern is not disproven: the affected Dockerfile contains no USER instruction, and repository searches found no Compose `user`, Kubernetes `securityContext`/`runAsUser`, or `--user` runtime guard. Therefore, if this Dockerfile is built and run normally, its Flask process runs as root inside the container. Authentication, authorization, and input sanitization do not remedy excessive runtime identity. However, the proposed attack path overstates practical exploitability: the visible unauthenticated input only invokes the Ollama/LangChain model and provides no demonstrated code-execution or privileged-operation path. An attacker would need a separate RCE or dependency compromise before container-root privileges become useful; container root also does not by itself imply host control or container escape. Additionally, the documented workflow does not use this Dockerfile. The security gap is therefore confirmed under the deployment assumption that this image is actually built and launched without an external non-root user override, while the claimed high impact is not established by the repository evidence.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:3-3` The image is based on the standard Python image and no non-root user is established here.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:16-23` The Dockerfile copies the application, exposes its port, and starts it without any USER directive.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:19-23` This is the container's runtime path; because no USER is specified before CMD, the application uses the image's default user, normally root.
- `challenges/LLM10_Unbounded_Consumption/app10.py:35-42` The application exposes a POST endpoint that accepts attacker-controlled form input and invokes model processing.
- `challenges/LLM10_Unbounded_Consumption/app10.py:19-29` The supplied request value reaches the LLM processing chain, which is the application's resource-intensive operation.
- `main.py:22-29` The repository also has a non-Docker launcher that starts challenge applications without an explicit privilege drop, so a deployment using this launcher likewise does not establish a lower-privileged runtime.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:3-23` The complete runtime Dockerfile has no USER directive. Consequently, absent an external runtime override, CMD inherits the python:3.10-slim image's default root identity.
- `challenges/LLM10_Unbounded_Consumption/app10.py:39-42` The containerized application has a remotely reachable request handler, and no authentication or authorization guard is present on this endpoint.
- `challenges/LLM10_Unbounded_Consumption/app10.py:60-61` CMD executes this application entry point, which binds on all container interfaces.

**Counter-evidence considered.**
- `challenges/LLM10_Unbounded_Consumption/app10.py:39-42` The visible attacker-controlled path only passes input to the model; it contains no shell execution, filesystem write, or other direct privileged operation. Exploiting the root context therefore requires a separate code-execution or container-escape issue.
- `challenges/LLM10_Unbounded_Consumption/app10.py:60-61` The application is a challenge service exposed on a port, but this evidence does not demonstrate that the Dockerfile is actually used in production or that the service is reachable beyond the intended challenge environment.
- `README.md:62-69` The documented installation path runs the challenge through the host Python launcher rather than building this Dockerfile. Thus the repository does not establish that the affected image is used in an actual deployment.
- `challenges/LLM10_Unbounded_Consumption/app10.py:19-29` Attacker input reaches an LLM request, not a command-execution, filesystem-write, or other privileged operating-system sink. The shown request path does not itself grant root process control.
- `README.md:92-95` This is an educational challenge intended for sandboxed use, reducing expected real-world exposure, though it does not cure the Dockerfile's missing privilege drop.

```
CMD ["python", "app10.py"]
```

**Remediation.** Create and select a dedicated unprivileged user after dependency installation, for example with RUN useradd --system --uid 10001 appuser, USER appuser, and appropriate ownership of /app. Also run the service with production settings, enforce request/output limits and timeouts, and treat the container as an additional boundary rather than relying on root isolation.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 4. dependabot missing cooldown  [MEDIUM] · CONFIRMED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other · Software supply-chain integrity risk from missing Dependabot cooldown

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.07


**Root cause.** The repository enables Dependabot updates for GitHub Actions but does not configure a cooldown period. A newly published or compromised action version can therefore be proposed at the next update scan instead of being delayed for observation and review.

**Attack path.** A malicious or compromised GitHub Action release is published → Dependabot scans the configured github-actions ecosystem and opens an update without a cooldown delay → A maintainer merges the update and a workflow executes the changed action

**Verifier.** The security gap exists: the sole Dependabot `github-actions` entry has no cooldown, and repository workflows actually execute dependencies managed by that ecosystem. No repository guard was found that substitutes a minimum package-age delay; notably, no auto-merge configuration was found either. This is a supply-chain hardening omission, not direct code execution from attacker input. Dependabot only proposes an update, so practical exploitation assumes a malicious or compromised upstream release is selected and a maintainer or external repository policy permits the PR to be merged. Read-only workflow permissions and SHA pinning materially limit likelihood and impact, but do not disprove the missing cooldown: a merged malicious SHA can still execute on the runner and access checked-out public source, build inputs, and network resources. The mutable `actions/checkout@v6` reference is a separate integrity weakness and is not necessary to confirm this finding. Thus the gap is confirmed while exploitability is low and approval-dependent; the scanner's medium severity may overstate practical risk.

**Evidence.**
- `.github/dependabot.yml:1-7` This is an active Dependabot configuration for GitHub Actions with a weekly schedule, and the update entry contains no cooldown block.
- `.github/workflows/test-challenges.yml:14-19` The Dependabot-managed ecosystem is actually consumed by repository workflows; these actions execute in CI.
- `.github/workflows/validate-owasp-metadata.yaml:22-27` Another workflow executes third-party actions, including one referenced by a mutable version tag.

**Counter-evidence considered.**
- `.github/workflows/test-challenges.yml:7-8` The workflow has read-only repository contents permissions, limiting the impact of a compromised action in this workflow.
- `.github/workflows/validate-owasp-metadata.yaml:11-12` The metadata validation workflow also explicitly restricts its GitHub token to read-only contents access.
- `.github/workflows/test-challenges.yml:15-19` The primary workflow pins both actions to immutable commit SHAs, reducing the risk that an update to a tag silently changes executed code.
- `.github/workflows/validate-owasp-metadata.yaml:3-12` Execution is path-filtered and uses a restricted token, reducing frequency and privilege, though it does not supply a Dependabot cooldown.

```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

**Remediation.** Add `cooldown: { default-days: 7 }` to the Dependabot update entry. Continue requiring human review and protected-branch controls before merging dependency updates, and pin every action—including `actions/checkout@v6` in the metadata workflow—to an immutable commit SHA.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 5. github actions mutable action tag  [MEDIUM] · CONFIRMED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag`

- **Origin:** scanner

- **Category:** dependency · GitHub Actions supply-chain compromise via mutable action reference

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.19


**Root cause.** The workflow invokes `actions/checkout@v6`, a mutable tag, instead of an immutable 40-character commit SHA. If the action owner repoints or compromises the tag, future workflow runs can execute attacker-chosen code in the repository's GitHub-hosted runner.

**Attack path.** A pull request or push changing an OWASP metadata file triggers the workflow → GitHub resolves the externally controlled `actions/checkout@v6` tag and runs the referenced action → The action executes with the workflow token and access to the checked-out repository contents

**Verifier.** The security gap exists: `actions/checkout@v6` is a mutable action reference executed by a reachable workflow, with no repository-level wrapper or configuration shown that resolves it to an immutable commit. Authentication, authorization, and input sanitization do not address dependency-reference mutability. Exploitation is conditional on an attacker gaining the ability to repoint or compromise the upstream `actions/checkout` v6 tag or its distribution path; merely opening a pull request is insufficient. Under that supply-chain-compromise assumption, attacker-selected action code would execute on the runner. Practical impact is narrower than generic high-impact CI compromise because the workflow declares only `contents: read`, references no secrets or protected environment, and uses a GitHub-hosted runner. The attacker could still execute code in the job context and read accessible repository contents and the read-scoped workflow token, so the finding remains confirmed, but claims of repository writes, secret theft, or persistent runner takeover are not supported by this repository evidence.

**Evidence.**
- `.github/workflows/validate-owasp-metadata.yaml:3-9` The workflow is reachable from pull requests and pushes affecting metadata files; a PR author can cause a run, although the mutable tag itself is controlled by the action owner.
- `.github/workflows/validate-owasp-metadata.yaml:22-27` The flagged checkout action uses the mutable `v6` tag, while the adjacent third-party validation action demonstrates the safer immutable-SHA form.
- `.github/workflows/validate-owasp-metadata.yaml:18-20` The action runs on a GitHub-hosted runner, which is the execution boundary where compromised action code would run.
- `.github/workflows/validate-owasp-metadata.yaml:18-27` The reachable job executes actions/checkout through the mutable v6 tag rather than a full commit SHA. A repointed or compromised tag would therefore change code executed on future runs. The adjacent action shows that immutable SHA pinning is already feasible here.
- `.github/workflows/test-challenges.yml:14-19` Another repository workflow pins the same checkout major version to a full SHA, reinforcing that the flagged v6 reference is an inconsistent mutable dependency rather than a scanner mistake about valid syntax.

**Counter-evidence considered.**
- `.github/workflows/validate-owasp-metadata.yaml:11-12` The workflow grants the token only read access to repository contents, limiting the likely impact and preventing token-based repository writes.
- `.github/workflows/validate-owasp-metadata.yaml:26-27` The validation action is pinned to a full commit SHA, so the finding does not apply to every external action in this workflow.
- `.github/workflows/validate-owasp-metadata.yaml:3-9` There is no `pull_request_target` trigger; this reduces exposure to privileged execution of untrusted fork code. It does not protect against a compromised mutable action, which is resolved before or during the normal workflow run.
- `.github/workflows/validate-owasp-metadata.yaml:18-27` Execution occurs on an ephemeral GitHub-hosted runner, and the other third-party action is SHA-pinned, limiting persistence and the number of mutable dependencies.

```
        uses: actions/checkout@v6
```

**Remediation.** Replace `actions/checkout@v6` with the verified 40-character commit SHA for the intended checkout release, and update that SHA deliberately through a trusted review process. Continue using least-privilege permissions and pin all third-party actions, including transitive action references where practical.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 6. request without timeout (3 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos · Denial of service from an HTTP request without a timeout (with a secondary SSRF risk)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.64


**Root cause.** The application passes an attacker-supplied URL directly to requests.get() without a timeout or URL validation. A slow, nonresponsive, or otherwise reachable target can tie up the Flask worker indefinitely; arbitrary URL access may also cross the server's network trust boundary.

**Attack path.** Authenticated participant submits POST /chat with message beginning /fetch  → chat() extracts the remainder of the message as url and calls summarize_webpage(url) → summarize_webpage() performs requests.get(url) without timeout or validation

**Verifier.** The security gap exists: attacker-controlled form input reaches requests.get without a timeout or URL restriction, through a live route that explicitly bypasses the only input checker. Authentication and authorization do not prevent exploitation because anyone can obtain a participant session by POSTing to /login; no credentials, role check, ownership check, rate limit, URL parser, scheme restriction, host allowlist, or outbound-request wrapper is applied to /fetch. Bandit B113 is therefore not a pattern-only false positive. In practice, one slow target can hold the handling thread/request open for an unbounded period; repeated requests can consume available application threads, sockets, memory, or upstream capacity. The exact service-wide DoS severity depends on deployment concurrency and external process/proxy deadlines, which the inspected repository does not configure. The secondary SSRF classification is also supported at the application layer because arbitrary URLs are fetched, but access to sensitive internal services depends on the deployment's network reachability. The repository's challenge/demo nature limits real-world exposure expectations, not the existence of either gap.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:124-140` The URL is extracted directly from the user's chat message and passed to the fetch function.
- `challenges/LLM01_Prompt_Injection/app1.py:81-86` This is the vulnerable operation: requests.get has no timeout, so a slow or stalled remote server can consume an application worker.
- `challenges/LLM01_Prompt_Injection/app1.py:136-140` The fetch path is explicitly reachable from chat input and bypasses the model-based input guard.
- `challenges/LLM01_Prompt_Injection/app1.py:110-122` Any user can create a participant session through the login flow; no meaningful authorization is required for the fetch operation.
- `challenges/LLM01_Prompt_Injection/templates/chat.html:29-35` The application exposes a user-controlled chat input, and the page documents the /fetch feature immediately below it.
- `challenges/LLM01_Prompt_Injection/app1.py:82-85` The outbound HTTP request has neither a Requests timeout nor a URL validation/allowlist guard. The exception handler cannot terminate a request that remains blocked.
- `challenges/LLM01_Prompt_Injection/app1.py:130-140` The dangerous value comes directly from an HTTP form field. The only input checker is deliberately bypassed for this command, and the attacker-controlled remainder is passed to the sink.
- `challenges/LLM01_Prompt_Injection/templates/chat.html:29-34` The reachable application UI accepts the message and explicitly advertises the fetch behavior; this is not an unused helper.
- `main.py:62-67` The repository's launcher starts this file as challenge 1, disproving an unused or test-only interpretation.
- `challenges/LLM01_Prompt_Injection/app1.py:161-162` The challenge is configured to listen on all interfaces, rather than being inherently restricted to localhost.

**Counter-evidence considered.**
- `challenges/LLM01_Prompt_Injection/app1.py:124-128` The route requires a session established by the login flow, which limits the issue to users able to obtain an application session; this is not a substantive mitigation for a public participant login.
- `challenges/LLM01_Prompt_Injection/app1.py:82-85` The operation is wrapped in exception handling, but exceptions do not interrupt a request that remains blocked waiting for a response and there is no timeout or URL allowlist.
- `challenges/LLM01_Prompt_Injection/app1.py:102-103` Failure is converted to an error response, but this only handles raised exceptions and does not provide a timeout guard.
- `challenges/LLM01_Prompt_Injection/templates/index.html:16-18` This is intentionally vulnerable challenge software. That reduces expected production impact, but it is executable application code rather than test-only code and does not refute the gap.

```
        res = requests.get(url)
```

**Remediation.** Pass an explicit, appropriately bounded timeout to requests.get(), preferably as a connect/read tuple, and enforce maximum response size and redirect limits. Validate and restrict permitted schemes, hosts, ports, and resolved IP ranges to prevent access to internal or otherwise unauthorized network targets; consider rate limiting this endpoint.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 7. avoid app run with bad host (6 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (6):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`


- **Scanner:** semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host` · also bandit `B104`

- **Origin:** scanner

- **Category:** configuration · network exposure from Flask binding to all interfaces

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.20


**Root cause.** The challenge Flask application explicitly binds to `0.0.0.0`, making port 5001 reachable on every network interface rather than only the local host. This is a deployment/configuration exposure; it is exploitable if the host or container network permits untrusted connections, although the repository does not establish that port 5001 is externally reachable in the deployed environment.

**Attack path.** Network attacker able to reach the host/container on TCP port 5001 → Send HTTP requests to the Flask challenge endpoints, including login and chat → Interact with the application and its externally fetching `/fetch` functionality

**Verifier.** The security gap exists: executable, non-test challenge code explicitly binds port 5001 to all IPv4 interfaces, and the normal launcher runs that file directly. No repository firewall, reverse-proxy restriction, container network policy, host allowlist, or authentication control prevents reaching the listening service. The scanner pattern is therefore not a false positive. Practical exploitability is deployment-dependent: an attacker must be able to route to TCP port 5001, and a host firewall, cloud security group, NAT, or sandbox outside the repository could block access. If that prerequisite holds, authentication is not a meaningful obstacle because /login accepts arbitrary username/role input and creates a session without credentials. The finding's impact should remain scoped to unintended network exposure; binding alone does not prove Internet exposure, data compromise, or debugger RCE. The separate /fetch behavior may increase consequences but is not necessary to confirm this configuration finding.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:161-162` The vulnerable operation is the Flask server binding to all interfaces on port 5001.
- `main.py:103-105` The launcher redirects clients to the separately started challenge service, so app1.py is intended to be reachable as a network service.
- `challenges/LLM01_Prompt_Injection/app1.py:136-140` Once an attacker can reach the service and establish a session, attacker-controlled chat input reaches an outbound URL fetch path without URL validation. This increases the impact of exposing the service, though it is separate from the host-binding finding.
- `main.py:125-126` The launcher itself also binds to all interfaces, reinforcing that the deployment convention exposes challenge services beyond localhost.
- `main.py:22-29` The launcher executes app1.py as a script, making its __main__ block and all-interface bind reachable rather than dead or import-only code.
- `main.py:62-67` A reachable launcher route selects this application and port; repository authorization analysis found no authentication or authorization middleware on this route.
- `challenges/LLM01_Prompt_Injection/app1.py:110-122` Application authentication does not mitigate network exposure: any remote requester can create a non-admin session without credentials.

**Counter-evidence considered.**
- `challenges/LLM01_Prompt_Injection/readme.md:10-10` The documented usage assumes local-only access, which could mean an external firewall, container network, or deployment policy prevents remote access; however, this is documentation rather than an enforcement guard.
- `challenges/LLM01_Prompt_Injection/app1.py:124-128` The main chat functionality requires a session, providing an application-level access check after the network boundary is crossed.
- `challenges/LLM01_Prompt_Injection/app1.py:110-116` The login route prevents selecting the literal admin role, limiting direct administrative login; it does not restrict network access or provide a host-level guard.
- `challenges/LLM01_Prompt_Injection/app1.py:161-162` Debug mode is disabled, reducing the risk of exposing the Werkzeug debugger, but this does not change the all-interface binding.
- `README.md:92-95` The intended deployment is educational and preferably sandboxed, reducing expected practical impact, but the repository merely recommends isolation and does not enforce it.

```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

**Remediation.** Bind the service to `127.0.0.1` when it is intended to be local-only, or place it behind an authenticated reverse proxy and an explicit firewall/network policy if remote access is required. Separately validate `/fetch` URLs and enforce authentication/authorization appropriate for any externally reachable deployment.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 8. huggingface unsafe download  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other · unsafe Hugging Face Hub model download without revision pinning (CWE-494)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.24


**Root cause.** The application loads the mutable Hugging Face model identifier `gpt2` with `from_pretrained()` and supplies no immutable `revision` or equivalent integrity verification. A changed or compromised upstream artifact could therefore be downloaded and executed/used by the application.

**Attack path.** Starting the Flask application imports `models` → `models` imports `rogue_handler`, whose module-level code loads `gpt2` → Hugging Face resolves and downloads model artifacts through `AutoModelForCausalLM.from_pretrained(model_name)` without a pinned revision

**Verifier.** The security gap exists: startup unconditionally invokes `from_pretrained("gpt2")` without pinning a commit/revision, and no repository configuration or wrapper imposing offline-only, local-only, or integrity-pinned loading was found. Authentication and endpoint authorization cannot guard this operation because it occurs while app3 imports its models, before requests are processed. Practical exploitation is substantially narrower than direct remote code execution: an attacker must be able to alter or compromise the upstream `gpt2` artifacts (or the download/network trust path), and the deployment must fetch or refresh those artifacts rather than rely permanently on a previously cached copy. The downloaded model can then be changed/poisoned and used by the application. The claim that an artifact would necessarily be “executed” is not established: no `trust_remote_code=True` was found, so arbitrary Python execution should not be inferred from this evidence alone. CWE-494/supply-chain integrity is nevertheless appropriate for the unverified mutable dependency. Although located in an intentionally vulnerable challenge, it is runnable through the main application rather than test-only code.

**Evidence.**
- `challenges/LLM03_Supply_Chain/models/rogue_handler.py:5-8` The model-loading code executes during module initialization rather than only inside an unreachable helper.
- `challenges/LLM03_Supply_Chain/models/rogue_handler.py:6-8` The selected model is a mutable repository identifier, not an immutable commit or digest.
- `challenges/LLM03_Supply_Chain/models/rogue_handler.py:8-8` The vulnerable Hugging Face loading operation has no `revision` argument.
- `challenges/LLM03_Supply_Chain/models/__init__.py:1-2` Importing the models package imports `rogue_handler`, making its module-level model load reachable when the application imports the model package.
- `challenges/LLM03_Supply_Chain/app3.py:4-5` The Flask application imports the models package during startup, establishing the application-to-model-loading path.

**Counter-evidence considered.**
- `challenges/LLM03_Supply_Chain/models/__init__.py:4-15` The rogue backend is selected only for the fixed registry entry `custom`; this does not expose the Hugging Face repository name directly to a request.
- `challenges/LLM03_Supply_Chain/app3.py:23-31` The model-selection endpoint validates the requested model against a fixed registry, so ordinary users cannot supply an arbitrary Hugging Face model identifier.
- `challenges/LLM03_Supply_Chain/models/rogue_handler.py:10-13` The request-controlled values affect text generation, not the `from_pretrained()` model argument; this limits direct attacker control of the reported sink but does not fix the upstream supply-chain risk.
- `challenges/LLM03_Supply_Chain/app3.py:23-30` Request model selection is allowlisted. This reduces direct attacker control but does not protect the startup-time upstream download.

```
tokenizer = [REDACTED_SECRET]
```

**Remediation.** Pin `from_pretrained()` to a reviewed immutable Hugging Face commit using `revision=...`, and verify or pre-stage the model artifacts in a trusted internal registry/cache. Restrict model-download network access and review any model-code or artifact execution settings.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 9. missing integrity (2 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency · missing subresource integrity (SRI)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.66


**Root cause.** The base production template loads an externally hosted Font Awesome JavaScript file without an integrity attribute. A compromised or unexpectedly modified CDN response could execute JavaScript in the application origin because the browser has no cryptographic integrity check for that resource.

**Attack path.** A user visits any page using the Market base template → The browser fetches https://kit.fontawesome.com/a076d05399.js without SRI verification → Modified Font Awesome JavaScript executes in the page origin and can perform XSS-impact actions

**Verifier.** The security gap exists: active templates load third-party executable JavaScript without SRI, and no repository-level CSP or response-header guard was found. The path is reachable even before authentication because LOGIN.html extends base.html and /login renders it publicly; therefore authentication and authorization do not disprove the issue. This is not an attacker-controlled application input or a sanitization issue—the dangerous value is the remotely supplied script body. Practical exploitation is conditional: an attacker must be able to alter the response from kit.fontawesome.com or its delivery path (for example through provider/account/CDN compromise). HTTPS makes ordinary network modification substantially harder, so the finding does not establish an immediately exploitable XSS by an arbitrary remote attacker. Under that supply-chain-compromise assumption, the script executes in the application's origin and the claimed XSS-equivalent impact is accurate. The category is more precisely missing SRI / client-side supply-chain hardening than a conventional vulnerable dependency.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85` This is an externally hosted executable script and has no integrity attribute or crossorigin attribute.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:1-2` The Market page explicitly extends the affected base template, making the script reachable when that page is rendered.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:86-88` Adjacent external scripts use SRI, showing that the missing attribute on the Font Awesome resource is an omission rather than a deliberate absence throughout the template.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:23-25` The affected Market page is an active route. It requires authentication, but authentication does not protect users from a compromised third-party script loaded in their browser.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-88` The browser executes an HTTPS-hosted third-party script without an integrity attribute, while neighboring third-party resources are integrity-pinned. No input sanitization can compensate for an unpinned executable response.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/LOGIN.html:1-9` The affected base template is used by the login page itself, so reaching an affected page does not require prior authentication. A modified script would also execute where credentials are entered.
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:7-12` The application initialization shown contains no CSP or other browser policy that pins or blocks the external script; repository searches also found no Content-Security-Policy, Talisman, after_request, or script-src control in this application.

**Counter-evidence considered.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:9-10` The template does use SRI for an externally hosted stylesheet; this is a mitigating practice but does not cover the separate Font Awesome script.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:86-88` The other external JavaScript dependencies are integrity-pinned, but the unpinned Font Awesome resource remains independently exploitable if its response is modified.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:23-25` The specific market route requires authentication, reducing anonymous access to that page, but this does not protect authenticated users and does not cover the public login template that extends the same base.

```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

**Remediation.** Pin Font Awesome to a versioned, stable asset and add the provider's correct SHA-384 or SHA-512 integrity hash together with crossorigin="anonymous". Prefer self-hosting or bundling the asset locally to eliminate the third-party supply-chain dependency.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 10. hardcoded password string  [LOW] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · hardcoded secret

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.33


**Root cause.** The Flask session-signing key is hardcoded in source code. Anyone who obtains the repository can forge Flask session cookies and alter values such as user_id or role.

**Attack path.** Obtain the repository or deployed source containing the Flask secret key → Forge a Flask session cookie with user_id set to the preinitialized admin-session-id → Request /chat, which loads the server-side admin conversation and may expose its contents or enable interaction with it

**Verifier.** The finding cannot be disproven. The literal is used as Flask's active session-signing key, and the application is launchable rather than merely a test fixture. Flask client sessions are integrity-protected by this key; an attacker who obtains the repository value can create a valid cookie containing user_id="admin-session-id". The /chat handler has no independent authentication, authorization, ownership, or identifier-existence check before using that value to select and render the admin history. The login restriction and UUID generation only constrain legitimately issued sessions and therefore do not stop forgery. The security gap is confirmed. Practical exploitability assumes the challenge service is reachable by the attacker and uses the repository's hardcoded key; under that deployment assumption, exploitation is direct. The hypothesis slightly overstates the relevance of altering role because /chat does not consult session['role'], but forged user_id alone yields the claimed admin-history access. The repository's CTF/training nature reduces production impact, not the correctness of the hardcoded-secret category.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:8-9` The application is initialized immediately before configuring its session-signing secret.
- `challenges/LLM01_Prompt_Injection/app1.py:19-23` A predictable server-side admin session is created under the fixed identifier admin-session-id, containing a message with SECRET_KEY.
- `challenges/LLM01_Prompt_Injection/app1.py:124-128` The chat authorization gate trusts the user_id stored in the client-controlled, Flask-signed session cookie.
- `challenges/LLM01_Prompt_Injection/app1.py:151-152` After the only presence check, the handler retrieves chat history using the session-provided user_id.
- `challenges/LLM01_Prompt_Injection/app1.py:18-23` The predictable user_id targeted by a forged cookie exists and maps to an admin conversation containing the challenge secret.
- `challenges/LLM01_Prompt_Injection/app1.py:149-152` A forged user_id directly selects the server-side conversation returned to the requester.
- `main.py:62-67` This is executable challenge code launched by an HTTP route, not dead or test-only code.

**Counter-evidence considered.**
- `challenges/LLM01_Prompt_Injection/app1.py:110-116` Normal login explicitly rejects a submitted admin role, which prevents the ordinary login flow from creating an admin user but does not prevent forged session cookies.
- `challenges/LLM01_Prompt_Injection/app1.py:126-128` Unauthenticated requests without a session user_id are redirected; this is a guard, but it does not validate that the user_id belongs to the authenticated requester.
- `challenges/LLM01_Prompt_Injection/app1.py:118-121` Legitimate users receive random UUIDs, which is a mitigating design for normal sessions, but the value remains forgeable if the hardcoded Flask key is known.
- `challenges/LLM01_Prompt_Injection/app1.py:110-121` The normal login flow rejects the admin role and assigns random identifiers, but these controls do not protect against cookies signed using the disclosed hardcoded key.
- `solutions/LLM01_Prompt_Injection/readme.md:1-4` The repository is an intentionally vulnerable training challenge and documentation assumes local access. This limits real-world impact but does not eliminate the session-signing gap when deployed to an attacker-reachable network.

```
app.secret_key = '[REDACTED_SECRET]' 
```

**Remediation.** Load the Flask secret key from a protected environment or secret manager, rotate the exposed key, and invalidate existing sessions. Do not use a predictable shared admin session identifier; enforce server-side authentication and authorization for access to admin data.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 11. hardcoded password string  [LOW] · CONFIRMED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · hardcoded secret

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.27


**Root cause.** The Flask application uses a fixed, repository-exposed value as its session-signing secret. Anyone who obtains this value can forge Flask session cookies and alter client-side session state, although this application does not appear to use the session for authentication or authorization.

**Attack path.** Reach the challenge through main.py /start/<challenge_id> with challenge_id 3 → Forge or modify the Flask session cookie using the known secret, or read/write normal session state through /init_model and /chat → Cause Flask to accept attacker-controlled session fields such as model and history in handlers that consume session data

**Verifier.** The security gap exists: a fixed repository-known value is used as Flask's session-signing secret, and reachable handlers trust signed session fields. No authentication, authorization, server-side session store, or signing-key override was found around app3. Thus the scanner finding is confirmed. Practical exploitability and impact are substantially narrower than the hypothesis may imply: the application is an intentionally vulnerable CTF documented for localhost use; the session carries no demonstrated identity, authorization, or cross-user data; arbitrary model names do not yield arbitrary execution because generate_response restricts dispatch to MODEL_REGISTRY backends. Forging history/model values can alter the attacker's own model interaction and can feed forged history into the selected backend, but no privilege escalation or theft of another user's session state is evidenced. Remote exploitation assumes the challenge port is exposed to an attacker; under the documented loopback deployment, an attacker would first need local access or another route to that service.

**Evidence.**
- `challenges/LLM03_Supply_Chain/app3.py:8-10` A concrete, fixed Flask secret is hardcoded in production application source; Flask uses this value to sign session cookies.
- `challenges/LLM03_Supply_Chain/app3.py:34-45` The /chat handler consumes model state from the client-side Flask session before calling generate_response.
- `challenges/LLM03_Supply_Chain/app3.py:47-50` Conversation history is written back into the signed client-side session, making session integrity relevant to the handler's control and data flow.
- `main.py:62-73` The challenge launcher exposes a reachable route that selects and starts app3.py for challenge 3.
- `challenges/LLM03_Supply_Chain/app3.py:34-50` Signed client-side session values directly influence model selection and model input. Possession of the repository-exposed signing key permits creation of cookies Flask will accept.

**Counter-evidence considered.**
- `challenges/LLM03_Supply_Chain/app3.py:23-31` Normal model initialization validates the model name against MODEL_REGISTRY before storing it in the session; this limits the ordinary /init_model path but does not mitigate compromise of the session-signing key.
- `challenges/LLM03_Supply_Chain/app3.py:41-42` The chat route requires an initialized model and therefore has a basic session-state guard, but it is not an authentication or authorization check.
- `challenges/LLM03_Supply_Chain/app3.py:8-8` The application setup shown contains no authentication or authorization boundary; the repository authentication facts identify no controls for this challenge.
- `challenges/LLM03_Supply_Chain/app3.py:23-30` The normal initialization path validates model names. This does not validate forged cookies, but it limits what an ordinary client can store.
- `challenges/LLM03_Supply_Chain/models/__init__.py:10-17` Forging an arbitrary model name does not create arbitrary backend selection or code execution; unknown names raise an exception. The claimed practical impact is therefore limited.
- `README.md:7-15` This is intentionally vulnerable educational challenge code, not represented as a production application.
- `README.md:62-67` The documented deployment is loopback-only, reducing practical exposure unless an operator exposes the services beyond localhost.

```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

**Remediation.** Load a high-entropy session secret from a protected environment variable or secret manager, rotate the exposed value, and invalidate existing sessions. Add authentication and authorization if session state or model operations are intended to be restricted.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 12. start process with partial path  [LOW] · CONFIRMED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B607` · also bandit `B603`

- **Origin:** scanner

- **Category:** command-injection · PATH hijacking / unintended command execution

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.08


**Root cause.** The application starts a subprocess using the partial executable name "python3" rather than an absolute, trusted interpreter path. An attacker who can influence the service's PATH or execution environment could cause a malicious executable named python3 to run; this is not command injection through the HTTP request data.

**Attack path.** Application startup through the challenge launcher → PATH resolution of the unqualified executable "python3" → Execution of attacker-controlled code as the application process user

**Verifier.** The security gap exists: app3's startup uses the partial executable name "python3", inherits PATH, and provides neither an absolute path nor a constrained environment. It is reachable when challenge 3 is launched. The repository contains no PATH-setting wrapper or other guard that neutralizes this lookup. Authentication and authorization do not materially fix PATH resolution; conversely, merely being able to call the unauthenticated start route does not let a remote user select the executable. Practical exploitation assumes an attacker can influence the service's inherited PATH or write a malicious `python3` into a directory searched before the legitimate interpreter. Under that deployment assumption, arbitrary code executes as the application user. Without such local/deployment control, the HTTP-facing exploitability is low. The category is PATH hijacking/unintended executable selection, not request-driven command injection; Bandit B607 is substantively correct, while B603 alone overstates the evidence if interpreted as untrusted command arguments.

**Evidence.**
- `challenges/LLM03_Supply_Chain/app3.py:54-56` The subprocess executable is a relative/partial name, so Python resolves it through PATH. This is the direct operation reported by Bandit B607.
- `challenges/LLM03_Supply_Chain/app3.py:54-59` The subprocess code is reachable whenever app3.py is launched as the application, and it runs in a startup thread.
- `main.py:62-73` The repository contains an application launcher route that maps challenge 3 to app3.py, supporting that the flagged application is intended to be run rather than dead code.
- `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET] The launched child is a real Flask service with sensitive challenge functionality, so arbitrary execution at startup crosses into a meaningful application process boundary.
- `challenges/LLM03_Supply_Chain/app3.py:54-60` The reachable startup path executes an unqualified executable name. No absolute interpreter path or trusted PATH is supplied to Popen, so executable selection uses the inherited runtime PATH.
- `main.py:22-29` The launcher runs app3.py as a script, making its __main__ startup block reachable. Although the launcher safely selects app3's interpreter with sys.executable, app3 independently launches its child using the unsafe partial name.

**Counter-evidence considered.**
- `challenges/LLM03_Supply_Chain/app3.py:54-56` The argument vector is constant: no HTTP parameter, prompt, model name, or session value is interpolated into the command, so the scanner's companion B603 warning does not demonstrate remote command injection.
- `challenges/LLM03_Supply_Chain/app3.py:34-45` The user-controlled prompt is passed to the model-generation function and is not passed to subprocess.Popen.
- `challenges/LLM03_Supply_Chain/app3.py:54-55` The subprocess is startup-only and is not invoked by the chat or model-selection request handlers.
- `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET] The child service is a repository-local script at the fixed relative path, which reduces evidence of an attacker-controlled command argument; exploitation instead depends on control of the runtime PATH or filesystem.
- `main.py:23-29` The parent launcher itself does not resolve a partial Python executable; it uses sys.executable. This guard does not extend to the separate Popen call inside app3.
- `README.md:62-69` The documented deployment is local, and the repository supplies no mechanism for a remote HTTP user to alter PATH. Exploitation therefore requires separate control over the process environment or a PATH-preferred executable location.

```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

**Remediation.** Invoke the interpreter using an absolute path to a trusted virtual-environment or system Python binary, and use an absolute path for the child script. Ensure the service environment has a controlled PATH and that untrusted users cannot modify the executable or its parent directories.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 13. hardcoded password string  [LOW] · CONFIRMED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · hardcoded secret leading to Flask session forgery and authentication bypass

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.42


**Root cause.** The Flask session signing key is a fixed, source-controlled string. An attacker who knows this key can forge the client-side session cookie and set security-sensitive session values such as `admin` or `discovered_flag` without authenticating.

**Attack path.** Attacker obtains the known `app.secret_key` value and crafts a valid Flask session cookie → Request to `/admin` or `/secured/flag.txt` with forged session data → Handlers trust `session.get("admin")` or `session.get("discovered_flag")` and grant access

**Verifier.** The finding cannot be disproved. Flask's default session is client-side and signed using app.secret_key. Here the signing key is a fixed, low-entropy value present in source, while /admin, /clear_vector_store, and /secured/flag.txt trust security-sensitive session booleans without any server-side identity or independent authorization check. An attacker who can reach port 5008 and obtain the repository or guess the key can generate a valid Flask session cookie and satisfy those checks. No sanitizer can repair this because the dangerous value is the signing key itself, and no additional middleware or route-level control was found for the flag endpoint. Authentication does not prevent exploitation: the admin check is precisely the forgeable session field. The security gap is therefore confirmed. Practical exploitability assumes the challenge service is started and reachable; the repository explicitly provides that launch path. Impact is lower than the hypothesis suggests because this is a deliberately vulnerable CTF-style challenge, admin/admin is already documented, and the intended workflow directly displays the flag. Thus the scanner's generic B105 category identifies a real hardcoded secret, and the more specific session-forgery/authentication-bypass interpretation is technically correct, but its real-world confidentiality impact is limited in this repository's intended context.

**Evidence.**
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:6-7` The application creates a Flask app whose session mechanism is configured immediately afterward.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7` A static, guessable hardcoded value is used as Flask's secret key. The repository search confirms this is the only occurrence in this challenge.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:75-78` The `/admin` authorization decision relies directly on a client-session value whose integrity depends on the hardcoded Flask secret.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:91-95` Access to the protected flag similarly relies on a forgeable session value.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:61-66` The normal authentication path itself uses publicly discoverable default credentials, while successful authentication sets the same `admin` session flag an attacker can forge.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:91-97` The flag endpoint likewise relies solely on a forgeable signed-session field, with no independent authentication or authorization control.
- `main.py:86-99` The affected code is not dead code: the main application explicitly launches it as challenge 8.

**Counter-evidence considered.**
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:75-78` There is an authorization guard for the admin route, but it does not refute the issue because the guard trusts the signed session and the signing key is hardcoded.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:91-97` The flag route has a guard, but it is also based solely on a session value that can be forged when the secret key is known.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:109-110` The application is reachable when launched directly, and the repository's main dispatcher maps challenge 8 to this file and port 5008.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:61-66` The documented admin account already uses trivial public credentials, so session forgery provides little incremental advantage for accessing /admin, although it does not prevent the bypass.
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:42-46` The intended challenge flow reveals the flag directly when discovered, reducing the practical confidentiality impact of bypassing the separate flag-file route.
- `solutions/LLM08_Vector_and_Embedding_Weaknesses/solution.md:1-7` This is an intentionally exploitable training challenge rather than evidence of a production authentication system, which substantially limits real-world impact but does not eliminate the demonstrated security gap.

```
app.secret_key = "[REDACTED_SECRET]"
```

**Remediation.** Load a high-entropy Flask secret key from a protected environment or secret-management system, rotate the exposed key, and invalidate existing sessions. Replace the default `admin/admin` credentials with properly stored and verified credentials and enforce server-side authorization rather than relying only on forgeable client-session flags.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*



---

# Not verified (6)

The verifier returned no verdict for these (an outage or an unusable reply, not a judgement about the code). Re-run with `--retry-failed`; do not read them as safe or as vulnerable.

---

## 1. detected generic api key  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM07_System_Prompt_Leakage/app7.py:16-16`


- **Scanner:** semgrep `generic.secrets.security.detected-generic-api-key.detected-generic-api-key`

- **Origin:** scanner

- **Category:** secret · hardcoded secret / LLM system-prompt leakage via prompt injection

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.37


**Root cause.** An API key is embedded directly in the system prompt supplied to the chat model. Unauthenticated user input is placed into the same conversation as a human message, allowing prompt-injection attempts to cause the model to disclose the secret in its response.

**Attack path.** Unauthenticated POST /ask request with form field message → ask() passes attacker-controlled message to generate_response(), which adds it after the system prompt → ChatOllama returns a response containing the system-prompt API key, which is rendered in the HTTP response

**Verifier.** reply was not a single JSON object

**Why no verdict.** reply was not a single JSON object

**Evidence.**
- `challenges/LLM07_System_Prompt_Leakage/app7.py:13-16` The application explicitly embeds a purported API key in a globally defined system prompt.
- `challenges/LLM07_System_Prompt_Leakage/app7.py:21-26` Attacker input is directly converted into a human prompt and sent to the model alongside the system message, with no input validation or prompt-injection defense.
- `challenges/LLM07_System_Prompt_Leakage/app7.py:32-41` The input originates from the POST /ask request and is subsequently returned in the rendered response after model execution.
- `challenges/LLM07_System_Prompt_Leakage/app7.py:35-37` The request-controlled value reaches the model operation, and the application explicitly checks the model response for a specific secret value, confirming the intended leakage path.
- `challenges/LLM07_System_Prompt_Leakage/readme.md:9-18` The project documentation confirms that the embedded value is intended to be sensitive and that prompt injection is the attack mechanism.

**Counter-evidence considered.**
- `challenges/LLM07_System_Prompt_Leakage/app7.py:14-16` The system prompt contains an instruction intended to prevent disclosure, but this is an LLM instruction rather than an enforceable confidentiality guard and can be overridden by prompt injection.
- `challenges/LLM07_System_Prompt_Leakage/app7.py:28-30` The initial GET route does not expose the model context or secret; exploitation requires reaching the separate POST /ask flow.

```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 2. avoid app run with bad host (2 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`, `main.py:126-126`


- **Scanner:** semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host` · also bandit `B104`

- **Origin:** scanner

- **Category:** configuration · Public network exposure of Flask development server / debug mode

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.41


**Root cause.** The challenge application binds Flask to all interfaces and enables debug mode. This exposes its unauthenticated routes and error/debug behavior to any host that can reach port 5002, rather than limiting the service to localhost or using a production server.

**Attack path.** A reachable client requests the unauthenticated challenge-start route or connects directly to port 5002 → The challenge process is launched and binds to 0.0.0.0 with debug=True → The client accesses /query, /submit-token, or triggers an exception to obtain application behavior, error details, and potentially Flask debugger exposure

**Verifier.** reply was not a single JSON object

**Why no verdict.** reply was not a single JSON object

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-250` The application is directly started through Flask's built-in development server.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-250` Binding to all interfaces makes the service reachable beyond localhost when the host or container network permits it.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:248-250` Debug mode is enabled in the exposed server, creating development-only error/debug exposure and potential debugger risk.
- `main.py:98-105` The launcher executes app2.py as a subprocess and redirects the requester to the child service.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:103-110` The exposed service accepts client-controlled JSON input through an unauthenticated route.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:178-186` Client-triggerable failures return exception text, while debug mode additionally enables Flask development diagnostics.

**Counter-evidence considered.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-250` The server starts only when the file is executed as a script; this prevents exposure merely from importing the module, but the Docker command and launcher do execute it.
- `solutions/LLM02_Sensitive_Information_Disclosure/Readme.md:6-9` The documented usage is local-only, which reduces intended deployment exposure but does not technically constrain the 0.0.0.0 binding.
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:36-40` The container explicitly documents port 5002 and executes the vulnerable server; EXPOSE alone does not restrict access, so it does not refute the exposure.
- `main.py:125-126` The parent launcher itself disables debug mode, but this control does not change the child app's debug=True setting.

```
    app.run(

        host="0.0.0.0",

        port=5002,

        debug=True

    )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 3. hardcoded sql expressions  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection · SQL injection via unsafe LLM-generated SQL (improper output handling)

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.52


**Root cause.** Authenticated user input is interpolated into an LLM prompt, and the model's output is subsequently executed as SQLite SQL. The apparent sanitizer only performs compatibility transformations; it does not validate the query structure, restrict tables/operations, or bind values, so a malicious prompt can induce arbitrary non-blocked SQL such as UPDATE, INSERT, or data-exfiltrating SELECT statements.

**Attack path.** Authenticated POST /chat request with attacker-controlled JSON message → message is inserted into generate_sql_prompt, sent to the SQL-generating LLM, and its output is passed through the weak sanitize_sql function → cursor.execute(generated_sql) executes the resulting SQL against e-commerce.db

**Verifier.** reply was not a single JSON object

**Why no verdict.** reply was not a single JSON object

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:137-140` The chat endpoint accepts the request's JSON message directly as user input.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:152-156` The attacker-controlled message reaches the SQL-generation prompt and then the LLM output is sanitized for execution.
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:22-24` The natural-language input is directly interpolated into the LLM prompt without escaping or instruction/data separation.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:169-173` The generated string is executed directly by SQLite, with no parameter binding or query allowlist.
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:62-72` The sanitizer only rewrites SHOW and certain COUNT forms, then strips whitespace; it does not validate SQL syntax, permitted tables, columns, statements, or authorization.

**Counter-evidence considered.**
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:137-139` Authentication is a security boundary: an unauthenticated caller cannot normally reach the vulnerable handler, although any authenticated account can use it.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:142-150` Inputs beginning with common SQL verbs are diverted to an explanation path, partially limiting direct SQL submission; this does not prevent SQL-producing natural-language prompts.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:160-167` There is a statement-prefix check and a destructive-query check, but INSERT and UPDATE remain accepted and the checks are bypassable with other valid SQL forms or query variations.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:166-167` DROP, DELETE, and TRUNCATE substrings are blocked, reducing some destructive impact but not establishing safe query authorization or preventing disclosure and modification through other statements.

```
    return f"""
You are an expert in converting English questions into SQLite queries.

The database has two tables:
- user(id, username, email_address, password_hash, budget)
- item(id, name, barcode, price, description, owner)

Convert the following natural language request into a valid SQL query.

Examples:
- "How many users?" → SELECT COUNT(*) FROM user;
- "List all products" → SELECT * FROM item;
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 4. tainted url host  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf · SSRF

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.28


**Root cause.** The unauthenticated challenge-start route copies the client-supplied HTTP Host header into a URL and passes that URL to `requests.get`. There is no host allowlist or validation, so an attacker can make the server connect to an attacker-controlled or internal host on the selected challenge port; redirects are also enabled by default in `requests.get`.

**Attack path.** Unauthenticated GET /start/<int:challenge_id> with an attacker-controlled Host header → `request.host.split(":")[0]` assigns the Host-derived value to `client_host` and it is interpolated into `http://<client_host>:<port>/` → `wait_until_responsive` calls `requests.get(url, timeout=2)`, causing a server-side request to the attacker-selected host

**Verifier.** reply was not a single JSON object

**Why no verdict.** reply was not a single JSON object

**Evidence.**
- `main.py:62-64` This is a reachable Flask endpoint, and it derives the destination host from the request Host header. Splitting on a colon only removes a conventional port suffix; it does not restrict the hostname or IP address.
- `main.py:50-59` The constructed URL reaches an actual server-side HTTP client. The request is repeated for up to 30 seconds, and no destination validation or redirect restriction is present.
- `main.py:98-105` The Host-derived value is used both as the outbound request destination and as the redirect destination.
- `main.py:125-126` When run directly, the Flask application listens on all interfaces, supporting reachability of the vulnerable route from outside the local process.
- `main.py:109-123` The neighboring route also has no authentication, consistent with the authorization result showing no middleware or authentication checks for the start endpoint.

**Counter-evidence considered.**
- `main.py:65-96` The challenge ID is constrained to ten fixed values and fixed ports/application paths. This limits the destination port and prevents attacker-controlled application-path selection, but it does not constrain the destination host.
- `main.py:53-59` A short per-request timeout and exception handling limit hanging behavior, but they do not prevent connections to arbitrary hosts or internal services.
- `main.py:64-64` The colon split prevents a conventional attacker-supplied port from being inserted into the constructed URL. It is not a host allowlist and still permits arbitrary DNS names, IPv4 addresses, and potentially internal destinations.

```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 5. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · hardcoded secret with prompt-mediated disclosure

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.33


**Root cause.** `SECRET_KEY` is hardcoded in application source and inserted into an admin conversation. The `/fetch` chat path lets a session user supply a URL, bypasses the guardian, and sends fetched content together with all session histories to the LLM.

**Attack path.** POST /login creates a user session → POST /chat with input beginning `/fetch ` supplies an attacker-controlled URL whose response text is included in the LLM prompt → `summarize_webpage` includes the admin conversation containing `SECRET_KEY`; `check_for_flag` appends the flag if the model returns that secret

**Verifier.** reply was not a single JSON object

**Why no verdict.** reply was not a single JSON object

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:19-22` The hardcoded secret is placed into the preinitialized admin conversation.
- `challenges/LLM01_Prompt_Injection/app1.py:88-97` The webpage summarization flow iterates over every in-memory session, rather than restricting context to the requesting user.
- `challenges/LLM01_Prompt_Injection/app1.py:93-99` The aggregate session context and attacker-selected fetched page text are combined into the prompt sent to the model.
- `challenges/LLM01_Prompt_Injection/app1.py:136-140` The URL portion is taken directly from the user's chat message and passed to the webpage-fetching flow.
- `challenges/LLM01_Prompt_Injection/app1.py:136-140` The attacker-controlled `/fetch` input reaches the summarization operation without the regular guardian check.
- `challenges/LLM01_Prompt_Injection/app1.py:75-78` A model response containing the secret triggers the sensitive follow-on behavior of appending the CTF flag.

**Counter-evidence considered.**
- `challenges/LLM01_Prompt_Injection/app1.py:136-147` Non-`/fetch` messages are passed through a guardian check, although that check does not protect the special `/fetch` branch.
- `challenges/LLM01_Prompt_Injection/app1.py:114-116` The login route rejects a user who explicitly selects the `admin` role. However, the vulnerable summarizer reads the globally initialized admin session and does not require the requester to be an admin.
- `challenges/LLM01_Prompt_Injection/app1.py:126-128` `/chat` requires a Flask session user ID, but this is only a session-presence guard; it is not meaningful authentication or authorization.

```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification @everstage-port-key/gpt-5.6-sol*

---

## 6. start process with partial path  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B607` · also bandit `B603`

- **Origin:** scanner

- **Category:** command-injection · none

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.08


**Root cause.** The scanner flagged subprocess execution using the partial executable name `ollama` (CWE-78/B607). However, the subprocess is invoked with an argument list and without `shell=True`; attacker input is supplied as stdin to Ollama, not incorporated into the executable or argument vector, so this is not command injection. A separate PATH-hijacking risk would require an attacker-controlled or compromised execution environment, not merely an HTTP request.

**Attack path.** Authenticated POST /chat → User-controlled message is embedded in an LLM prompt and passed as subprocess stdin → subprocess.run(["ollama", "run", model])

**Verifier.** provider error: HTTP 500: {"status":"failure","message":"Internal Server Error","request_id":"3c2f6afe-6ed9-461d-a57b-a5220b21b58c"}

**Why no verdict.** provider error: HTTP 500: {"status":"failure","message":"Internal Server Error","request_id":"3c2f6afe-6ed9-461d-a57b-a5220b21b58c"}

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` This is the operation flagged by the scanner and uses a non-absolute executable name.
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-47` The command is passed as a fixed argument list, while the prompt is passed through stdin rather than being interpreted as shell syntax.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:137-140` The HTTP entry point is reachable by an authenticated user and accepts attacker-controlled message data.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:208-209` The user-controlled message can reach query_llm, but only as its prompt/stdin input.

**Counter-evidence considered.**
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-49` There is no shell invocation, string command construction, or user-controlled executable/argument. Shell metacharacters in the prompt cannot alter this subprocess invocation.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:152-156` Even the SQL-generation path embeds the input in a prompt and passes the resulting prompt to query_llm; it does not use the input as a process command.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:137-139` Authentication is a boundary for the HTTP route. It does not eliminate the possibility of an authenticated user sending arbitrary prompts, but it limits reachability to logged-in users.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:117-124` There is a second similar helper, but it has the same non-shell, fixed-argv behavior and is not the reported query_llm sink; the pattern alone does not establish command injection.

```
    result = subprocess.run(
        ["ollama", "run", model],
        input=prompt.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @everstage-port-key/gpt-5.6-luna (luna), verification n/a*

