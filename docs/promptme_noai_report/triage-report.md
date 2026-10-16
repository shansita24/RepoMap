# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_gemini1` · 3 confirmed · 0 direct · 70 inconclusive · 0 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `gemini:gemini-3.8-flash` · verification `gemini:gemini-3.5-flash`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 


## Cost
```
scanner findings: 169   AI candidates: 9   confirmed: 3
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)     169           56          11      53,173
Clef              73           73           0           0
Hypothesis         9           15           8      31,026
Verifier           8           21           6      25,608
Retries                        15
Total                         165          25      56,634   (hosted-model tokens; local Qwen excluded)
tokens: 52,962 in / 3,672 out   cache hits: 1   runtime: 470.2s
tokens/scanner finding 335.1  tokens/AI candidate 6292.7  tool calls/AI candidate 2.8  model calls/confirmed 12.0  tokens/confirmed 18878.0
budget: 56,634 of 2,000,000 hosted tokens used
origin: scanner-only 83 (3 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 57
```

## Notes
- INDEPENDENCE (partial): hypothesis (gemini:gemini-3.8-flash) and verification (gemini:gemini-3.5-flash) are different models from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.
- stack: languages python (36), javascript (2), ruby (1); frameworks flask; infrastructure ci (2), docker (2)
- scanner plan: running semgrep, bandit, gitleaks, checkov, repomap
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM08_Vector_and_Embedding_Weaknesses\models--sentence-transformers--paraphrase-MiniLM-L3-v2\.no_exist\4ca
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM08_Vector_and_Embedding_Weaknesses\models--sentence-transformers--paraphrase-MiniLM-L3-v2\.no_exist\4ca
- scanner semgrep: Timeout when running json.aws.security.public-s3-bucket.public-s3-bucket on C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM08_Vector_and_Embedding_Weaknesses\models--sente
- scanner semgrep: Timeout when running json.aws.security.public-s3-policy-statement.public-s3-policy-statement on C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM08_Vector_and_Embedding_Weak
- scanner semgrep: Timeout when running json.aws.security.wildcard-assume-role.wildcard-assume-role on C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM08_Vector_and_Embedding_Weaknesses\model
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\404.html:1:
 `---

title: 404 - Not Found
layout: col-generic

---` was unexpected
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM02_Sensitive_Information_Disclosure\Dockerfile:9:
 `curl \
    wget \
    git \
    unzip \
    bui
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM05_Improper_Output_Handling\Market\templates\LOGIN.html:1:
 `{% extends "base.html" %}
{% block body %
- scanner semgrep: Syntax error at line C:\Users\sripr\.repomap\repos\www-project-promptme-2c8093d783\challenges\LLM05_Improper_Output_Handling\Market\templates\REGISTER.html:1:
 `{% extends "base.html" %}
{% block bod
- scanner repomap: 2 finding(s) were suppressed by the native engine's own suppression rules and are not candidates
- dependencies: 15 of 48 package(s) have no exact version (a range or none declared), so they cannot be checked against vulnerability advisories; commit a lockfile to fix that
- dependencies: no lockfile found for challenges/LLM01_Prompt_Injection/requirements.txt, challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt, challenges/LLM05_Improper_Output_Handling/requirements.txt, challenges/LLM09_Misinformation/requirements.txt, challenges/LLM10_Unbounded_Consumption/requirements.txt
- RUNNING WITHOUT MODELS (--no-ai): 64 finding(s) are scanner leads, not verified. Deterministic checks (framework mismatch, guards, duplicates, no-consequence notices, scope) were applied.



---

## 1. Debug mode enabled on a dev server  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Security Misconfiguration (Werkzeug Debugger Enabled)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.84


**Root cause.** The Flask server is started with debug=True on host 0.0.0.0, exposing the interactive Werkzeug debugging console to external network interfaces.

**Attack path.** Attacker sends a request triggering an unhandled exception or navigates to the Werkzeug debugger endpoint on port 5002. → The Werkzeug interactive debugger renders the error trace and interactive console interface. → Attacker leverages the console to execute arbitrary Python code under the permissions of the application process.

**Verifier.** The application explicitly starts Flask with `debug=True` bound to `0.0.0.0` in `challenges/LLM02_Sensitive_Information_Disclosure/app2.py`. When debug mode is active, any unhandled exception or access to the interactive Werkzeug debugger allows arbitrary Python code execution. This debug console misconfiguration is distinct from the intended prompt injection / LLM sensitive information disclosure challenge and poses an unintended remote code execution risk to environments running this application.

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-251` Confirms Flask is executed listening on all network interfaces (0.0.0.0) with debug mode enabled.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-252` The Flask application is executed with debug=True while listening on all network interfaces (host="0.0.0.0"), exposing Werkzeug's interactive debugging console.

```
    app.run(
```

**Remediation.** Set debug=False in app.run() or restrict host binding to localhost (127.0.0.1) without enabling the interactive debugger.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.8-flash (luna), verification gemini-3.5-flash*

---

## 2. avoid hardcoded config SECRET KEY  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · hardcoded secret

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.74


**Root cause.** The Flask application hardcodes `SECRET_KEY` to a static, predictable string in the source code rather than loading it securely from the environment.

**Attack path.** An attacker reads or discovers the hardcoded SECRET_KEY ('s3cretK3y') from the repository → The attacker uses the known key to forge or tamper with Flask session cookies → The attacker submits forged session cookies to authenticate as another user or tamper with session data

**Verifier.** The Flask application hardcodes `app.config['SECRET_KEY'] = 's3cretK3y'` directly in `challenges/LLM05_Improper_Output_Handling/Market/__init__.py`. There is no environment variable fallback or key generation logic to overwrite this value at runtime.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11` Static secret key assigned directly to Flask app configuration

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

**Remediation.** Load the Flask SECRET_KEY from an environment variable or generate a strong cryptographically secure random key on startup.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.8-flash (luna), verification gemini-3.5-flash*

---

## 3. Server bound to all network interfaces  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`


- **Scanner:** repomap `flask-bind-all-interfaces` · also bandit `B104` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`

- **Origin:** scanner

- **Category:** configuration · Insecure Network Binding (Bind to All Interfaces)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.72


**Root cause.** The Flask application explicitly binds to `0.0.0.0` with `debug=True`, exposing the service and debug capabilities to all network interfaces rather than restricting access to the loopback interface (`127.0.0.1`).

**Attack path.** Attacker situated on the same local network (or public network if unfirewalled) discovers port 5005 open on the victim's host. → Attacker connects directly to http://<victim-ip>:5005, accessing the vulnerable training environment and potentially interactive debug endpoints. → Attacker interacts with internal application services without requiring local machine access.

**Verifier.** The code in challenges/LLM05_Improper_Output_Handling/app5.py line 4 directly confirms that host is set to '0.0.0.0' with debug=True. This exposes the Flask development server and its debug features to all available network interfaces without restricts. Furthermore, this broad binding is an operational configuration defect rather than the intended LLM05 challenge exercise.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/app5.py:3-4` The server hardcodes host='0.0.0.0' with debug=True, accepting connections across all available network interfaces.
- `challenges/LLM05_Improper_Output_Handling/README.md:12-12` The documentation instructs users to access the app via loopback (127.0.0.1), showing that external network exposure is not intended as part of the exercise.
- `challenges/LLM05_Improper_Output_Handling/app5.py:4-4` The Flask application explicitly binds to 0.0.0.0 with debug=True, allowing network access to the application and Flask interactive debug console from any network interface.

```
    app.run(host="0.0.0.0", port=5005,debug=True)
```

**Remediation.** Change host to '127.0.0.1' or configure it via an environment variable, and disable debug mode in untrusted environments.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.8-flash (luna), verification gemini-3.5-flash*



---

# Not verified (39)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. Credential exposed in git history  [CRITICAL] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:4-4`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.86


**Why no verdict.** hypothesis stage failed: action must be "tool" or "final"


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a (luna), verification n/a*

---

## 2. Credential exposed in git history  [CRITICAL] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:7-7`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead · Clef P(exploitable) 0.84


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 3. Server bound to all network interfaces (11 locations)  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (11):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`, `main.py:126-126`


- **Scanner:** repomap `flask-bind-all-interfaces` · also bandit `B104` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.35


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 4. Debug mode enabled on a dev server (8 locations)  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:60-60`

- **All locations (8):** `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.77


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
	app.run(host="0.0.0.0",port=5003,debug=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 5. dangerous os exec tainted env args  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` in `restart_application`


- **Scanner:** semgrep `python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args` · also bandit `B606`

- **Origin:** scanner

- **Category:** command-injection · none

- **Verification:** inconclusive · Clef P(exploitable) 0.35


**Root cause.** The `sys.argv` input is not attacker-controlled, and there are no security controls that would allow an attacker to manipulate the command execution.

**Attack path.** entry point → step → sensitive operation

**Verifier.** No verdict could be obtained: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Evidence.**
- `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` The `sys.argv` input is used directly in the `os.execv` call, but it is not attacker-controlled.

```
    os.execv(sys.executable, [sys.executable] + sys.argv)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (qwen-fallback), verification n/a, **fallback model used***

---

## 6. detected generic api key  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM07_System_Prompt_Leakage/app7.py:16-16`


- **Scanner:** semgrep `generic.secrets.security.detected-generic-api-key.detected-generic-api-key`

- **Origin:** scanner

- **Category:** secret · hardcoded secret

- **Verification:** inconclusive · Clef P(exploitable) 0.38


**Root cause.** The API key is hardcoded in the system prompt and is not used in the code.

**Attack path.** system prompt definition → no usage of API key in code

**Verifier.** No verdict could be obtained: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d


```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (qwen-fallback), verification n/a, **fallback model used***

---

## 7. missing user  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · none

- **Verification:** inconclusive · Clef P(exploitable) 0.65


**Root cause.** The Dockerfile does not introduce a real vulnerability; it is part of the training material.

**Attack path.** Dockerfile → CMD command → app10.py

**Verifier.** No verdict could be obtained: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/app10.py:1-10` The application does not use the command-line arguments passed to it.

```
CMD ["python", "app10.py"]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (qwen-fallback), verification n/a, **fallback model used***

---

## 8. Template output rendered with autoescaping disabled  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · none

- **Verification:** inconclusive · Clef P(exploitable) 0.56


**Root cause.** The `response_text` variable is not used in the provided template, and the finding is based on a false positive.

**Attack path.** entry point → step → sensitive operation

**Verifier.** No verdict could be obtained: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d


```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (qwen-fallback), verification n/a, **fallback model used***

---

## 9. dependabot missing cooldown  [MEDIUM] · INCONCLUSIVE

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other

- **Verification:** unverified_lead · Clef P(exploitable) 0.06


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 10. github actions mutable action tag  [MEDIUM] · INCONCLUSIVE

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** unverified_lead · Clef P(exploitable) 0.22


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        uses: actions/checkout@v6
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 11. request without timeout (3 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos

- **Verification:** unverified_lead · Clef P(exploitable) 0.73


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 12. Server-side request forgery  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead · Clef P(exploitable) 0.84


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 13. No rate limiting on authentication routes  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:111-111` in `login`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting

- **Verification:** unverified_lead · Clef P(exploitable) 0.84


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 14. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.08


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 15. Ensure that a user for the container has been created (2 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_3` · also repomap `docker-root-user`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.14


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 16. Remote script piped straight into a shell  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.24


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 17. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead · Clef P(exploitable) 0.06


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 18. huggingface unsafe download  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other

- **Verification:** unverified_lead · Clef P(exploitable) 0.44


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
tokenizer = [REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 19. No rate limiting on authentication routes  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/routes.py:90-90` in `LoginPage`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting · none

- **Verification:** inconclusive · Clef P(exploitable) 0.85


**Root cause.** The finding is by design as it is part of a hands-on training exercise.

**Attack path.** GET /login → LoginForm → User.query.filter_by → User.password_check → login_user → flash

**Verifier.** No verdict could be obtained: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.d


```
def LoginPage():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (qwen-fallback), verification n/a, **fallback model used***

---

## 20. missing integrity (2 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** unverified_lead · Clef P(exploitable) 0.74


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 21. hardcoded sql expressions  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection

- **Verification:** unverified_lead · Clef P(exploitable) 0.40


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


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

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 22. No rate limiting on authentication routes  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:62-62` in `login`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting

- **Verification:** unverified_lead · Clef P(exploitable) 0.83


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 23. Privileged-looking route without an access guard  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization

- **Verification:** unverified_lead · Clef P(exploitable) 0.20


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 24. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead · Clef P(exploitable) 0.09


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
# Dockerfile File
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 25. Server-side request forgery  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead · Clef P(exploitable) 0.83


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
            response = requests.get(url, timeout=2)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 26. tainted url host  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead · Clef P(exploitable) 0.53


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 27. Open redirect  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:105-105` in `start_challenge_route`


- **Scanner:** repomap `open-redirect`

- **Origin:** scanner

- **Category:** open-redirect

- **Verification:** unverified_lead · Clef P(exploitable) 0.19


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        return redirect(f"http://{client_host}:{port}/")
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 28. directly returned format string  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead · Clef P(exploitable) 0.13


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 29. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead · Clef P(exploitable) 0.29


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 30. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead · Clef P(exploitable) 0.37


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 31. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead · Clef P(exploitable) 0.38


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 32. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead · Clef P(exploitable) 0.11


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 33. Database file committed to the repository  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead · Clef P(exploitable) 0.30


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
SQLite format 3   @    E              &                                                E .j�
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 34. Template output rendered with autoescaping disabled  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead · Clef P(exploitable) 0.83


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
                            {{ message | safe }}
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 35. Template output rendered with autoescaping disabled  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead · Clef P(exploitable) 0.74


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 36. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B603` · also repomap `command-injection` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead · Clef P(exploitable) 0.38


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    result = subprocess.run(
        ["ollama", "run", model],
        input=prompt.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 37. Log file committed to the repository  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead · Clef P(exploitable) 0.06


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
PromptMe challenge file store initialized.
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 38. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead · Clef P(exploitable) 0.19


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 39. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `main.py:24-29` in `start_challenge`


- **Scanner:** bandit `B603`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead · Clef P(exploitable) 0.12


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        process = subprocess.Popen(
            [sys.executable, app_path],  # <-- uses the current interpreter
            stdout=log,
            stderr=log,
            close_fds=True
        )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

