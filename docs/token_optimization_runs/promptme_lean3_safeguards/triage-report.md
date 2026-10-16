# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_lean3_safeguards` · 4 confirmed · 0 direct · 6 inconclusive · 0 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `pool:cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 13 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 169   AI candidates: 16   confirmed: 8
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)      33            2           0         608
Clef              16           16           0           0
Assessor          11            3           0       8,327
Hypothesis        11           35          22      84,368
Verifier           8           17           9      37,922
Retries                         1
Total                          73          31     130,617   (hosted-model tokens; local Qwen excluded)
tokens: 118,907 in / 11,710 out   cache hits: 2   runtime: 230.5s
tokens/scanner finding 772.9  tokens/AI candidate 8163.6  tool calls/AI candidate 1.9  model calls/confirmed 6.9  tokens/confirmed 16327.1
budget: 130,617 of 300,000 hosted tokens used
accounting: 55 hosted provider call(s) incl. retries, 118,907 in (not reported by the provider) / 11,710 out, 275.9s in calls; per candidate p50 9410.4 tokens / 18.41s, p95 12923.0 tokens / 32.03s
verdict cache: 0 hit(s), 16 miss(es), 11 stored; 0 tokens not re-spent
origin: scanner-only 16 (8 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 4
```

## Notes
- INDEPENDENCE (partial): hypothesis (pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite) and verification (pool:cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite) are different models from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.
- stack: languages python (36), javascript (2), ruby (1); frameworks flask; infrastructure ci (2), docker (2)
- scanner plan: explicit: semgrep, bandit, gitleaks, checkov, repomap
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
- LEAN PROFILE: 3 of 11 finding(s) were settled by a batched single-pass assessment (one model call for up to 5 findings, no tool use, NOT adversarially verified); 8 could not be settled that way and go on to the full pipeline while the token budget lasts. The single pass spent 8,327 hosted tokens.



---

## 1. missing user (3 locations)  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`

- **All locations (3):** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`, `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · Insecure Container Configuration

- **Verification:** confirmed after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.65


**Root cause.** The Dockerfile lacks a USER instruction, causing the container process to run with root privileges by default.

**Attack path.** container_runtime → process_execution → privilege_escalation

**Verifier.** [by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] The Dockerfile does not define a non-root user, and the process is executed via CMD as root. While this is a training project, the lack of a USER directive is a configuration flaw that increases the impact of potential container escapes or process-level compromises within the challenge environment.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23` The absence of a USER directive before the CMD instruction confirms the process runs as root.

```
CMD ["python", "app10.py"]
```

**Remediation.** Add a 'RUN useradd -m appuser && USER appuser' instruction before the CMD line to ensure the application runs with restricted privileges.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (single-pass), verification gemini-3.1-flash-lite*

---

## 2. No rate limiting on authentication routes (3 locations)  [MEDIUM] · NEEDS_REVIEW

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:111-111` in `login`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:111-111`, `challenges/LLM05_Improper_Output_Handling/Market/routes.py:90-90`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:62-62`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting · missing-rate-limiting

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.84


**Root cause.** The repository consists of educational training challenges where simple login routes are intentionally implemented without rate limiting for demonstration purposes.

**Attack path.** POST /login → brute-force credentials

**Verifier.** [refutation not accepted: the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] The project consists of intentional training challenges (LLM01 Prompt Injection). The /login route is simply setting up a mock session with user-provided names and roles rather than authenticating against a user database, so brute-force credential attacks are not a valid threat model here.

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:111-111 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Needs review.** refutation not accepted: the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding


```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 3. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration · Missing Healthcheck

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.08


**Root cause.** The Dockerfile lacks a HEALTHCHECK instruction.

**Attack path.** container orchestration → denial of service

**Verifier.** The Dockerfile does not define a health check, preventing the orchestrator from verifying container health.

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-13` Missing HEALTHCHECK instruction

```
# Base image
```

**Remediation.** Add a 'HEALTHCHECK' instruction to the Dockerfile.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (single-pass), verification gemini-3.1-flash-lite*

---

## 4. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration · Missing Healthcheck

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.09


**Root cause.** The Dockerfile lacks a HEALTHCHECK instruction.

**Attack path.** deployment → container_orchestration → monitor_failure

**Verifier.** The Dockerfile does not define a health check, which is a best practice for container reliability.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-13` The Dockerfile content lacks a HEALTHCHECK instruction.

```
# Dockerfile File
```

**Remediation.** Add a HEALTHCHECK instruction to the Dockerfile to monitor container health.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (single-pass), verification gemini-3.1-flash-lite*

---

## 5. directly returned format string  [MEDIUM] · NEEDS_REVIEW

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss · Cross-Site Scripting (XSS)

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.13


**Root cause.** The route uses flask route parameter casting `<int:challenge_id>`, which strictly enforces that `challenge_id` is an integer, preventing string injection.

**Attack path.** GET /stop/<int:challenge_id> → Flask route type parser enforces integer → Directly returned formatted string

**Verifier.** [refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (main.py:109 quoted code does not appear in the file); the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] Inspecting `main.py` lines 109-123 confirms that `challenge_id` comes directly from the route decorator `@app.route('/stop/<int:challenge_id>')`. Since Flask's router enforces integer typing on `<int:...>` parameters, `challenge_id` cannot contain malicious strings, rendering the scanner's XSS finding a false positive.

**Needs review.** refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (main.py:109 quoted code does not appear in the file); the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `main.py:109-110` Flask's routing parameter type converter `<int:...>` ensures that challenge_id is always parsed as an integer, making XSS via string injection impossible.

**Counter-evidence considered.**
- `main.py:121-121` The returned string formats challenge_id, but challenge_id is guaranteed to be an integer due to the route definition.

```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 6. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · Hardcoded Secret

- **Verification:** inconclusive after 1 round (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.29


**Root cause.** The scanner flagged a placeholder string as a hardcoded secret.

**Attack path.** N/A

**Verifier.** [confirmed without any evidence that verifies against the repository] The scanner flagged line 9, which contains a hardcoded secret key used for Flask session signing. While the repository is intentionally vulnerable for training, this is a real security flaw (hardcoded secret) that is not a 'placeholder' but a functional, insecure implementation of session management.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*



---

# Not verified (5)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. detected generic api key  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM07_System_Prompt_Leakage/app7.py:16-16`


- **Scanner:** semgrep `generic.secrets.security.detected-generic-api-key.detected-generic-api-key`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.38


**Verifier.** Single-pass assessment could not settle this: confirmed without any evidence that verifies against the repository [confirmed without any evidence that verifies against the repository] The secret is embedded directly in the system prompt, making it vulnerable to extraction via prompt injection.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow

**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 2. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.06


**Verifier.** Single-pass assessment could not settle this: confirmed without any evidence that verifies against the repository [confirmed without any evidence that verifies against the repository] The repository contains __pycache__ directories and associated .pyc files which are artifacts of execution and should not be versioned.

**Grouped.** Investigated at challenges/LLM03_Supply_Chain/models/__pycache__:1-1 only. The other 10 location(s) share the pattern and were NOT individually verified.

**Deterministic check (tracked-in-git: established).** git tracks 3 file(s) at `challenges/LLM03_Supply_Chain/models/__pycache__`: challenges/LLM03_Supply_Chain/models/__pycache__/__init__.cpython-311.pyc, challenges/LLM03_Supply_Chain/models/__pycache__/ollama_handler.cpython-311.pyc, challenges/LLM03_Supply_Chain/models/__pycache__/rogue_handler.cpython-311.pyc Anyone who clones the repository gets these files, and they stay in its history even if they are deleted later; `.gitignore` does not remove a file that is already committed. *Does not establish: says nothing about whether the files contain anything sensitive.* *Does not establish: says nothing about whether they are used at run time.*

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow

**Why no verdict.** budget_exhausted: the evidence needed could not be obtained within the tool budget (2)


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 3. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.37


**Verifier.** Single-pass assessment could not settle this: confirmed without any evidence that verifies against the repository [confirmed without any evidence that verifies against the repository] The variable SECRET_KEY is hardcoded and explicitly injected into the LLM's system prompt, making it a target for prompt injection.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow

**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 4. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.38


**Verifier.** Single-pass assessment could not settle this: confirmed without any evidence that verifies against the repository [confirmed without any evidence that verifies against the repository] The Flask secret key is hardcoded as a string literal in the application configuration.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow

**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 5. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.19


**Verifier.** Single-pass assessment could not settle this: confirmed without any evidence that verifies against the repository [confirmed without any evidence that verifies against the repository] The secret key is hardcoded in the application initialization.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow

**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*



---

# Intentional by design (4)

This repository presents itself as intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). The verifier judged these to be the exercises themselves, so they are listed for completeness and are **not** defects to fix.

---

## 1. avoid hardcoded config SECRET KEY  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · Hardcoded Secret

- **Verification:** confirmed after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.74


**Root cause.** The Flask application's SECRET_KEY is hardcoded in the source code.

**Attack path.** application → configuration → read_source

**Verifier.** The SECRET_KEY is hardcoded in the source code. While this is a training project, hardcoding secrets is a security anti-pattern. Given the repository purpose is 'hands-on challenges', this is likely part of the intended setup for the LLM05 challenge, but it remains a confirmed hardcoded secret.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11` Hardcoded secret value present in source code.

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

**Remediation.** Use environment variables to load the secret key at runtime.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (single-pass), verification gemini-3.1-flash-lite*

---

## 2. Template output rendered with autoescaping disabled  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · Cross-Site Scripting (XSS)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.56


**Root cause.** The application uses the `| safe` filter in the Jinja2 template for `response_text`, which contains model-generated output, effectively disabling auto-escaping and allowing potential XSS if the model output contains malicious HTML/scripts.

**Attack path.** User submits input to /ask → Application processes input via LLM → LLM output (potentially containing malicious payloads) is rendered in index.html using | safe

**Verifier.** The application renders model-generated outputs and flag messages using the `| safe` filter in Jinja2 without any HTML sanitization, allowing arbitrary HTML/JavaScript execution if the model output or inputs are controlled. However, this is an intentionally vulnerable training challenge repository (LLM10: Unbounded Consumption), so the vulnerability is present by design as part of the exercise.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31` The use of the | safe filter disables auto-escaping for the model-generated response_text.
- `challenges/LLM10_Unbounded_Consumption/app10.py:58-58` The response_text variable is populated with model output and passed to the template where it is rendered unsafely.

```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

**Remediation.** Remove the `| safe` filter from the template. If the model output is expected to contain safe HTML, use a library like `bleach` to sanitize the content before rendering it.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 3. Template output rendered with autoescaping disabled  [LOW] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · Stored/Reflected XSS

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.83


**Root cause.** The template uses `{{ message | safe }}` to render flashed messages, which can contain unsanitized user or LLM-generated content.

**Attack path.** Application flashes a message (e.g., via `flash()`) → Message is rendered in `MARKET.html` using the `| safe` filter → Browser executes injected script

**Verifier.** The template file `MARKET.html` explicitly renders flashed messages using the `| safe` filter, which disables HTML escaping. Since the project is explicitly training material for LLM security risks (specifically LLM05: Improper Output Handling), this insecure output handling is intentionally present as part of the exercise.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11` The `| safe` filter explicitly disables Jinja2's auto-escaping, allowing HTML/JS injection if the message content is not sanitized.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:9-12` The template explicitly uses the `| safe` filter on flashed messages (`{{ message | safe }}`), which disables Jinja2 auto-escaping. This is an intentional vulnerability designed for the LLM05 Improper Output Handling training challenge.

```
                            {{ message | safe }}
```

**Remediation.** Remove the `| safe` filter. If HTML rendering is required, ensure the content is sanitized using a library like `bleach` before passing it to the template, or use `markupsafe.Markup` only on trusted, static content.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 4. Template output rendered with autoescaping disabled  [LOW] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · Stored/Reflected XSS

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.74


**Root cause.** The application uses `|safe` on flashed messages in `REGISTER.html`, which allows rendering of unescaped HTML/JS. This is part of the LLM05 challenge, which demonstrates improper output handling where user-controlled or model-generated content can be injected into the UI.

**Attack path.** User input or LLM response → routes.py flash() call → REGISTER.html template rendering → Browser execution of injected script

**Verifier.** The vulnerability is confirmed as it is the intended design of the LLM05 challenge. The application takes user-provided input (via form validation errors), flashes it, and renders it in the template using the `|safe` filter, which bypasses Jinja2's default XSS protection.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13` The use of `|safe` disables Jinja2 autoescaping, rendering the flashed message as raw HTML.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:83-83` The application flashes error messages that include user-provided input (e.g., `err`), which can be reflected in the template.

```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

**Remediation.** Remove the `|safe` filter from the template to ensure Jinja2 autoescaping is applied to all flashed messages.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*
