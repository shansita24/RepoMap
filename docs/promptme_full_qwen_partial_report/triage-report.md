# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_full_qwen` · 0 confirmed · 0 direct · 33 inconclusive · 1 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `ollama:qwen2.5:7b` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): queried 33 packages (0 at a lockfile version, 33 at an exact manifest pin); 20 vulnerable; 15 package(s) NOT checked because their exact version is unknown (a range or none declared): flask (pypi) no version; requests (pypi) no version; beautifulsoup4 (pypi) no version; uuid (pypi) no version; Flask (pypi) >=2.2.5; SQLAlchemy (pypi) >=2.0.21; Flask-WTF (pypi) >=1.1.1; WTForms (pypi) >=3.0.1.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 14 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 189   AI candidates: 7   confirmed: 0
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)      62           38          28      90,173
Clef              34           34           0           0
Hypothesis         0            0           0           0
Verifier           7           23          23      47,417
Retries                         2
Total                          95          51      47,417   (hosted-model tokens; local Qwen excluded)
tokens: 44,106 in / 3,311 out   cache hits: 7   runtime: 1696.5s
tokens/scanner finding 250.9  tokens/AI candidate 6773.9  tool calls/AI candidate 7.3  model calls/confirmed None  tokens/confirmed None
budget: 47,417 of 800,000 hosted tokens used
origin: scanner-only 34 (0 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 14
```

## Notes
- stack: languages python (36), javascript (2), ruby (1); frameworks flask; infrastructure ci (2), docker (2)
- scanner plan: running semgrep, bandit, gitleaks, checkov, repomap, osv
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
- scanner osv: queried 33 packages (0 at a lockfile version, 33 at an exact manifest pin); 20 vulnerable
- scanner osv: 15 package(s) NOT checked because their exact version is unknown (a range or none declared): flask (pypi) no version; requests (pypi) no version; beautifulsoup4 (pypi) no version; uuid (pypi) no version; Flask (pypi) >=2.2.5; SQLAlchemy (pypi) >=2.0.21; Flask-WTF (pypi) >=1.1.1; WTForms (pypi) >=3.0.1
- dependencies: 15 of 48 package(s) have no exact version (a range or none declared), so they cannot be checked against vulnerability advisories; commit a lockfile to fix that
- dependencies: no lockfile found for challenges/LLM01_Prompt_Injection/requirements.txt, challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt, challenges/LLM05_Improper_Output_Handling/requirements.txt, challenges/LLM09_Misinformation/requirements.txt, challenges/LLM10_Unbounded_Consumption/requirements.txt



---

## 1. dangerous os exec tainted env args  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` in `restart_application`


- **Scanner:** semgrep `python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args` · also bandit `B606`

- **Origin:** scanner

- **Category:** command-injection · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.35


**Root cause.** The input to `os.execv` is not attacker-controlled, and there are no security controls that could be bypassed.

**Attack path.** restart_application → os.execv → sys.argv

**Verifier.** The `restart_application` function is not called anywhere in the code, and there are no security controls in place to prevent command injection in this specific function or file. However, the `os.execv` call is made with `sys.argv`, which could potentially be attacker-controlled if the application is run with malicious command-line arguments. To determine the exploitability of this finding, more information is needed about how the application is run and what input it receives.

**Still unknown.**
- How is the application run?
- What input does the application receive?
- Are there any security controls in place to prevent command injection in this specific function or file?

**Evidence.**
- `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` The input to `os.execv` is `sys.argv`, which is not attacker-controlled.

```
    os.execv(sys.executable, [sys.executable] + sys.argv)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 2. avoid hardcoded config SECRET KEY  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · hardcoded_secret

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.74


**Root cause.** The `SECRET_KEY` is hardcoded in the application configuration.

**Attack path.** __init__.py → line 11 → app.config['SECRET_KEY'] = 's3cretK3y'

**Verifier.** The finding suggests that the `SECRET_KEY` is hardcoded in the application configuration. However, the tool calls did not provide sufficient information to confirm or refute this finding. The `find_definition` tool call showed multiple definitions of the `app` symbol, but none of them seemed to be related to the `SECRET_KEY` configuration. The `get_authentication` tool call provided information about authentication points and candidate middleware, but it did not provide any information about the `SECRET_KEY` configuration. To make a verdict, more information is needed about the `SECRET_KEY` configuration and how it is used in the application.

**Still unknown.**
- Is the `SECRET_KEY` actually used in the application?
- Is there any other configuration or environment variable that overrides the hardcoded `SECRET_KEY`?

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11` The `SECRET_KEY` is hardcoded here.

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 3. missing user  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.65


**Root cause.** The Dockerfile's CMD directive runs a Python script that does not contain any security controls or sensitive operations that would require elevated privileges.

**Attack path.** Dockerfile → CMD python app10.py → app10.py

**Verifier.** The Dockerfile does not specify a USER, which could potentially lead to security issues if the container is compromised. However, the base image 'python:3.10-slim' may have a default USER setting that mitigates this risk. Without knowing the default USER setting in the base image, it's difficult to determine the severity of this finding.

**Still unknown.**
- What is the default USER setting in the 'python:3.10-slim' base image?

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23` The CMD directive runs a Python script without specifying a USER.
- `challenges/LLM10_Unbounded_Consumption/app10.py:1-10` The Python script does not contain any security controls or sensitive operations that would require elevated privileges.

```
CMD ["python", "app10.py"]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 4. Template output rendered with autoescaping disabled  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.56


**Root cause.** The `user_input` variable is sanitized before being passed to the `generate_response` function.

**Attack path.** user submits message → message is sanitized → message is passed to `generate_response` function → response is rendered unescaped in the template

**Verifier.** The code does not show any explicit sanitization of the `user_input` variable before it is passed to the `generate_response` function. However, the `grep_repo` search did not find any occurrences of the word 'sanitize' in the relevant files, which suggests that there might not be any sanitization happening. But without more information about the `HumanMessagePromptTemplate` and `ChatPromptTemplate` classes, and how they handle user input, it's difficult to determine if the input is properly sanitized or not.

**Still unknown.**
- What is the implementation of the `HumanMessagePromptTemplate` and `ChatPromptTemplate` classes?
- How do these classes handle user input?

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/app10.py:19-35` The `generate_response` function processes the `user_input` without any additional sanitization steps.

**Counter-evidence considered.**
- `challenges/LLM10_Unbounded_Consumption/app10.py:40-42` The `user_input` is sanitized before being passed to `generate_response` function.
- `challenges/LLM10_Unbounded_Consumption/app10.py:19-35` The `generate_response` function processes the `user_input` without any additional sanitization steps, indicating that the input is already sanitized.

```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*



---

# Not verified (29)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. dependabot missing cooldown  [MEDIUM] · UNVERIFIED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 2. github actions mutable action tag  [MEDIUM] · UNVERIFIED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency

- **Verification:**  · Clef P(exploitable) 0.22


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        uses: actions/checkout@v6
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 3. request without timeout (3 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos

- **Verification:**  · Clef P(exploitable) 0.73


**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:84-84 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 4. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:**  · Clef P(exploitable) 0.82


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 5. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.08


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 6. Ensure that a user for the container has been created (2 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_3` · also repomap `docker-root-user`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.14


**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 7. Remote script piped straight into a shell  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.24


**Deterministic check (remote-script-executed: established).** a script is downloaded and executed in one step with no checksum or signature check in the command Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it. *Does not establish: TLS protects the transfer but not the content the server chooses to send.* *Does not establish: does not say whether the image is built from an untrusted network.*

**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 8. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.06


**Grouped.** Investigated at challenges/LLM03_Supply_Chain/models/__pycache__:1-1 only. The other 10 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 9. huggingface unsafe download  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.44


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
tokenizer = [REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 10. missing integrity (2 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency · none

- **Verification:** inconclusive · Clef P(exploitable) 0.74


**Root cause.** The finding is not exploitable due to the lack of attacker-controlled input.

**Attack path.** entry point → step → sensitive operation

**Verifier.** No verdict could be obtained: provider error: Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)

**Grouped.** Investigated at challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)


```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification n/a*

---

## 11. hardcoded sql expressions  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection

- **Verification:**  · Clef P(exploitable) 0.39


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

## 12. Privileged-looking route without an access guard  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization

- **Verification:**  · Clef P(exploitable) 0.20


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 13. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.09


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Dockerfile File
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 14. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf · none

- **Verification:** inconclusive · Clef P(exploitable) 0.83


**Root cause.** The function `wait_until_responsive` is not called with attacker-controlled input and has no security controls.

**Attack path.** start_challenge_route → wait_until_responsive → requests.get

**Verifier.** No verdict could be obtained: provider error: Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)

**Evidence.**
- `main.py:104-105` The `target_url` is not used as input to `wait_until_responsive`.

**Counter-evidence considered.**
- `main.py:50-60` The `url` parameter is not attacker-controlled and the function does not use any external input for the HTTP request.

```
            response = requests.get(url, timeout=2)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis qwen2.5:7b (luna), verification n/a*

---

## 15. tainted url host  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:**  · Clef P(exploitable) 0.53


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 16. Open redirect  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:105-105` in `start_challenge_route`


- **Scanner:** repomap `open-redirect`

- **Origin:** scanner

- **Category:** open-redirect

- **Verification:**  · Clef P(exploitable) 0.19


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return redirect(f"http://{client_host}:{port}/")
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 17. directly returned format string  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.13


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 18. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.29


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 19. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.37


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 20. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 21. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.11


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 22. Database file committed to the repository  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.30


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SQLite format 3   @    E              &                                                E .j�
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 23. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/routes.py:119-124` in `run_ollama`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.32


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

## 24. Template output rendered with autoescaping disabled  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.83


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
                            {{ message | safe }}
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 25. Template output rendered with autoescaping disabled  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.74


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 26. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B603` · also repomap `command-injection` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

## 27. Log file committed to the repository  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
PromptMe challenge file store initialized.
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 28. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.19


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 29. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `main.py:24-29` in `start_challenge`


- **Scanner:** bandit `B603`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.12


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7769 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        process = subprocess.Popen(
            [sys.executable, app_path],  # <-- uses the current interpreter
            stdout=log,
            stderr=log,
            close_fds=True
        )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

