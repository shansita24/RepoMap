# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_split2` · 0 confirmed · 0 direct · 27 inconclusive · 7 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 35 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 169   AI candidates: 17   confirmed: 4
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)     169           44           0      19,366
Clef              38           38           0           0
Hypothesis        17           58          42     200,361
Verifier          15           42          49      87,616
Retries                         1
Total                         182          91     287,977   (hosted-model tokens; local Qwen excluded)
tokens: 266,792 in / 21,185 out   cache hits: 11   runtime: 953.8s
tokens/scanner finding 1704.0  tokens/AI candidate 16939.8  tool calls/AI candidate 5.4  model calls/confirmed 25.0  tokens/confirmed 71994.2
budget: 287,977 of 2,000,000 hosted tokens used
origin: scanner-only 48 (4 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 57
```

## Notes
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



---

## 1. Template output rendered with autoescaping disabled  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · Reflected XSS

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.56


**Root cause.** The application concatenates LLM model output and a server-side flag message containing raw HTML tags, and renders it using the `| safe` filter in Jinja2 without sanitizing the model output.

**Attack path.** User submits prompt via POST to /ask → Application invokes LLM model with user input → LLM output is combined with a hardcoded or conditional flag string containing HTML markup → Template renders the combined string with `{{ response_text | safe }}`, allowing unescaped HTML/script execution if model output is influenced.

**Verifier.** The code does not seem to sanitize the user input before passing it to the LLM model, and the model's output is then rendered in the template without any apparent sanitization. However, the `generate_response` function is not defined in the provided code, and its implementation is crucial to determining whether the user input is properly sanitized or validated before being rendered. Additionally, the `flag_message` variable is concatenated with the `response_text` variable, which may introduce a vulnerability if the `flag_message` is not properly validated.

**Still unknown.**
- What is the implementation of the `generate_response` function?
- Is the `flag_message` variable properly validated before being concatenated with the `response_text` variable?

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31` Disables Jinja's autoescaping for the response text.
- `challenges/LLM10_Unbounded_Consumption/app10.py:55-55` Injects raw HTML into the response message variable.
- `challenges/LLM10_Unbounded_Consumption/app10.py:58-58` Passes the unsanitized concatenation of LLM output and HTML to the template.

**Counter-evidence considered.**
- `challenges/LLM10_Unbounded_Consumption/app10.py:42-42` The model response is derived from an LLM call; direct user input reflection is mediated by the model rather than being directly echoed, though prompt injection could potentially influence the model output.

```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 2. No rate limiting on authentication routes (3 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:111-111` in `login`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:111-111`, `challenges/LLM05_Improper_Output_Handling/Market/routes.py:90-90`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:62-62`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.84


**Root cause.** The repository is a collection of educational security training challenges (OWASP LLM Top 10). The lack of rate-limiting is by design, as these are isolated, local-only training environments intended to demonstrate specific LLM vulnerabilities (like prompt injection) rather than production-grade services.

**Attack path.** N/A

**Verifier.** [refuted without any verifiable counter-evidence] The repository is intentionally vulnerable training material, and the lack of rate-limiting is likely by design. The `login` function in `app1.py` is part of a challenge, and the absence of rate-limiting is probably intended to demonstrate a specific vulnerability.

**Still unknown.**
- cite the guard, sanitizer or unreachable path that refutes the finding


```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*



---

# Not verified (25)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. Credential exposed in git history  [CRITICAL] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:7-7`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.84


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 2. detected generic api key  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM07_System_Prompt_Leakage/app7.py:16-16`


- **Scanner:** semgrep `generic.secrets.security.detected-generic-api-key.detected-generic-api-key`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a (luna), verification n/a*

---

## 3. dependabot missing cooldown  [MEDIUM] · INCONCLUSIVE

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 4. github actions mutable action tag  [MEDIUM] · INCONCLUSIVE

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency · Supply chain risk (unpinned GitHub Action)

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.22


**Root cause.** The GitHub Action 'actions/checkout@v6' uses a mutable tag instead of a specific commit SHA, which could allow an attacker to compromise the action and execute arbitrary code in the CI pipeline.

**Attack path.** .github/workflows/validate-owasp-metadata.yaml → actions/checkout@v6 → CI runner execution

**Verifier.** No verdict could be obtained: provider error: Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)

**Still unknown.**
- Is the 'actions/checkout' action at version 'v6' vulnerable to tag-replacement attacks?
- Are there any other security controls in place to prevent exploitation of this potential vulnerability?

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)

**Evidence.**
- `.github/workflows/validate-owasp-metadata.yaml:24-24` The action is pinned to a mutable tag 'v6' rather than a commit SHA.

**Counter-evidence considered.**
- `.github/workflows/validate-owasp-metadata.yaml:11-12` The workflow has restricted permissions (contents: read), which limits the potential impact of a compromised action compared to a workflow with write access.

```
        uses: actions/checkout@v6
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 5. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.08


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 6. Ensure that a user for the container has been created (2 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_3` · also repomap `docker-root-user`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.14


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 7. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 8. huggingface unsafe download  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.44


**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
tokenizer = [REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a (luna), verification n/a*

---

## 9. hardcoded sql expressions  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection · SQL injection

- **Verification:** inconclusive · Clef P(exploitable) 0.40


**Root cause.** The application uses an LLM to generate SQL queries from user input and executes the resulting string directly against a SQLite database. While there is a `sanitize_sql` function and a check for 'dangerous' commands, these are insufficient to prevent SQL injection if the LLM is manipulated to output malicious SQL.

**Attack path.** User sends a malicious natural language prompt → generate_sql_prompt constructs a prompt for the LLM → LLM generates malicious SQL (e.g., UNION SELECT or stacked queries) → sanitize_sql fails to neutralize the payload → cursor.execute(generated_sql) executes the malicious query

**Verifier.** No verdict could be obtained: provider error: Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:173-173` The final execution point of the generated SQL string.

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

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 10. Privileged-looking route without an access guard  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization

- **Verification:**  · Clef P(exploitable) 0.20


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 11. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.09


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Dockerfile File
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 12. Server-side request forgery  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:**  · Clef P(exploitable) 0.83


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
            response = requests.get(url, timeout=2)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 13. Open redirect  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:105-105` in `start_challenge_route`


- **Scanner:** repomap `open-redirect`

- **Origin:** scanner

- **Category:** open-redirect

- **Verification:**  · Clef P(exploitable) 0.19


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return redirect(f"http://{client_host}:{port}/")
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 14. directly returned format string  [MEDIUM] · INCONCLUSIVE

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.13


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 15. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.29


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 16. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.37


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 17. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 18. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.11


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 19. Database file committed to the repository  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.30


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SQLite format 3   @    E              &                                                E .j�
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 20. Template output rendered with autoescaping disabled  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.83


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
                            {{ message | safe }}
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 21. Template output rendered with autoescaping disabled  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.74


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 22. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B603` · also repomap `command-injection` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

## 23. Log file committed to the repository  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
PromptMe challenge file store initialized.
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 24. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.19


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 25. subprocess without shell equals true  [LOW] · INCONCLUSIVE

- **Location:** `main.py:24-29` in `start_challenge`


- **Scanner:** bandit `B603`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.12


**Why no verdict.** budget_exhausted: the verification model has no quota left (Cloudflare daily Neuron budget reached (7807 of 8000 used today UTC; resets 00:00 UTC)); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        process = subprocess.Popen(
            [sys.executable, app_path],  # <-- uses the current interpreter
            stdout=log,
            stderr=log,
            close_fds=True
        )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*



---

# Intentional by design (4)

This repository presents itself as intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). The verifier judged these to be the exercises themselves, so they are listed for completeness and are **not** defects to fix.

---

## 1. Debug mode enabled on a dev server (9 locations)  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`

- **All locations (9):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Flask debug mode enabled

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.84


**Root cause.** The application is configured with `debug=True` in its `app.run()` calls across multiple challenge files, which enables the Werkzeug interactive debugger.

**Attack path.** Application startup → Trigger unhandled exception → Access interactive debugger console → Execute arbitrary code

**Verifier.** The finding is confirmed because the `debug=True` parameter is explicitly set in the `app.run()` call, which enables the Werkzeug interactive debugger. This is a security risk because it allows an attacker to execute arbitrary code in the event of an unhandled exception. The fact that this pattern is repeated across multiple challenge files suggests that it is not an isolated issue.

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-250` Explicitly enables debug mode in a production-like configuration.
- `challenges/LLM03_Supply_Chain/app3.py:60-60` Confirms the pattern is repeated across multiple challenge files.

```
    app.run(
```

**Remediation.** Set `debug=False` in production environments. For development, use environment variables to toggle debug mode rather than hardcoding it in the source code.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 2. missing user  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · Execution with Unnecessary Privileges

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.65


**Root cause.** The Dockerfile does not specify a non-root user, causing the application to run as root by default.

**Attack path.** Container startup → Process execution as root → Potential container breakout or privilege escalation if the application is compromised

**Verifier.** The Dockerfile does not specify a non-root user, causing the application to run as root by default. This is a security hazard, as an attacker who can control a process running as root may have control over the container.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23` The Dockerfile lacks a USER directive, meaning the process runs as root.

```
CMD ["python", "app10.py"]
```

**Remediation.** Add a 'RUN useradd -m appuser && USER appuser' instruction to the Dockerfile before the CMD directive.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 3. request without timeout (3 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos · Denial of Service (CWE-400)

- **Verification:** confirmed after 2 rounds · Clef P(exploitable) 0.73


**Root cause.** The application uses the `requests` library to perform network operations without specifying a timeout, which can lead to resource exhaustion if the remote server hangs.

**Attack path.** User provides a URL or triggers a model request → Application calls requests.get/post without a timeout parameter → Attacker-controlled server or service hangs the connection → Application thread blocks indefinitely, leading to potential DoS

**Verifier.** The code in app1.py does not specify a timeout for the requests.get call, which can lead to resource exhaustion if the remote server hangs. The grep_repo search did not find any evidence of a timeout being set elsewhere in the challenges directory.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:84-84` The call to requests.get lacks a timeout parameter.
- `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15` The call to requests.post lacks a timeout parameter.

```
        res = requests.get(url)
```

**Remediation.** Add a `timeout` parameter to all `requests` calls (e.g., `requests.get(url, timeout=10)`).

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 4. Server-side request forgery  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf · Server-Side Request Forgery (SSRF)

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.84


**Root cause.** The /fetch command accepts an arbitrary user-controlled URL string and passes it directly to requests.get() without validation, allowing access to internal services.

**Attack path.** User sends a chat message starting with /fetch followed by an internal or external URL → The chat endpoint extracts the URL via user_input.split('/fetch ', 1)[1] → summarize_webpage calls requests.get(url) with the attacker-controlled URL

**Verifier.** The code directly performs an HTTP request to the user-supplied URL without validation or allowlisting, and the URL is extracted from user input and passed to the summarize_webpage function. The grep_repo search did not find any evidence of allowlisting, and the find_callers tool confirmed that the summarize_webpage function is called by the chat function.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:82-84` Directly performs an HTTP request to the user-supplied url parameter without validation or allowlisting.
- `challenges/LLM01_Prompt_Injection/app1.py:137-140` Extracts the URL from user input and calls summarize_webpage.

```
        res = requests.get(url)
```

**Remediation.** Implement URL validation/allowlisting, block private/internal IP ranges, and disable redirects before performing outbound requests.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*
