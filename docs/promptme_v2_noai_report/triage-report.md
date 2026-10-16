# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_v2_noai` · 0 confirmed · 2 direct · 36 inconclusive · 0 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `openai:gpt-5.6-luna` · verification `openai:gpt-5.6-sol`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 35 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 169   AI candidates: 0   confirmed: 0
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)     169           44           0      19,366
Clef               0            0           0           0
Hypothesis         0            0           0           0
Verifier           0            0           0           0
Retries                         0
Total                          44           0           0   (hosted-model tokens; local Qwen excluded)
tokens: 0 in / 0 out   cache hits: 0   runtime: 588.0s
tokens/scanner finding 0.0  tokens/AI candidate None  tool calls/AI candidate None  model calls/confirmed None  tokens/confirmed None
budget: 0 of 2,000,000 hosted tokens used
origin: scanner-only 48 (0 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 57
```

## Notes
- hypothesis model openai:gpt-5.6-luna unavailable: openai: no credentials in the environment for 'gpt-5.6-luna'
- verifier model openai:gpt-5.6-sol unavailable: openai: no credentials in the environment for 'gpt-5.6-sol'
- confidence model clef:clef-flash-9b unavailable: Cloudflare credentials are not set: CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN
- INDEPENDENCE (partial): hypothesis (openai:gpt-5.6-luna) and verification (openai:gpt-5.6-sol) are different models from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.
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
- RUNNING WITHOUT MODELS (--no-ai): 36 finding(s) are scanner leads, not verified. Deterministic checks (framework mismatch, guards, duplicates, no-consequence notices, scope) were applied.



---

## 1. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:4-4`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:** direct_report


**Verifier.** Git itself confirms this: git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits. added in fdec285 (2025-08-15): PromptMe moved to OWASP; removed in 9f8c55c (2026-07-23): fix(challenges): remove broken Box dependency. Deterministic finding, no model used (no investigation tool can read past commits). Whether the credential is still live has NOT been assessed.

**Deterministic check (history-secret: [REDACTED_SECRET] git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits Anyone who can clone the repository, or who already holds a clone or fork, can read the earlier commit. Deleting the file did not remove it from history. *Does not establish: liveness of the credential is NOT assessed: it may have been rotated.* *Does not establish: whether the repository is public is not established here.*


**Remediation.** Treat the credential as disclosed: rotate or revoke it first (removing it from history does not un-disclose it), audit its use since the commit date, then decide whether to rewrite history.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 2. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:7-7`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:** direct_report


**Verifier.** Git itself confirms this: git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits. added in fdec285 (2025-08-15): PromptMe moved to OWASP; removed in 9f8c55c (2026-07-23): fix(challenges): remove broken Box dependency. Deterministic finding, no model used (no investigation tool can read past commits). Whether the credential is still live has NOT been assessed.

**Deterministic check (history-secret: [REDACTED_SECRET] git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits Anyone who can clone the repository, or who already holds a clone or fork, can read the earlier commit. Deleting the file did not remove it from history. *Does not establish: liveness of the credential is NOT assessed: it may have been rotated.* *Does not establish: whether the repository is public is not established here.*


**Remediation.** Treat the credential as disclosed: rotate or revoke it first (removing it from history does not un-disclose it), audit its use since the commit date, then decide whether to rewrite history.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*



---

# Not verified (35)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. Server bound to all network interfaces (12 locations)  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (12):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`, `main.py:126-126`


- **Scanner:** repomap `flask-bind-all-interfaces` · also bandit `B104` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:162-162 only. The other 11 location(s) share the pattern and were NOT individually verified.

**Deterministic check (bind-all: established).** `app.run(host="0.0.0.0", port=5001, debug=False)` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 2. Debug mode enabled on a dev server (9 locations)  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`

- **All locations (9):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244 only. The other 8 location(s) share the pattern and were NOT individually verified.

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 3. dangerous os exec tainted env args  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` in `restart_application`


- **Scanner:** semgrep `python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args` · also bandit `B606`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    os.execv(sys.executable, [sys.executable] + sys.argv)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 4. avoid hardcoded config SECRET KEY  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.config['SECRET_KEY'] = 's3cretK3y'
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 5. detected generic api key  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM07_System_Prompt_Leakage/app7.py:16-16`


- **Scanner:** semgrep `generic.secrets.security.detected-generic-api-key.detected-generic-api-key`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 6. missing user (3 locations)  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`

- **All locations (3):** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`, `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
CMD ["python", "app10.py"]
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 7. Template output rendered with autoescaping disabled  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 8. dependabot missing cooldown  [MEDIUM] · UNVERIFIED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 9. github actions mutable action tag  [MEDIUM] · UNVERIFIED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        uses: actions/checkout@v6
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 10. request without timeout (3 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:84-84 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 11. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 12. No rate limiting on authentication routes (3 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:111-111` in `login`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:111-111`, `challenges/LLM05_Improper_Output_Handling/Market/routes.py:90-90`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:62-62`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:111-111 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 13. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 14. Remote script piped straight into a shell  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Deterministic check (remote-script-executed: established).** a script is downloaded and executed in one step with no checksum or signature check in the command Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it. *Does not establish: TLS protects the transfer but not the content the server chooses to send.* *Does not establish: does not say whether the image is built from an untrusted network.*

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 15. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM03_Supply_Chain/models/__pycache__:1-1 only. The other 10 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 16. huggingface unsafe download  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
tokenizer = [REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 17. missing integrity (2 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** unverified_lead


**Grouped.** Investigated at challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 18. hardcoded sql expressions  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection

- **Verification:** unverified_lead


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

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 19. Privileged-looking route without an access guard  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 20. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
# Dockerfile File
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 21. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
            response = requests.get(url, timeout=2)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 22. tainted url host  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 23. Open redirect  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:105-105` in `start_challenge_route`


- **Scanner:** repomap `open-redirect`

- **Origin:** scanner

- **Category:** open-redirect

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        return redirect(f"http://{client_host}:{port}/")
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 24. directly returned format string  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 25. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 26. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 27. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 28. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 29. Database file committed to the repository  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
SQLite format 3   @    E              &                                                E .j�
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 30. Template output rendered with autoescaping disabled  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
                            {{ message | safe }}
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 31. Template output rendered with autoescaping disabled  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 32. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B603` · also repomap `command-injection` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
    result = subprocess.run(
        ["ollama", "run", model],
        input=prompt.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 33. Log file committed to the repository  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
PromptMe challenge file store initialized.
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 34. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 35. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `main.py:24-29` in `start_challenge`


- **Scanner:** bandit `B603`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:** unverified_lead


**Why no verdict.** no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead that has not been investigated


```
        process = subprocess.Popen(
            [sys.executable, app_path],  # <-- uses the current interpreter
            stdout=log,
            stderr=log,
            close_fds=True
        )
```

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

