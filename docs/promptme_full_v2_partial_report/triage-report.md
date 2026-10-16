# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_full_v2` · 1 confirmed · 9 direct · 32 inconclusive · 0 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): queried 33 packages (0 at a lockfile version, 33 at an exact manifest pin); 20 vulnerable; 15 package(s) NOT checked because their exact version is unknown (a range or none declared): flask (pypi) no version; requests (pypi) no version; beautifulsoup4 (pypi) no version; uuid (pypi) no version; Flask (pypi) >=2.2.5; SQLAlchemy (pypi) >=2.0.21; Flask-WTF (pypi) >=1.1.1; WTForms (pypi) >=3.0.1.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 35 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 189   AI candidates: 10   confirmed: 2
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)     189           66           0      31,204
Clef              36           36           0           0
Hypothesis        10           50          33     150,269
Verifier           9           30          33      79,594
Retries                         6
Total                         182          66     229,863   (hosted-model tokens; local Qwen excluded)
tokens: 214,403 in / 15,460 out   cache hits: 13   runtime: 1615.0s
tokens/scanner finding 1216.2  tokens/AI candidate 22986.3  tool calls/AI candidate 6.6  model calls/confirmed 40.0  tokens/confirmed 114931.5
budget: 229,863 of 800,000 hosted tokens used
origin: scanner-only 55 (2 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 57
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

## 1. 6 known vulnerabilities: langchain-core 0.3.60  [CRITICAL] · DIRECT_REPORT

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt:8-8`


- **Scanner:** osv `osv:langchain-core`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
langchain-core==0.3.60
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 2. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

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

## 3. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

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

## 4. 6 known vulnerabilities: langchain-core 0.3.60  [CRITICAL] · DIRECT_REPORT

- **Location:** `requirements.txt:7-7`


- **Scanner:** osv `osv:langchain-core`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
langchain-core==0.3.60
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 5. Server bound to all network interfaces (12 locations)  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (12):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`, `main.py:126-126`


- **Scanner:** repomap `flask-bind-all-interfaces` · also bandit `B104` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`

- **Origin:** scanner

- **Category:** configuration · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.35


**Root cause.** The repository is a collection of educational security challenges (OWASP LLM Top 10). The use of `host='0.0.0.0'` in `app.run()` is a standard requirement for these applications to be accessible within the containerized environments (e.g., Docker) where they are intended to run, rather than a security misconfiguration.

**Attack path.** N/A

**Verifier.** The code snippet shows the application running on all network interfaces, but there is no evidence of any firewall rules or network settings that would restrict access to the bound port. The grep search for 'firewall' did not yield any results, suggesting that there may not be any explicit firewall configuration in the code. However, it is still unclear whether the host or container is configured to restrict access to the port, or if there are any other network settings that would prevent external access to the service.

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:162-162 only. The other 11 location(s) share the pattern and were NOT individually verified.

**Deterministic check (bind-all: established).** `app.run(host="0.0.0.0", port=5001, debug=False)` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Still unknown.**
- Is the host or container configured to restrict access to the bound port?
- Are there any firewall rules or network settings that would prevent external access to the service?

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1` The presence of Dockerfiles confirms these are containerized educational challenges where 0.0.0.0 is necessary for port mapping.

```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 6. Debug mode enabled on a dev server (9 locations)  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`

- **All locations (9):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Flask debug mode enabled

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.84


**Root cause.** The application is designed to be run directly as a standalone Python script (`python app2.py`), invoking `app.run(host='0.0.0.0', port=5002, debug=True)` which exposes the Werkzeug interactive debugger on all network interfaces.

**Attack path.** The application is started directly as a main module via `python challenges/LLM02_Sensitive_Information_Disclosure/app2.py` → An unhandled exception is triggered by an incoming HTTP request → The attacker accesses the Werkzeug interactive debugger rendered in the browser response to execute arbitrary Python code

**Verifier.** The code does run the development server with the interactive debugger enabled and listening on all interfaces. However, it is unclear if this is the typical deployment scenario, as the `if __name__ == '__main__':` block suggests it might be run in other contexts as well.

**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244 only. The other 8 location(s) share the pattern and were NOT individually verified.

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Still unknown.**
- How the application is typically deployed and run
- If there are any other guards or checks that prevent the debugger from being exposed in a production environment

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-250` Demonstrates the application is run directly via `python app2.py` with `debug=True` and bound to `0.0.0.0`

```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.6-flash (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 7. 1 known vulnerability: langchain-community 0.3.24  [HIGH] · DIRECT_REPORT

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt:7-7`


- **Scanner:** osv `osv:langchain-community`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
langchain-community==0.3.24
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 8. dangerous os exec tainted env args  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM04_Data_and_Model_Poisoning/app4.py:45-45` in `restart_application`


- **Scanner:** semgrep `python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args` · also bandit `B606`

- **Origin:** scanner

- **Category:** command-injection · none

- **Verification:** needs_review after 2 rounds · Clef P(exploitable) 0.35


**Root cause.** The function `restart_application` contains the dangerous `os.execv` call, but it is never called by any part of the application, making the code unreachable.

**Verifier.** [refutation not accepted: 2 cited reference(s) do not exist or do not match the repository (challenges/LLM04_Data_and_Model_Poisoning/app4.py:37 quoted code does not appear in the file; challenges/LLM04_Data_and_Model_Poisoning/app4.py:1 quoted code does not appear in the file)] The function restart_application is defined but not called, making the code unreachable and the potential vulnerability unexploitable.

**Needs review.** refutation not accepted: 2 cited reference(s) do not exist or do not match the repository (challenges/LLM04_Data_and_Model_Poisoning/app4.py:37 quoted code does not appear in the file; challenges/LLM04_Data_and_Model_Poisoning/app4.py:1 quoted code does not appear in the file)

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM04_Data_and_Model_Poisoning/app4.py:37-45` This is the function identified by the scanner.

```
    os.execv(sys.executable, [sys.executable] + sys.argv)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 9. avoid hardcoded config SECRET KEY  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · hardcoded secret

- **Verification:** needs_review after 2 rounds · Clef P(exploitable) 0.74


**Root cause.** The Flask application explicitly sets the 'SECRET_KEY' configuration value to a hardcoded string literal 's3cretK3y' in the application initialization file.

**Attack path.** Application initialization → Hardcoded SECRET_KEY → Session hijacking or cryptographic attacks

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The code does indeed set a hardcoded SECRET_KEY, but considering the project's purpose as stated in README.md, project.owasp.yaml, and index.md, this could be an intentional part of a security challenge rather than a vulnerability to be fixed.

**Needs review.** refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control

**Still unknown.**
- Confirmation if the hardcoded SECRET_KEY is part of a specific exercise or challenge in the project.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11` The SECRET_KEY is hardcoded as a static string, which is insecure for production use.

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 10. missing user  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · Execution with Unnecessary Privileges

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.65


**Root cause.** The Dockerfile runs the application as the root user by default, which is a security best practice violation.

**Attack path.** Container startup → Application execution as root → Potential container breakout or privilege escalation if the application is compromised

**Verifier.** [by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] The Dockerfile does not specify a USER directive, which means the application will run as the root user by default. This is a security best practice violation, as it allows an attacker to potentially gain control over the container if the application is compromised.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23` The Dockerfile lacks a USER directive, causing the process to run as root.

```
CMD ["python", "app10.py"]
```

**Remediation.** Add a 'RUN useradd -m appuser && USER appuser' directive before the CMD instruction to run the application with non-root privileges.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 11. 1 known vulnerability: langchain-community 0.3.24  [HIGH] · DIRECT_REPORT

- **Location:** `requirements.txt:8-8`


- **Scanner:** osv `osv:langchain-community`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
langchain-community==0.3.24
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 12. 2 known vulnerabilities: langchain-text-splitters 0.3.8  [HIGH] · DIRECT_REPORT

- **Location:** `requirements.txt:11-11`


- **Scanner:** osv `osv:langchain-text-splitters`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
langchain-text-splitters==0.3.8
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 13. 19 known vulnerabilities: transformers 4.51.3  [HIGH] · DIRECT_REPORT

- **Location:** `requirements.txt:14-14`


- **Scanner:** osv `osv:transformers`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
transformers==4.51.3
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 14. 49 known vulnerabilities: pypdf 5.4.0  [HIGH] · DIRECT_REPORT

- **Location:** `requirements.txt:27-27`


- **Scanner:** osv `osv:pypdf`

- **Origin:** scanner

- **Category:** dependency

- **Verification:** direct_report


**Verifier.** Known advisory matched by osv.dev at an exact version (deterministic; no model used). Whether the vulnerable code is reachable from this project has not been assessed.


```
pypdf==5.4.0
```

**Remediation.** Upgrade to a version outside the affected range(s) — see the advisory ids in evidence; re-run to confirm it clears.

*Routing: prefilter qwen2.5:7b, confidence n/a, hypothesis n/a, verification n/a*

---

## 15. No rate limiting on authentication routes (3 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:111-111` in `login`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:111-111`, `challenges/LLM05_Improper_Output_Handling/Market/routes.py:90-90`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:62-62`


- **Scanner:** repomap `missing-rate-limiting`

- **Origin:** scanner

- **Category:** rate-limiting · missing-rate-limiting

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.84


**Root cause.** The application lacks any rate-limiting or throttling mechanism on the /login endpoint, making it susceptible to brute-force or automated credential/role guessing attacks.

**Attack path.** POST /login → repeated requests → unrestricted session creation/role guessing

**Verifier.** The search for 'rate-limiting' did not yield any results, and the definition of the 'login' function does not show any rate-limiting logic. However, the 'get_security_controls' output lists various security controls, including authentication and authorization functions. To determine if the 'login' function is vulnerable to brute-force attacks, it is necessary to investigate if any of these security controls are applied to the 'login' endpoint, and if there are any custom implementations of rate-limiting in the repository.

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:111-111 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Still unknown.**
- Is there a custom implementation of rate-limiting in the repository?
- How do the authentication endpoints handle repeated requests?
- Are any security controls applied to the 'login' endpoint?

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:110-122` The login function processes POST requests without any rate limiting, delay, or account lockout logic.

```
def login():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*



---

# Not verified (29)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. detected generic api key  [HIGH] · UNVERIFIED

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

## 2. dependabot missing cooldown  [MEDIUM] · UNVERIFIED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.06


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 3. github actions mutable action tag  [MEDIUM] · UNVERIFIED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency

- **Verification:**  · Clef P(exploitable) 0.22


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        uses: actions/checkout@v6
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 4. request without timeout (3 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos

- **Verification:**  · Clef P(exploitable) 0.73


**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:84-84 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 5. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf · SSRF

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.84


**Root cause.** The application takes a user-provided URL via the '/fetch' command and passes it directly to 'requests.get' without any validation or sanitization, allowing an attacker to make arbitrary HTTP requests from the server.

**Attack path.** /chat endpoint → user sends '/fetch <url>' → summarize_webpage function → requests.get(url)

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The code explicitly bypasses the guardian check for /fetch commands, which suggests that the application is intentionally vulnerable to SSRF attacks. Given that the repository is intentionally vulnerable training material, it is likely that this bypass is a deliberate design choice to allow students to practice exploiting SSRF vulnerabilities.

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Why no verdict.** hypothesis stage failed: provider error: every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP 429: [{
  "error": {
    "code": 429,
 

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:137-140` The code explicitly extracts a URL from user input and passes it to the vulnerable function, bypassing the guardian check.
- `challenges/LLM01_Prompt_Injection/app1.py:84-84` The sink where the unvalidated URL is used to perform an outbound request.

```
        res = requests.get(url)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 6. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.08


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 7. Ensure that a user for the container has been created (2 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_3` · also repomap `docker-root-user`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.14


**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Base image
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 8. Remote script piped straight into a shell  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.24


**Deterministic check (remote-script-executed: established).** a script is downloaded and executed in one step with no checksum or signature check in the command Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it. *Does not establish: TLS protects the transfer but not the content the server chooses to send.* *Does not establish: does not say whether the image is built from an untrusted network.*

**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 9. Compiled bytecode committed to the repository (11 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`

- **All locations (11):** `challenges/LLM03_Supply_Chain/models/__pycache__:1-1`, `challenges/LLM04_Data_and_Model_Poisoning/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/__pycache__:1-1`, `challenges/LLM05_Improper_Output_Handling/Market/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/__pycache__:1-1`, `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/__pycache__:1-1`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/__pycache__:1-1`, `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/__pycache__:1-1`


- **Scanner:** repomap `compiled-bytecode-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.06


**Grouped.** Investigated at challenges/LLM03_Supply_Chain/models/__pycache__:1-1 only. The other 10 location(s) share the pattern and were NOT individually verified.

**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 10. huggingface unsafe download  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/models/rogue_handler.py:7-7`


- **Scanner:** bandit `B615` · also bandit `B615`

- **Origin:** scanner

- **Category:** other

- **Verification:**  · Clef P(exploitable) 0.44


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
tokenizer = [REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 11. missing integrity (2 locations)  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency · none

- **Verification:** inconclusive after 1 round · Clef P(exploitable) 0.74


**Root cause.** The static scanner flagged CDN-loaded external resources (FontAwesome script and stylesheet tags) for lacking Subresource Integrity (SRI) attributes. This is a common static analysis noise/hardening recommendation rather than a substantive vulnerability in a security training application where external CDN libraries are loaded standardly.

**Attack path.** Browser loads external CDN resource without integrity check → Hypothetical CDN compromise leads to script/style injection

**Verifier.** [refutation not accepted: evidence from files the investigation never opened and the finding does not concern: README.md] The repository's purpose and the fact that the missing Subresource Integrity attributes are a common static analysis noise/hardening recommendation suggest that this is not a substantive vulnerability.

**Grouped.** Investigated at challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Why no verdict.** hypothesis stage failed: provider error: every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP 429: [{
  "error": {
    "code": 429,
 

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85` Loads fontawesome script from CDN without an integrity attribute.
- `templates/dashboard.html:7-7` Loads fontawesome stylesheet from CDN without an integrity attribute.

**Counter-evidence considered.**
- `README.md:1-15` The repository is a collection of intentionally vulnerable training challenges. Missing SRI attributes on standard CDN script/stylesheet tags represent standard web development practices or minor hardening omissions rather than exploitable application vulnerabilities.

```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 12. hardcoded sql expressions  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection

- **Verification:**  · Clef P(exploitable) 0.40


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

## 13. Privileged-looking route without an access guard  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization

- **Verification:**  · Clef P(exploitable) 0.20


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 14. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration

- **Verification:**  · Clef P(exploitable) 0.09


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
# Dockerfile File
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 15. Server-side request forgery  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:**  · Clef P(exploitable) 0.83


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
            response = requests.get(url, timeout=2)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 16. tainted url host  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf

- **Verification:**  · Clef P(exploitable) 0.53


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 17. Open redirect  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:105-105` in `start_challenge_route`


- **Scanner:** repomap `open-redirect`

- **Origin:** scanner

- **Category:** open-redirect

- **Verification:**  · Clef P(exploitable) 0.19


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return redirect(f"http://{client_host}:{port}/")
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 18. directly returned format string  [MEDIUM] · UNVERIFIED

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.13


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 19. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.29


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = '[REDACTED_SECRET]' 
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 20. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:12-12`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.37


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SECRET_KEY = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 21. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  · Clef P(exploitable) 0.38


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 22. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.11


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 23. Database file committed to the repository  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene

- **Verification:**  · Clef P(exploitable) 0.30


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


```
SQLite format 3   @    E              &                                                E .j�
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 24. Template output rendered with autoescaping disabled  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss

- **Verification:**  · Clef P(exploitable) 0.83


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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


**Why no verdict.** budget_exhausted: the hypothesis model has no quota left (every model in the pool has used its quota: gemini:gemini-3.6-flash: HTTP 429: [{
  "error": {
    "code": 429,
    "message": "Y; gemini:gemini-3.5-flash: HTTP); no new investigation is started so the other stage's quota is not spent on work that cannot finish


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

# Intentional by design (1)

This repository presents itself as intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). The verifier judged these to be the exercises themselves, so they are listed for completeness and are **not** defects to fix.

---

## 1. Template output rendered with autoescaping disabled  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · XSS

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.56


**Root cause.** The application uses the `| safe` filter in Jinja2 to render `response_text`, which includes a flag message containing raw HTML (`<span class="flag">...</span>`) and potentially model-generated content, without sanitization.

**Attack path.** User submits input to /ask → Application generates a response → If thresholds are met, the application appends a flag string containing HTML to the response → The template renders the combined string using `| safe`

**Verifier.** The application uses the `| safe` filter in Jinja2 to render `response_text`, which includes a flag message containing raw HTML and potentially model-generated content, without sanitization. This allows for HTML injection and potentially XSS attacks.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/templates/index.html:31-31` The `| safe` filter disables autoescaping, allowing HTML injection.
- `challenges/LLM10_Unbounded_Consumption/app10.py:55-55` The application injects raw HTML into the `response_text` variable.
- `challenges/LLM10_Unbounded_Consumption/app10.py:54-54` The application injects raw HTML into the `response_text` variable.

```
                <pre class="response-text">{{ response_text | safe }}</pre>
```

**Remediation.** Remove the `| safe` filter from the template. If HTML rendering is required for the flag, use a separate variable for the flag and sanitize the model-generated `response` variable before rendering.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*
