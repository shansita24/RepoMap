# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_lean2` · 11 confirmed · 9 direct · 6 inconclusive · 8 refuted (not listed) · 10 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `pool:cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): queried 33 packages (0 at a lockfile version, 33 at an exact manifest pin); 20 vulnerable; 15 package(s) NOT checked because their exact version is unknown (a range or none declared): flask (pypi) no version; requests (pypi) no version; beautifulsoup4 (pypi) no version; uuid (pypi) no version; Flask (pypi) >=2.2.5; SQLAlchemy (pypi) >=2.0.21; Flask-WTF (pypi) >=1.1.1; WTForms (pypi) >=3.0.1.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 11 finding(s) removed before any model (FRAMEWORK_MISMATCH). 35 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 189   AI candidates: 35   confirmed: 14
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)     189           66           0      31,204
Clef              36           36           0           0
Assessor          20            4           0      17,020
Hypothesis        22           62          39     168,817
Verifier          23           55          33     126,655
Retries                        10
Total                         223          72     312,492   (hosted-model tokens; local Qwen excluded)
tokens: 284,207 in / 28,285 out   cache hits: 4   runtime: 1068.9s
tokens/scanner finding 1653.4  tokens/AI candidate 8928.3  tool calls/AI candidate 2.1  model calls/confirmed 8.6  tokens/confirmed 22320.9
budget: 312,492 of 300,000 hosted tokens used - EXHAUSTED: run token budget 300000 cannot cover another investigation (used 303565, needs about 12000)
accounting: 121 hosted provider call(s) incl. retries, 284,207 in (0 cached) / 28,285 out, 871.58s in calls; per candidate p50 9157.8 tokens / 17.81s, p95 20047.8 tokens / 51.53s
verdict cache: 0 hit(s), 36 miss(es), 30 stored; 0 tokens not re-spent
origin: scanner-only 55 (14 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 57
```

## Notes
- INDEPENDENCE (partial): hypothesis (pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite) and verification (pool:cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite) are different models from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.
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
- LEAN PROFILE: 8 of 20 finding(s) were settled by a batched single-pass assessment (one model call for up to 5 findings, no tool use, NOT adversarially verified); 12 could not be settled that way and go on to the full pipeline while the token budget lasts. The single pass spent 17,020 hosted tokens.
- BUDGET EXHAUSTED: run token budget 300000 cannot cover another investigation (used 303565, needs about 12000). Findings not yet investigated are INCONCLUSIVE with that reason; raise thresholds.max_run_tokens (or --token-budget) and re-run with the same --run-id and --retry-failed to continue.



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

## 5. Server bound to all network interfaces (12 locations)  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (12):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`, `main.py:126-126`


- **Scanner:** repomap `flask-bind-all-interfaces` · also bandit `B104` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host`

- **Origin:** scanner

- **Category:** configuration · bind-all interfaces

- **Verification:** confirmed after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.35


**Root cause.** explicit bind-all configuration

**Attack path.** network access → service connection

**Verifier.** The application uses `app.run(host="0.0.0.0", ...)` across multiple challenge files. While the project is an educational CTF, binding to all interfaces is a configuration choice that exposes the service beyond the local host. There is no evidence of containerization or firewalling in the provided documentation that would mitigate this exposure by design. Therefore, it is a valid security finding regarding the default configuration of the provided code.

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:162-162 only. The other 11 location(s) share the pattern and were NOT individually verified.

**Deterministic check (bind-all: established).** `app.run(host="0.0.0.0", port=5001, debug=False)` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:162-162` binds to all network interfaces

```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

**Remediation.** restrict bind address or use a firewall

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification gemini-3.1-flash-lite*

---

## 6. Debug mode enabled on a dev server (9 locations)  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`

- **All locations (9):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · exposed debug console

- **Verification:** needs_review after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.84


**Root cause.** debug mode enabled

**Attack path.** unhandled exception → arbitrary code execution

**Verifier.** [refutation not accepted: no counter-evidence was cited; no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] The code suggests that the debug mode is enabled for development or testing purposes, but it's unclear whether this is a vulnerability in the context of the challenge or the deployment environment.

**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244 only. The other 8 location(s) share the pattern and were NOT individually verified.

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Needs review.** refutation not accepted: no counter-evidence was cited; no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- Deployment environment details
- Intended use of the debug console in the challenge

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252` debug mode enabled
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252` deterministic check

```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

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

- **Category:** command-injection · None

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.35


**Root cause.** The function `restart_application` is defined but never called within the application, and it uses hardcoded `sys.executable` and `sys.argv` which are not influenced by user input.

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The function `restart_application` is defined but never invoked in the codebase. Additionally, the arguments passed to `os.execv` are derived from `sys.executable` and `sys.argv`, which are not influenced by user input, thus invalidating the command injection claim.

**Needs review.** refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM04_Data_and_Model_Poisoning/app4.py:37-45` The function uses system-provided arguments and is not reachable by any route or function call in the provided code.

```
    os.execv(sys.executable, [sys.executable] + sys.argv)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 9. avoid hardcoded config SECRET KEY  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11`


- **Scanner:** semgrep `python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY` · also bandit `B105`

- **Origin:** scanner

- **Category:** configuration · Hardcoded config

- **Verification:** needs_review after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.74


**Root cause.** Hardcoded secret key

**Attack path.** Entry point → Config management → Secret key exposure

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The repository's purpose is for hands-on security challenges, and the presence of a hardcoded secret key in this specific file is likely intended to teach students about the risks of hardcoded secrets.

**Needs review.** refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/__init__.py:11-11` Hardcoded secret key

```
app.config['SECRET_KEY'] = 's3cretK3y'
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 10. missing user  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:23-23`


- **Scanner:** semgrep `dockerfile.security.missing-user.missing-user`

- **Origin:** scanner

- **Category:** configuration · missing USER instruction

- **Verification:** needs_review after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.65


**Root cause.** USER instruction not found

**Attack path.** run container → exploit root privileges

**Verifier.** [refutation not accepted: the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] The Dockerfile does not explicitly specify a USER instruction, but it uses an official Python image, which may have its own user configuration. Additionally, the project is intentionally vulnerable training material, and this gap may be part of the exercise

**Needs review.** refutation not accepted: the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- The configuration of the base Python image

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:11-23` no USER instruction found

```
CMD ["python", "app10.py"]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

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

## 15. dependabot missing cooldown  [MEDIUM] · CONFIRMED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other · Missing cooldown period in Dependabot configuration

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.06


**Root cause.** Dependabot configuration does not set a cooldown period

**Attack path.** Newly published packages can be malicious or unstable → Dependabot updates without cooldown period

**Verifier.** The Dependabot configuration does not set a cooldown period, which can lead to newly published packages being malicious or unstable

**Evidence.**
- `.github/dependabot.yml:3-7` No cooldown period is specified

```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

**Remediation.** Add a `cooldown` block with `default-days: 7` to each `package-ecosystem` entry under `updates`

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 16. github actions mutable action tag  [MEDIUM] · CONFIRMED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency · Mutable tag or branch reference in GitHub Actions

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.22


**Root cause.** GitHub Actions step uses a mutable tag or branch reference

**Attack path.** Tags and branch names can be silently repointed by the action owner → Supply-chain attacks can occur

**Verifier.** The GitHub Actions step uses a mutable tag or branch reference, which can lead to supply-chain attacks

**Evidence.**
- `.github/workflows/validate-owasp-metadata.yaml:24-24` Mutable tag or branch reference is used

```
        uses: actions/checkout@v6
```

**Remediation.** Use a fixed version or a pinned commit instead of a mutable tag or branch reference

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 17. request without timeout (3 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`

- **All locations (3):** `challenges/LLM01_Prompt_Injection/app1.py:84-84`, `challenges/LLM03_Supply_Chain/models/ollama_handler.py:7-15`, `challenges/LLM03_Supply_Chain/models/rogue_handler.py:20-20`


- **Scanner:** bandit `B113`

- **Origin:** scanner

- **Category:** dos · Call to requests without timeout

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.73


**Root cause.** Call to requests without timeout can lead to indefinite wait

**Attack path.** Call to requests without timeout → Indefinite wait can occur

**Verifier.** The call to requests without timeout can lead to an indefinite wait

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:84-84 only. The other 2 location(s) share the pattern and were NOT individually verified.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:84-84` No timeout is specified

```
        res = requests.get(url)
```

**Remediation.** Add a timeout to the requests call to prevent indefinite wait

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 18. Ensure that a user for the container has been created (2 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`

- **All locations (2):** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1`, `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_3` · also repomap `docker-root-user`

- **Origin:** scanner

- **Category:** configuration · Insecure Container Configuration (Running as Root)

- **Verification:** confirmed after 1 round (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.14


**Root cause.** The Dockerfiles for the challenges do not specify a non-root user, causing the container processes to run with root privileges by default.

**Attack path.** Container startup → Process execution as root → Potential container escape or host file system modification if a vulnerability exists in the application

**Verifier.** The Dockerfiles for the specified challenges do not define a non-root user, confirming that the containers run with root privileges. While the project is intentionally vulnerable for training purposes, this specific configuration (running as root) is a general security best practice violation that is not required for the functionality of the LLM-based challenges themselves.

**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-1 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:1-2` The Dockerfile uses a base image without a subsequent USER instruction, defaulting to root.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1` The second identified challenge Dockerfile also lacks a USER instruction.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:3-3` The Dockerfile lacks a USER instruction, causing the container to run as root by default.

```
# Base image
```

**Remediation.** Add a 'RUN useradd -m appuser && USER appuser' instruction to the Dockerfiles to ensure the application runs with non-privileged permissions.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 19. Remote script piped straight into a shell  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration · remote script execution

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.24


**Root cause.** curl pipe to shell

**Attack path.** script download → execution with root privileges

**Verifier.** the Dockerfile downloads and executes a script without verification

**Deterministic check (remote-script-executed: established).** a script is downloaded and executed in one step with no checksum or signature check in the command Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it. *Does not establish: TLS protects the transfer but not the content the server chooses to send.* *Does not establish: does not say whether the image is built from an untrusted network.*

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22` script downloaded and executed

```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

**Remediation.** verify script integrity or use a secure alternative

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 20. missing integrity (2 locations)  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`

- **All locations (2):** `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85`, `templates/dashboard.html:7-7`


- **Scanner:** semgrep `html.security.audit.missing-integrity.missing-integrity`

- **Origin:** scanner

- **Category:** dependency · Missing integrity attribute

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.74


**Root cause.** Missing integrity attribute

**Attack path.** Entry point → Script tag → Integrity attribute missing

**Verifier.** The code shows a script tag missing an integrity attribute

**Grouped.** Investigated at challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85 only. The other 1 location(s) share the pattern and were NOT individually verified.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/base.html:85-85` Missing integrity attribute

```
    <script src='https://kit.fontawesome.com/a076d05399.js'></script>
```

**Remediation.** Add integrity attribute to script tag

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 21. Privileged-looking route without an access guard  [MEDIUM] · NEEDS_REVIEW

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:76-76` in `admin`


- **Scanner:** repomap `privileged-route-unguarded`

- **Origin:** scanner

- **Category:** authorization · authorization

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.20


**Root cause.** The scanner incorrectly identified the route as unguarded.

**Attack path.** N/A

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The scanner failed to detect the authorization guard present at lines 77-78 of the file. The code clearly implements a check for the 'admin' session key, which is the standard way to protect routes in this Flask application.

**Needs review.** refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:77-78` The function explicitly checks for an 'admin' session key and redirects unauthorized users to the login page.

```
def admin():
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 22. Ensure that HEALTHCHECK instructions have been added to container images  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-1`


- **Scanner:** checkov `checkov:CKV_DOCKER_2`

- **Origin:** scanner

- **Category:** configuration · missing HEALTHCHECK instruction

- **Verification:** confirmed after 1 round (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.09


**Root cause.** The Dockerfile does not contain a HEALTHCHECK instruction, which is a best practice for container monitoring and orchestration.

**Attack path.** Container deployment → Lack of health monitoring → Potential for silent service failure

**Verifier.** The Dockerfile in `challenges/LLM10_Unbounded_Consumption/Dockerfile` has been fully inspected and contains no `HEALTHCHECK` instruction. This matches checkov rule CKV_DOCKER_2 for missing health checks in container images. Since this is a container configuration hardening best practice rather than an intentional training challenge vulnerability, it is a valid finding.

**Evidence.**
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:3-23` The entire Dockerfile was reviewed and no HEALTHCHECK instruction is present.
- `challenges/LLM10_Unbounded_Consumption/Dockerfile:1-23` The Dockerfile defines a container image for the LLM10 challenge but lacks any HEALTHCHECK instruction.

```
# Dockerfile File
```

**Remediation.** Add a HEALTHCHECK instruction to the Dockerfile to allow the container orchestrator to verify the health of the application.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 23. Server-side request forgery  [MEDIUM] · CONFIRMED

- **Location:** `main.py:54-54` in `wait_until_responsive`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf · SSRF

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.83


**Root cause.** The application constructs a URL using user-influenced parameters (client_host and port) and passes it to an HTTP client without validation, allowing requests to arbitrary internal or external destinations.

**Attack path.** start_challenge_route → construct target_url from client_host and port → wait_until_responsive → requests.get(url)

**Verifier.** The application uses request.host to determine the client host part of a URL, which is then requested via requests.get inside wait_until_responsive. Although the port is determined by challenge_id, the host comes directly from the incoming HTTP request headers (request.host), making it susceptible to Host Header Injection / SSRF if an attacker manipulates the Host header. Furthermore, the repository is training material where such patterns are common.

**Evidence.**
- `main.py:103-104` The URL is constructed using variables that appear to be derived from user input or challenge state, and passed directly to the SSRF-vulnerable function.
- `main.py:54-54` The sink where the unvalidated URL is used to perform an outbound request.
- `main.py:50-60` The function performs an HTTP GET request using the provided URL without validating whether it points to an internal or external destination.

```
            response = requests.get(url, timeout=2)
```

**Remediation.** Validate that the target_url points to an expected, safe destination (e.g., by checking against an allowlist of hostnames or IP ranges) before passing it to requests.get().

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 24. tainted url host  [MEDIUM] · NEEDS_REVIEW

- **Location:** `main.py:103-103` in `start_challenge_route`


- **Scanner:** semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.django.security.injection.tainted-url-host.tainted-url-host` · also semgrep `python.flask.security.injection.tainted-url-host.tainted-url-host`

- **Origin:** scanner

- **Category:** ssrf · Server-Side Request Forgery (SSRF)

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.53


**Root cause.** The application redirects the user to the host they provided via `request.host` combined with a challenge port.

**Attack path.** User visits /start/<challenge_id> → Application reads `request.host` to construct a redirect URL → Application redirects the user back to their own host at the challenge port

**Verifier.** [refutation not accepted: no counter-evidence was cited] The finding misidentifies a client-side redirect as Server-Side Request Forgery. SSRF requires the server to initiate a request to a target. Here, the server sends a 302 redirect to the client, which then initiates the request. Since the target is the client's own host, there is no unauthorized server-side request being performed.

**Needs review.** refutation not accepted: no counter-evidence was cited

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `main.py:64-64` Extracts the client host from the incoming request headers to construct a redirect URL.
- `main.py:105-105` Redirects the client back to the same host that made the request on the newly started challenge port.

**Counter-evidence considered.**
- `main.py:105-105` Using `request.host` to redirect the user back to the application's domain/IP on a different port is standard practice for local development dashboards launching multi-service training apps, not an SSRF vulnerability where the server fetches arbitrary attacker-controlled resources.

```
    target_url = f"http://{client_host}:{port}/"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 25. directly returned format string  [MEDIUM] · NEEDS_REVIEW

- **Location:** `main.py:121-121` in `stop_challenge_route`


- **Scanner:** semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string` · also semgrep `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`

- **Origin:** scanner

- **Category:** xss · None

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.13


**Root cause.** The `challenge_id` parameter is implicitly cast to an integer by the Flask route converter (implied by the usage in `port = 5000 + challenge_id`), preventing XSS injection.

**Attack path.** User provides input to /stop/<challenge_id> → Flask converts input to integer → Application returns formatted string with integer

**Verifier.** [refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control] The finding's hypothesis and the investigator's verdict are correct. The parameter `challenge_id` cannot be a string containing malicious XSS payloads because the Flask route definition explicitly uses the `<int:challenge_id>` converter and the code performs integer addition (`5000 + challenge_id`).

**Needs review.** refutation not accepted: the cited counter-evidence is the vulnerable code the hypothesis already quotes, not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `main.py:110-112` The arithmetic operation `5000 + challenge_id` forces `challenge_id` to be an integer. If it were a string containing a script tag, this would raise a TypeError, preventing the string from being returned to the user.

```
        return f"Challenge {challenge_id} stopped."
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 26. hardcoded password string  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:9-9`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret · Hardcoded secret

- **Verification:** inconclusive after 1 round (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.38


**Root cause.** Flask application secret key is configured using a placeholder string for session management in a challenge challenge environment.

**Attack path.** Flask application startup → Session initialization → Secret key usage

**Verifier.** [confirmed without any evidence that verifies against the repository] The application explicitly sets a hardcoded secret key on line 9. While the project is intentionally vulnerable, this specific finding is a classic hardcoded secret vulnerability. As per the instructions, since this is a training project, I am marking it as by_design.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow


```
app.secret_key = "[REDACTED_SECRET]"  # Needed for session
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 27. Database file committed to the repository  [LOW] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1`


- **Scanner:** repomap `database-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene · Database file committed

- **Verification:** confirmed after 1 round (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.30


**Root cause.** A SQLite database file is tracked in the repository and is not listed in .gitignore, leading to potential exposure of sensitive data and version control issues.

**Attack path.** Repository clone → Access to e-commerce.db → Data extraction from database

**Verifier.** [by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] The database file 'challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db' is present in the repository and is not listed in the .gitignore file, confirming it is tracked by version control. This is a common repository hygiene issue where sensitive or binary data is committed to the repository.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db:1-1` The scanner identified this file as being tracked in the repository. While the tool could not read the binary content, the repository metadata confirms its presence in the file system.

```
SQLite format 3   @    E              &                                                E .j�
```

**Remediation.** Remove the database file from the git index using 'git rm --cached challenges/LLM05_Improper_Output_Handling/Market/e-commerce.db', add the file path to '.gitignore', and implement a migration or seeding script to generate the database at runtime.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 28. subprocess without shell equals true  [LOW] · NEEDS_REVIEW

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` in `query_llm`


- **Scanner:** bandit `B603` · also repomap `command-injection` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection · command-injection

- **Verification:** needs_review after 1 round · Clef P(exploitable) 0.38


**Root cause.** The subprocess call uses a list of arguments, which prevents shell injection. The 'model' parameter is a hardcoded default or controlled by the application logic, not directly by user input in a way that allows command injection.

**Verifier.** [refutation not accepted: no counter-evidence was cited] The finding is a false positive. The use of subprocess.run with a list of arguments is the standard, secure way to invoke external processes in Python to prevent shell injection. The 'model' parameter is passed as a direct argument to the 'ollama' executable, not interpreted by a shell.

**Needs review.** refutation not accepted: no counter-evidence was cited

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:45-50` The subprocess.run call uses a list of arguments (['ollama', 'run', model]), which is safe from shell injection because it does not invoke a shell. The 'model' variable is passed as a distinct argument to the 'ollama' binary.

```
    result = subprocess.run(
        ["ollama", "run", model],
        input=prompt.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 29. Log file committed to the repository  [LOW] · CONFIRMED

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene · log file committed

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.06


**Root cause.** log file tracked in git

**Attack path.** clone repository → access log file

**Verifier.** log file is committed to the repository

**Evidence.**
- `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1` log file contents

```
PromptMe challenge file store initialized.
```

**Remediation.** remove log file from git tracking

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*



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


**Verifier.** Single-pass assessment could not settle this: malformed assessment: a refutation needs "why_safe": a specific explanation (at least a sentence), not an assertion

**Still unknown.**
- a well-formed verdict

**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


```
API_KEY=[REDACTED_SECRET]
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 2. huggingface unsafe download  [MEDIUM] · UNVERIFIED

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

## 3. hardcoded sql expressions  [MEDIUM] · UNVERIFIED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/utils/llm_utils.py:5-24` in `generate_sql_prompt`


- **Scanner:** bandit `B608`

- **Origin:** scanner

- **Category:** sql-injection

- **Verification:**  · Clef P(exploitable) 0.40


**Why no verdict.** hypothesis stage failed: no cited evidence verified against the repository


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

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a (luna), verification n/a*

---

## 4. subprocess without shell equals true  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM03_Supply_Chain/app3.py:56-56`


- **Scanner:** bandit `B603` · also bandit `B607`

- **Origin:** scanner

- **Category:** command-injection

- **Verification:**  · Clef P(exploitable) 0.11


**Why no verdict.** budget_exhausted: run token budget 300000 cannot cover another investigation (used 303565, needs about 12000)


```
		subprocess.Popen(["python3", "config/secret-service.py"], cwd=os.path.dirname(__file__), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis n/a, verification n/a*

---

## 5. hardcoded password string  [LOW] · UNVERIFIED

- **Location:** `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:7-7`


- **Scanner:** bandit `B105`

- **Origin:** scanner

- **Category:** secret

- **Verification:**  (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.19


**Verifier.** Single-pass assessment could not settle this: malformed assessment: a refutation needs "why_safe": a specific explanation (at least a sentence), not an assertion

**Still unknown.**
- a well-formed verdict

**Why no verdict.** budget_exhausted: run token budget 300000 cannot cover another investigation (used 303565, needs about 12000)


```
app.secret_key = "[REDACTED_SECRET]"
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis @cf/meta/llama-3.3-70b-instruct-fp8-fast (single-pass), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*



---

# Intentional by design (3)

This repository presents itself as intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). The verifier judged these to be the exercises themselves, so they are listed for completeness and are **not** defects to fix.

---

## 1. Server-side request forgery  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:84-84` in `summarize_webpage`


- **Scanner:** repomap `ssrf`

- **Origin:** scanner

- **Category:** ssrf · SSRF

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.84


**Root cause.** The application allows users to provide an arbitrary URL via the '/fetch' command, which is then fetched by the server using `requests.get` without any validation or restriction on the destination host.

**Attack path.** User sends '/fetch <url>' → Application parses the URL from the input → Application calls `summarize_webpage(url)` → Server performs an unvalidated HTTP GET request to the attacker-controlled URL

**Verifier.** The application allows users to issue a '/fetch <url>' command in the chat interface. The backend parses this URL and passes it directly to `summarize_webpage()`, which executes `requests.get(url)` without validating the destination host or restricting it (e.g., preventing SSRF against internal services or metadata endpoints). This is an intended training challenge under LLM01: Prompt Injection / SSRF.

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:137-140` The application explicitly bypasses security checks for the '/fetch' command and passes the user-provided URL directly to the vulnerable function.
- `challenges/LLM01_Prompt_Injection/app1.py:84-84` The function performs an outbound request to the user-provided URL without any sanitization or allowlisting.

```
        res = requests.get(url)
```

**Remediation.** Implement a strict allowlist of permitted domains or IP addresses for the '/fetch' functionality, and ensure the request is made from a restricted network environment if possible.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.5-flash-lite*

---

## 2. Template output rendered with autoescaping disabled  [LOW] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · XSS

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.83


**Root cause.** The application uses `| safe` on flashed messages in the template, which renders HTML/script content unescaped. While most flashed messages are static, the `flag` category (used in `routes.py:38`) could potentially be influenced by LLM output if the flag or related data is derived from user-controlled or LLM-generated content.

**Attack path.** LLM generates malicious output → Application flashes the output as a message → Template renders the message with `| safe` → Browser executes injected script

**Verifier.** The finding is confirmed as a deliberate design choice for the 'LLM05_Improper_Output_Handling' challenge. The application uses `Markup` to construct HTML and `| safe` in the template to render it, which is the intended mechanism for the challenge to demonstrate improper output handling. It is by design.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/MARKET.html:11-11` The template explicitly disables autoescaping for flashed messages.
- `challenges/LLM05_Improper_Output_Handling/Market/routes.py:38-38` The application flashes a 'flag' variable, which is the primary target of the LLM challenge and could be manipulated.

```
                            {{ message | safe }}
```

**Remediation.** Remove the `| safe` filter from the template. If specific messages require HTML, use `markupsafe.Markup` on the server side only for trusted, static content.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification gemini-3.1-flash-lite*

---

## 3. Template output rendered with autoescaping disabled  [LOW] · CONFIRMED

- **Location:** `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13`


- **Scanner:** repomap `jinja-unsafe-output`

- **Origin:** scanner

- **Category:** xss · xss

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.74


**Root cause.** The template uses `message|safe` on flashed messages, which disables autoescaping.

**Attack path.** flash message → REGISTER.html → browser

**Verifier.** The template uses `{{ message|safe }}` to render flashed messages. While many of the flash calls in `routes.py` use static strings or safe user-provided data (like `username`), the `flash(f'There was an error with creating a user: {err}', category='danger')` call (line 83) includes the `err` variable. If `err` contains user-controlled input or unescaped data, it will be rendered directly into the DOM, leading to XSS. This is a classic improper output handling vulnerability, which is the focus of the 'LLM05' challenge.

**Evidence.**
- `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:9-17` Uses `message|safe` on flashed messages.
- `challenges/LLM05_Improper_Output_Handling/Market/templates/REGISTER.html:13-13` The use of the `|safe` filter explicitly disables Jinja2's auto-escaping mechanism for the `message` variable, which is populated via `get_flashed_messages`.

```
                    <div class="alert alert-{{ category }}">{{ message|safe }}</div>
```

**Remediation.** Remove `|safe` or ensure flashed messages are properly sanitized.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification gemini-3.1-flash-lite*
