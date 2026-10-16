# RepoMap SAST report: pm

Run `pr_demo_lean` · 3 confirmed · 2 direct · 1 inconclusive · 1 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `pool:gemini:gemini-3.5-flash-lite,gemini:gemini-3.1-flash-lite`

> Dependencies: 21 packages (21 direct, 0 transitive); 10 at an exact version, 11 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; lab directories: challenges). 


## Cost
```
scanner findings: 120   AI candidates: 5   confirmed: 3
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)      16            1           0         312
Clef               5            5           0           0
Assessor           5            1           0       4,314
Hypothesis         0            0           0           0
Verifier           2            5           1       7,665
Retries                         2
Total                          12           1      11,979   (hosted-model tokens; local Qwen excluded)
tokens: 9,512 in / 2,467 out   cache hits: 0   runtime: 145.3s
tokens/scanner finding 99.8  tokens/AI candidate 2395.8  tool calls/AI candidate 0.2  model calls/confirmed 2.0  tokens/confirmed 3993.0
budget: 11,979 of 300,000 hosted tokens used
accounting: 6 hosted provider call(s) incl. retries, 9,512 in (not reported by the provider) / 2,467 out, 87.28s in calls; per candidate p50 862.8 tokens / 4.87s, p95 8527.8 tokens / 46.0s
verdict cache: 0 hit(s), 5 miss(es), 4 stored; 0 tokens not re-spent
origin: scanner-only 7 (3 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 5
```

## Notes
- INDEPENDENCE (partial): hypothesis (pool:gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite) and verification (pool:gemini:gemini-3.5-flash-lite,gemini:gemini-3.1-flash-lite) are different models from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.
- stack: languages python (25), javascript (2), ruby (1); frameworks flask; infrastructure ci (2), docker (1)
- scanner plan: running semgrep, bandit, gitleaks, checkov, repomap
- scanner semgrep: Syntax error at line C:\Users\sripr\AppData\Local\Temp\claude\D--repomap\815ce909-a660-4d0a-b347-8070254e507d\scratchpad\pm\404.html:1:
 `---

title: 404 - Not Found
layout: col-generic

---` was
- scanner semgrep: Syntax error at line C:\Users\sripr\AppData\Local\Temp\claude\D--repomap\815ce909-a660-4d0a-b347-8070254e507d\scratchpad\pm\challenges\LLM02_Sensitive_Information_Disclosure\Dockerfile:9:
 `curl \
  
- scanner semgrep: Syntax error at line C:\Users\sripr\AppData\Local\Temp\claude\D--repomap\815ce909-a660-4d0a-b347-8070254e507d\scratchpad\pm\challenges\LLM05_Improper_Output_Handling\Market\templates\LOGIN.html:1:
 `{
- scanner semgrep: Syntax error at line C:\Users\sripr\AppData\Local\Temp\claude\D--repomap\815ce909-a660-4d0a-b347-8070254e507d\scratchpad\pm\challenges\LLM05_Improper_Output_Handling\Market\templates\REGISTER.html:1:

- scanner repomap: 2 finding(s) were suppressed by the native engine's own suppression rules and are not candidates
- dependencies: 11 of 21 package(s) have no exact version (a range or none declared), so they cannot be checked against vulnerability advisories; commit a lockfile to fix that
- dependencies: no lockfile found for challenges/LLM01_Prompt_Injection/requirements.txt, challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt, challenges/LLM05_Improper_Output_Handling/requirements.txt
- LEAN PROFILE: 3 of 5 finding(s) were settled by a batched single-pass assessment (one model call for up to 5 findings, no tool use, NOT adversarially verified); 2 could not be settled that way and go on to the full pipeline while the token budget lasts. The single pass spent 4,314 hosted tokens.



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

## 3. Debug mode enabled on a dev server  [HIGH] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Flask Debug Mode Enabled

- **Verification:** confirmed after 1 round (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.84


**Root cause.** Flask application is run with `debug=True` in production code.

**Attack path.** Trigger an unhandled exception in the Flask app → Access the interactive Werkzeug web-based debugger console → Execute arbitrary Python code on the server

**Verifier.** The Flask application explicitly runs with `debug=True` and binds to `0.0.0.0` in `challenges/LLM02_Sensitive_Information_Disclosure/app2.py`, exposing the interactive Werkzeug debugger on all network interfaces. This configuration is not part of the LLM02 Sensitive Information Disclosure challenge objectives.

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252` Flask app runs with debug=True.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252` deterministic check
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240-252` The Flask application runs with debug=True and binds to 0.0.0.0 in __main__

```
    app.run(
```

**Remediation.** Disable debug mode by setting `debug=False` for deployment outside of local testing.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (single-pass), verification gemini-3.5-flash-lite*

---

## 4. dependabot missing cooldown  [MEDIUM] · CONFIRMED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other · Missing Dependabot Cooldown

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.06


**Root cause.** The dependabot configuration lacks a cooldown period setting for the github-actions ecosystem.

**Attack path.** Attacker compromises an external GitHub action dependency → Dependabot automatically updates the action without a delay → Vulnerable or malicious action runs in the repository's CI/CD pipeline

**Verifier.** The dependabot.yml configuration file does not specify a cooldown block for the updates, matching the rule.

**Evidence.**
- `.github/dependabot.yml:3-7` Missing cooldown setting in dependabot configuration.

```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

**Remediation.** Add a cooldown block with default-days: 7 to each package-ecosystem entry.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (single-pass), verification gemini-3.5-flash-lite*

---

## 5. Log file committed to the repository  [LOW] · CONFIRMED

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene · Log File Committed to Repository

- **Verification:** confirmed (assessed in one batched model call without tools; not adversarially verified) · Clef P(exploitable) 0.06


**Root cause.** A runtime or state audit log file was committed and tracked in git.

**Attack path.** Clone or inspect repository history to view committed log files

**Verifier.** [by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] Git tracks the audit.log file inside the challenge directory, which could unnecessarily expose local execution footprints or minor operational data.

**Deterministic check (tracked-in-git: established).** git tracks 1 file(s) at `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log`: challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log Anyone who clones the repository gets these files, and they stay in its history even if they are deleted later; `.gitignore` does not remove a file that is already committed. *Does not establish: says nothing about whether the files contain anything sensitive.* *Does not establish: says nothing about whether they are used at run time.*

**Evidence.**
- `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1` Log file is tracked in git.
- `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:0-0` `git ls-files -- challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log` lists 1 tracked file(s)

```
PromptMe challenge file store initialized.
```

**Remediation.** Remove the log file from version control and add it to `.gitignore`.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (single-pass), verification gemini-3.5-flash-lite*



---

# Not verified (1)

No model verdict was obtained for these: the run used no model (`--no-ai`), or a model call failed (an outage, a quota, an unusable reply). That is not a judgement about the code. They are scanner leads: re-run with models and `--retry-failed`, and do not read them as safe or as vulnerable.

---

## 1. Server bound to all network interfaces  [HIGH] · UNVERIFIED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`


- **Scanner:** repomap `flask-bind-all-interfaces` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host` · also bandit `B104`

- **Origin:** scanner

- **Category:** configuration · Flask Bind to All Interfaces

- **Verification:** inconclusive (first assessed in one batched model call, then adversarially verified) · Clef P(exploitable) 0.36


**Root cause.** Flask application binds to `0.0.0.0` making it accessible from any network interface.

**Attack path.** Access the Flask server from an external network interface if network controls permit

**Verifier.** No verdict could be obtained: provider error: every model in the pool has used its quota: 

**Deterministic check (bind-all: established).** `host="0.0.0.0",` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Why no verdict.** the verifier failed 2 time(s) to produce a verdict: provider error: every model in the pool has used its quota: 

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252` Flask app runs with host='0.0.0.0'.
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:246-246` deterministic check

```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (single-pass), verification gemini-3.5-flash-lite*

