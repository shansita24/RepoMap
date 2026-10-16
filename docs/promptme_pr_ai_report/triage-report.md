# RepoMap SAST report: pm

Run `pr_demo_ai` · 2 confirmed · 2 direct · 2 inconclusive · 0 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 21 packages (21 direct, 0 transitive); 10 at an exact version, 11 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; lab directories: challenges). 


## Cost
```
scanner findings: 120   AI candidates: 5   confirmed: 2
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)      16            1           0         312
Clef               5            5           0           0
Hypothesis         5           20          13      58,746
Verifier           5           16          16      38,033
Retries                         2
Total                          42          29      96,779   (hosted-model tokens; local Qwen excluded)
tokens: 89,952 in / 6,827 out   cache hits: 5   runtime: 331.2s
tokens/scanner finding 806.5  tokens/AI candidate 19355.8  tool calls/AI candidate 5.8  model calls/confirmed 18.0  tokens/confirmed 48389.5
budget: 96,779 of 300,000 hosted tokens used
origin: scanner-only 7 (2 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 5
```

## Notes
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

## 3. Debug mode enabled on a dev server  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`


- **Scanner:** repomap `flask-debug-enabled` · also bandit `B201` · also semgrep `python.flask.security.audit.debug-enabled.debug-enabled`

- **Origin:** scanner

- **Category:** configuration · Security Misconfiguration (Flask Debug Mode Enabled)

- **Verification:** needs_review after 2 rounds · Clef P(exploitable) 0.84


**Root cause.** The Flask application in `challenges/LLM02_Sensitive_Information_Disclosure/app2.py` is executed with `debug=True` and `host="0.0.0.0"`, exposing the interactive Werkzeug debugger on all network interfaces.

**Attack path.** Access the Flask application running on host 0.0.0.0 port 5002 → Trigger an unhandled exception to view the Werkzeug debug traceback → Access the Werkzeug interactive debugger console to execute arbitrary code

**Verifier.** [refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240 quoted code does not appear in the file); no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] The repository's purpose is to provide hands-on challenges, and the exposed debug console is likely part of the challenge. The code is not intended for production use, and the risk is mitigated by the fact that it is a controlled environment

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Needs review.** refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (challenges/LLM02_Sensitive_Information_Disclosure/app2.py:240 quoted code does not appear in the file); no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- cite the specific code that controls this exposure (file, lines, verbatim), or confirm the finding

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-250` Direct call to app.run with debug=True explicitly set.

```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.8-flash (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 4. Server bound to all network interfaces  [HIGH] · INCONCLUSIVE

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-244`


- **Scanner:** repomap `flask-bind-all-interfaces` · also semgrep `python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host` · also bandit `B104`

- **Origin:** scanner

- **Category:** configuration · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.36


**Root cause.** The application binds to all interfaces (`0.0.0.0`) intentionally as part of a containerized or local training challenge environment where accessibility across interfaces or containers is required.

**Attack path.** challenges/LLM02_Sensitive_Information_Disclosure/app2.py → app.run

**Verifier.** The search for a firewall or container network configuration did not yield any results. Without further information about the intended network environment or any potential restrictions on the bind-all interface, it is unclear whether the bind-all interface is restricted or not.

**Deterministic check (bind-all: established).** `host="0.0.0.0",` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Still unknown.**
- Is the bind-all interface restricted by a firewall, container network, or proxy?
- What is the intended network environment for the challenges?
- Are there any other security controls in place that mitigate the risk of binding to all interfaces?

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-249` Hardcoded host 0.0.0.0 in app.run for a challenge application.

```
    app.run(
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 5. dependabot missing cooldown  [MEDIUM] · CONFIRMED

- **Location:** `.github/dependabot.yml:3-7`


- **Scanner:** semgrep `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`

- **Origin:** scanner

- **Category:** other · Software and Data Integrity Failure

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.06


**Root cause.** The Dependabot configuration lacks a cooldown period, allowing immediate update pull requests for newly published dependencies before potential malicious releases or supply-chain compromises can be identified and revoked.

**Attack path.** An attacker publishes a malicious release or takes over an upstream GitHub Action used by the repository → Dependabot detects the new version and opens an update pull request without enforcing a delay or cooldown period → Automated CI or maintainers merge the update, executing the untrusted action in the project's build environment

**Verifier.** The Dependabot configuration lacks a cooldown period, which could allow immediate update pull requests for newly published dependencies before potential malicious releases or supply-chain compromises can be identified and revoked. The absence of a 'cooldown' block in the configuration file confirms this vulnerability.

**Evidence.**
- `.github/dependabot.yml:3-7` The update configuration for github-actions specifies only schedule interval and time without any cooldown block defined.

```
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      time: '00:45'
```

**Remediation.** Configure a `cooldown` block with a `default-days` setting (e.g., 7 days) under the `updates` configuration in `.github/dependabot.yml` to mitigate the risk of adopting malicious or unstable new package versions.

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 6. github actions mutable action tag  [MEDIUM] · CONFIRMED

- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24-24`


- **Scanner:** semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` · also repomap `gha-unpinned-action`

- **Origin:** scanner

- **Category:** dependency · Unpinned GitHub Action version

- **Verification:** confirmed after 1 round · Clef P(exploitable) 0.22


**Root cause.** The GitHub Actions workflow uses a mutable tag/branch reference (actions/checkout@v6) instead of pinning to an immutable full-length commit SHA.

**Attack path.** .github/workflows/validate-owasp-metadata.yaml → uses: actions/checkout@v6 → GitHub Actions workflow execution

**Verifier.** The finding is confirmed because the GitHub Actions workflow uses a mutable tag reference (@v6) instead of pinning to an immutable full-length commit SHA, which can enable supply-chain attacks.

**Evidence.**
- `.github/workflows/validate-owasp-metadata.yaml:23-24` The action uses a mutable tag reference (@v6) rather than a full 40-character commit SHA.
- `.github/workflows/validate-owasp-metadata.yaml:24-24` The GitHub Actions workflow uses a mutable tag reference (@v6) rather than a full 40-character commit SHA.

```
        uses: actions/checkout@v6
```

**Remediation.** Pin the third-party action reference to a full 40-character commit SHA (e.g., actions/checkout@v6.0.0 or the corresponding commit hash).

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 7. Log file committed to the repository  [LOW] · INCONCLUSIVE

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1-1`


- **Scanner:** repomap `log-file-committed`

- **Origin:** scanner

- **Category:** repository-hygiene · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.06


**Root cause.** The file reported by the scanner does not exist in the repository, and a search for the filename in the entire repository yielded no results, confirming the finding is a false positive.

**Verifier.** [confirmed without any evidence that verifies against the repository] The grep_repo tool call found no matches for 'audit.log' in the repository, and the read_file tool call failed to read the file because it is missing. This suggests that the file 'audit.log' does not exist in the repository, which supports the hypothesis that the finding is a false positive. However, the original claim was about a log file being committed to git, and the evidence provided does not directly address this claim. The investigator's verdict is 'refuted_by_agent', but the evidence provided does not fully support this verdict. The correct verdict should be 'confirmed' because the file does not exist in the repository, which means it is not being tracked in git.

**Still unknown.**
- cite exact, verifiable evidence for the vulnerable flow


```
PromptMe challenge file store initialized.
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*


