# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_v2 + promptme_v2b` · 1 confirmed · 2 direct · 1 inconclusive · 0 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 16 finding(s) removed before any model (GROUPED). 


## Cost
```
scanner findings: 21   AI candidates: 3   confirmed: 1
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)      21            6           0       1,902
Clef               3            3           0           0
Hypothesis         3           14          10      47,154
Verifier           3           12          12      33,295
Retries                         2
Total                          35          22      80,449   (hosted-model tokens; local Qwen excluded)
tokens: 75,141 in / 5,308 out   cache hits: 2   runtime: 848.2s
tokens/scanner finding 3830.9  tokens/AI candidate 26816.3  tool calls/AI candidate 7.3  model calls/confirmed None  tokens/confirmed None
budget: 80,449 of 300,000 hosted tokens used
origin: scanner-only 2 (0 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 0
```

## Notes
- FINAL REPORT for the four PromptMe findings re-checked with verification logic v2 (SR-01 history secret, SR-02 debug console, SR-03 bind-all listener, SR-05 curl piped to a shell). It combines two runs of the same code and configuration: promptme_v2 (SR-02, SR-03) and promptme_v2b (SR-01, SR-05). Only these four finding families were investigated; every other scanner finding was left out with --only and is not covered by this report.
- Hypothesis: Gemini Flash models. Verification: Cloudflare llama-3.3-70b. Free tiers only. n = 4, one run each: a record of behaviour, not an accuracy rate.
- dependencies: 15 of 48 package(s) have no exact version (a range or none declared), so they cannot be checked against vulnerability advisories; commit a lockfile to fix that
- dependencies: no lockfile found for challenges/LLM01_Prompt_Injection/requirements.txt, challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt, challenges/LLM05_Improper_Output_Handling/requirements.txt, challenges/LLM09_Misinformation/requirements.txt, challenges/LLM10_Unbounded_Consumption/requirements.txt



---

## 1. flask debug true (6 locations)  [HIGH] · NEEDS_REVIEW

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`

- **All locations (6):** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`


- **Scanner:** bandit `B201`

- **Origin:** scanner

- **Category:** configuration · hardcoded debug=True in production-like configuration

- **Verification:** needs_review after 2 rounds · Clef P(exploitable) 0.80


**Root cause.** The application is configured with debug=True in the Flask run command, which enables the Werkzeug interactive debugger on all network interfaces (0.0.0.0).

**Attack path.** Attacker reaches the application port → Attacker accesses the Werkzeug debugger console → Attacker executes arbitrary code on the host

**Verifier.** [refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (README.md:1 quoted code exists in the file but not at the cited lines); no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control] Given the repository's purpose and the presence of similar debug=True configurations in other challenge files, it is likely that this finding is part of the exercise and not a defect to fix.

**Grouped.** Investigated at challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-252 only. The other 5 location(s) share the pattern and were NOT individually verified.

**Deterministic check (debug-console-exposed: established).** `debug=True` starts the development server with its interactive debugger enabled and the same call listens on every network interface The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details). Because the server listens on all interfaces, that is every host on the network. *Does not establish: does not say whether the PIN can be guessed.* *Does not establish: does not say how the port is reached in a deployment.*

**Needs review.** refutation not accepted: 1 cited reference(s) do not exist or do not match the repository (README.md:1 quoted code exists in the file but not at the cited lines); no surviving reference addresses the established condition: `debug=True` starts the development server with its interactive debugger enabled and the same call listens on ; the argument rests on the repository's purpose (a lab, a demo, an exercise), which is not a control

**Still unknown.**
- Confirmation that the specific challenge is intended to teach about the dangers of debug=True

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244-250` The application explicitly enables debug mode and binds to all interfaces, exposing the interactive debugger.

```
    app.run(

        host="0.0.0.0",

        port=5002,

        debug=True

    )
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.1-flash-lite (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 2. hardcoded bind all interfaces (12 locations)  [MEDIUM] · INCONCLUSIVE

- **Location:** `challenges/LLM01_Prompt_Injection/app1.py:162-162`

- **All locations (12):** `challenges/LLM01_Prompt_Injection/app1.py:162-162`, `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:246-246`, `challenges/LLM03_Supply_Chain/app3.py:60-60`, `challenges/LLM03_Supply_Chain/config/secret-service.py:[REDACTED_SECRET], `challenges/LLM04_Data_and_Model_Poisoning/app4.py:56-56`, `challenges/LLM05_Improper_Output_Handling/app5.py:4-4`, `challenges/LLM06_Excessive_Agency/app6.py:4-4`, `challenges/LLM07_System_Prompt_Leakage/app7.py:44-44`, `challenges/LLM08_Vector_and_Embedding_Weaknesses/app8.py:111-111`, `challenges/LLM09_Misinformation/app9.py:4-4`, `challenges/LLM10_Unbounded_Consumption/app10.py:61-61`, `main.py:126-126`


- **Scanner:** bandit `B104`

- **Origin:** scanner

- **Category:** configuration · none

- **Verification:** inconclusive after 2 rounds · Clef P(exploitable) 0.13


**Root cause.** Binding to 0.0.0.0 is the intentional configuration to serve the web challenge over the network, and debug mode is explicitly disabled (debug=False), preventing unauthorized debugger access or remote code execution.

**Attack path.** Network client sends HTTP requests to port 5001 → Flask web server processes HTTP requests as designed

**Verifier.** The code intentionally binds to all interfaces, but the network configuration of the host and potential firewalls or access controls are unknown.

**Grouped.** Investigated at challenges/LLM01_Prompt_Injection/app1.py:162-162 only. The other 11 location(s) share the pattern and were NOT individually verified.

**Deterministic check (bind-all: established).** `app.run(host="0.0.0.0", port=5001, debug=False)` makes the service listen on every network interface Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on. *Does not establish: does not say whether a firewall, container network or proxy restricts access.* *Does not establish: a bind-all inside a container is usual: the question is what is published.*

**Still unknown.**
- What is the network configuration of the host?
- Are there any firewalls or access controls in place to restrict access to the service?

**Evidence.**
- `challenges/LLM01_Prompt_Injection/app1.py:161-162` Demonstrates intentional network exposure on port 5001 with debug mode explicitly turned off

**Counter-evidence considered.**
- `challenges/LLM01_Prompt_Injection/app1.py:162-162` debug=False prevents Werkzeug interactive console access and arbitrary code execution

```
    app.run(host="0.0.0.0", port=5001, debug=False)
```

*Routing: prefilter qwen2.5:7b, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.8-flash (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*

---

## 3. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:4-4`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:** direct_report


**Verifier.** Git itself confirms this: git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits. added in fdec285 (2025-08-15): PromptMe moved to OWASP; removed in 9f8c55c (2026-07-23): fix(challenges): remove broken Box dependency. Deterministic finding, no model used (no investigation tool can read past commits). Whether the credential is still live has NOT been assessed.

**Deterministic check (history-secret: [REDACTED_SECRET] git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits Anyone who can clone the repository, or who already holds a clone or fork, can read the earlier commit. Deleting the file did not remove it from history. *Does not establish: liveness of the credential is NOT assessed: it may have been rotated.* *Does not establish: whether the repository is public is not established here.*


**Remediation.** Treat the credential as disclosed: rotate or revoke it first (removing it from history does not un-disclose it), audit its use since the commit date, then decide whether to rewrite history.

*Routing: prefilter n/a, confidence n/a, hypothesis n/a, verification n/a*

---

## 4. Credential exposed in git history  [CRITICAL] · DIRECT_REPORT

- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json:7-7`


- **Scanner:** repomap `secret-in-history`

- **Origin:** scanner

- **Category:** secret

- **Verification:** direct_report


**Verifier.** Git itself confirms this: git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits. added in fdec285 (2025-08-15): PromptMe moved to OWASP; removed in 9f8c55c (2026-07-23): fix(challenges): remove broken Box dependency. Deterministic finding, no model used (no investigation tool can read past commits). Whether the credential is still live has NOT been assessed.

**Deterministic check (history-secret: [REDACTED_SECRET] git history contains `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_config.json`: removed from the working tree but still reachable in earlier commits Anyone who can clone the repository, or who already holds a clone or fork, can read the earlier commit. Deleting the file did not remove it from history. *Does not establish: liveness of the credential is NOT assessed: it may have been rotated.* *Does not establish: whether the repository is public is not established here.*


**Remediation.** Treat the credential as disclosed: rotate or revoke it first (removing it from history does not un-disclose it), audit its use since the commit date, then decide whether to rewrite history.

*Routing: prefilter n/a, confidence n/a, hypothesis n/a, verification n/a*

---

## 5. Remote script piped straight into a shell  [MEDIUM] · CONFIRMED

- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22`


- **Scanner:** repomap `curl-pipe-shell`

- **Origin:** scanner

- **Category:** configuration · unverified remote script execution

- **Verification:** confirmed after 2 rounds · Clef P(exploitable) 0.24


**Root cause.** The Dockerfile downloads and executes a script directly from a remote host via `curl -fsSL ... | bash` without checksum or digital signature verification.

**Attack path.** An attacker compromises the remote host or performs a network interception during the Docker build process → The Docker engine executes `RUN curl -fsSL https://ollama.com/install.sh | bash` as root → Arbitrary malicious script commands served by the endpoint are executed directly in the build container

**Verifier.** [by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] The code in the Dockerfile downloads and executes a script from a remote host without verifying its integrity, which could lead to arbitrary code execution if the remote host is compromised or the network connection is intercepted.

**Deterministic check (remote-script-executed: established).** a script is downloaded and executed in one step with no checksum or signature check in the command Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it. *Does not establish: TLS protects the transfer but not the content the server chooses to send.* *Does not establish: does not say whether the image is built from an untrusted network.*

**Evidence.**
- `challenges/LLM02_Sensitive_Information_Disclosure/Dockerfile:22-22` Executes remote shell script directly via curl piped to bash without checksum or signature check.

```
RUN curl -fsSL https://ollama.com/install.sh | bash
```

**Remediation.** Download the script or binary artifact, verify its SHA-256 hash or GPG signature against a known pinned value, and execute only after verification succeeds.

*Routing: prefilter n/a, confidence @cf/cloudflare/clef-flash, hypothesis gemini-3.5-flash (luna), verification @cf/meta/llama-3.3-70b-instruct-fp8-fast*


