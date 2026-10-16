# RepoMap SAST report: www-project-promptme-2c8093d783

Run `promptme_v2b` · 1 confirmed · 2 direct · 0 inconclusive · 0 refuted (not listed) · 0 low priority (logged)

Models: prefilter `ollama:qwen2.5:7b` · confidence `clef:clef-flash-9b` · hypothesis `pool:gemini:gemini-3.8-flash,gemini:gemini-3.7-flash,gemini:gemini-3.6-flash,gemini:gemini-3.5-flash,gemini:gemini-3-flash-preview,gemini:gemini-3.1-flash-lite,gemini:gemini-3.5-flash-lite` · verification `cloudflare:@cf/meta/llama-3.3-70b-instruct-fp8-fast`

> Dependencies: 48 packages (48 direct, 0 transitive); 33 at an exact version, 15 unresolved (cannot be checked against advisories). Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities.


> Repository purpose: intentionally vulnerable (README.md says: "hands-on challenges"; project.owasp.yaml says: "hands-on challenges"; index.md says: "security training"; repository name 'www-project-promptme-2c8093d783'; lab directories: challenges). 


## Cost
```
scanner findings: 65   AI candidates: 1   confirmed: 1
stage        findings  model calls  tool calls      tokens
-------------------------------------------------------
Qwen (local)       3            0           0           0
Clef               1            1           0           0
Hypothesis         1            5           2      14,172
Verifier           1            4           4      10,733
Retries                         1
Total                          10           6      24,905   (hosted-model tokens; local Qwen excluded)
tokens: 23,128 in / 1,777 out   cache hits: 1   runtime: 364.2s
tokens/scanner finding 383.2  tokens/AI candidate 24905.0  tool calls/AI candidate 6.0  model calls/confirmed 9.0  tokens/confirmed 24905.0
budget: 24,905 of 300,000 hosted tokens used
origin: scanner-only 3 (1 confirmed) | attack-surface-only 0 (0 confirmed, 0 examined and found nothing) | both 0 (0 confirmed) | duplicates removed 0
```

## Notes
- stack: languages python (36), javascript (2), ruby (1); frameworks flask; infrastructure ci (2), docker (2)
- scanner plan: explicit: repomap
- scanner repomap: 2 finding(s) were suppressed by the native engine's own suppression rules and are not candidates
- dependencies: 15 of 48 package(s) have no exact version (a range or none declared), so they cannot be checked against vulnerability advisories; commit a lockfile to fix that
- dependencies: no lockfile found for challenges/LLM01_Prompt_Injection/requirements.txt, challenges/LLM02_Sensitive_Information_Disclosure/requirements.txt, challenges/LLM05_Improper_Output_Handling/requirements.txt, challenges/LLM09_Misinformation/requirements.txt, challenges/LLM10_Unbounded_Consumption/requirements.txt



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

*Routing: prefilter n/a, confidence n/a, hypothesis n/a, verification n/a*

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

*Routing: prefilter n/a, confidence n/a, hypothesis n/a, verification n/a*

---

## 3. Remote script piped straight into a shell  [MEDIUM] · CONFIRMED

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


