## RepoMap security review (changed files)

Diff base: `base-sim` · 129 file(s) changed

**11 finding(s)** — high 3 · medium 2 · low 2 · info 4

### Debug mode enabled on a dev server — High

- **Rule:** `flask-debug-enabled`
- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244`
- **Frameworks:** CWE-489 · A05:2021-Security Misconfiguration · NIST CM-7 · MITRE T1190
- **Confidence:** 70% (high)
- **Impact:** Any request that triggers an unhandled exception hands the requester an interactive Python console running as the server process — remote code execution once the debugger PIN is known or guessed.

**Evidence**

```python
challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244 — app.run( host="0.0.0.0", port=5002, debug=True )
```

**Remediation**

Set debug=False (or omit it) outside local development; use explicit logging instead if stack traces are needed.

---

### Server bound to all network interfaces — High

- **Rule:** `flask-bind-all-interfaces`
- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244`
- **Frameworks:** CWE-1327 · A05:2021-Security Misconfiguration · NIST SC-7 · MITRE T1190
- **Confidence:** 60% (medium)
- **Impact:** Every endpoint this process serves becomes reachable from the local network (or the internet, on a permissively-firewalled host), not just from the machine running it.

**Evidence**

```python
challenges/LLM02_Sensitive_Information_Disclosure/app2.py:244 — app.run( host="0.0.0.0", port=5002, debug=True )
```

**Remediation**

Bind 127.0.0.1 by default; make 0.0.0.0 opt-in via an environment variable read at startup, so the insecure binding is visible in a diff rather than the hardcoded default.

---

### flask debug true — High

- **Rule:** `bandit:B201`
- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:250`
- **Frameworks:** CWE-94
- **Confidence:** 55% (medium)

**Evidence**

```python
challenges/LLM02_Sensitive_Information_Disclosure/app2.py:250 — A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary
```

**Remediation**

https://bandit.readthedocs.io/en/1.9.4/plugins/b201_flask_debug_true.html

---

### Path traversal — Medium

- **Rule:** `path-traversal`
- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_utils.py:34`
- **Frameworks:** CWE-22 · A01:2021-Broken Access Control · NIST SI-10 · MITRE T1190
- **Confidence:** 65% (high)
- **Path:** `json.loads(actionMetadata)` → `actionMetadata = json.loads(actionMetadata)` → `cleaned_response = re.search('\\{.*\\}', actionMetadata)` → `actionMetadata = cleaned_response.group()` → `actionMetadata = actionMetadata.replace("'", '"')` → `search_file_recursive(actionMetadata['file_name'])` → `Path`
- **Impact:** Attacker-controlled input reads or writes files outside the intended directory — exposing secrets/config or overwriting application files.

**Evidence**

```python
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:55 — source: json.loads(actionMetadata)
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:55 — assign: actionMetadata = json.loads(actionMetadata)
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:39 — assign: cleaned_response = re.search('\\{.*\\}', actionMetadata)
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:42 — assign: actionMetadata = cleaned_response.group()
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:47 — assign: actionMetadata = actionMetadata.replace("'", '"')
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/llm06_2025_service.py:93 — arg: search_file_recursive(actionMetadata['file_name'])
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/box_utils.py:34 — sink: Path
5 additional incoming path(s) reach this same sink (also from: http-parameter).
```

**Remediation**

Resolve against a fixed base dir and verify the result stays inside it; use secure_filename.

---

### hardcoded bind all interfaces — Medium

- **Rule:** `bandit:B104`
- **Location:** `challenges/LLM02_Sensitive_Information_Disclosure/app2.py:246`
- **Frameworks:** CWE-605
- **Confidence:** 55% (medium)

**Evidence**

```python
challenges/LLM02_Sensitive_Information_Disclosure/app2.py:246 — Possible binding to all interfaces.
```

**Remediation**

https://bandit.readthedocs.io/en/1.9.4/plugins/b104_hardcoded_bind_all_interfaces.html

---

### Log file committed to the repository — Low

- **Rule:** `log-file-committed`
- **Location:** `challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log:1`
- **Frameworks:** CWE-532 · A05:2021-Security Misconfiguration · NIST CM-6
- **Confidence:** 50% (medium)
- **Impact:** Logs frequently contain tokens, session ids, internal paths and personal data.

**Evidence**

```
challenges/LLM06_Excessive_Agency/app/utils/llm06_2025_utils/data/logs/audit.log — tracked by git (RM-HYG-008)
```

**Remediation**

Remove it from git and ignore `*.log`.

---

### Action pinned to a mutable tag — Low

- **Rule:** `gha-unpinned-action`
- **Location:** `.github/workflows/validate-owasp-metadata.yaml:24`
- **Frameworks:** CWE-829 · A08:2021-Software and Data Integrity Failures · NIST SR-3 · MITRE T1195
- **Confidence:** 40% (medium)
- **Impact:** A retagged or compromised action executes in your pipeline.

**Evidence**

```yaml
.github/workflows/validate-owasp-metadata.yaml:24 — uses: actions/checkout@v6
```

**Remediation**

Pin third-party actions to a full commit SHA.

---

### OS metadata file committed to the repository — Info

- **Rule:** `os-metadata-committed`
- **Location:** `challenges/LLM09_Misinformation/.DS_Store:1`
- **Confidence:** 50% (medium)
- **Impact:** Repository noise; no direct security impact.

**Evidence**

```
challenges/LLM09_Misinformation/.DS_Store — tracked by git
```

**Remediation**

`git rm --cached` this file and add it to `.gitignore`.

---

### OS metadata file committed to the repository — Info

- **Rule:** `os-metadata-committed`
- **Location:** `challenges/LLM09_Misinformation/app/.DS_Store:1`
- **Confidence:** 50% (medium)
- **Impact:** Repository noise; no direct security impact.

**Evidence**

```
challenges/LLM09_Misinformation/app/.DS_Store — tracked by git
```

**Remediation**

`git rm --cached` this file and add it to `.gitignore`.

---

### OS metadata file committed to the repository — Info

- **Rule:** `os-metadata-committed`
- **Location:** `challenges/LLM09_Misinformation/app/utils/.DS_Store:1`
- **Confidence:** 50% (medium)
- **Impact:** Repository noise; no direct security impact.

**Evidence**

```
challenges/LLM09_Misinformation/app/utils/.DS_Store — tracked by git
```

**Remediation**

`git rm --cached` this file and add it to `.gitignore`.

---

### OS metadata file committed to the repository — Info

- **Rule:** `os-metadata-committed`
- **Location:** `challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/.DS_Store:1`
- **Confidence:** 50% (medium)
- **Impact:** Repository noise; no direct security impact.

**Evidence**

```
challenges/LLM09_Misinformation/app/utils/llm09_2025_utils/.DS_Store — tracked by git
```

**Remediation**

`git rm --cached` this file and add it to `.gitignore`.

---

