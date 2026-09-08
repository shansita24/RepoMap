# Security rule engine (`rules.py`)

Deterministic predicates over the security context. Each `Finding` carries an
**evidence chain of real `file:line` locations** and a **confidence computed from
evidence** (`confidence.py`), not asserted.

## Rules

| rule_id | CWE | OWASP | base severity | trigger |
|---|---|---|---|---|
| `sqli` | CWE-89 | A03 | high | `DataFlowPath` → `sql-execution` |
| `command-injection` | CWE-78 | A03 | critical | → `command-execution` |
| `code-injection` | CWE-94 | A03 | critical | → `code-eval` |
| `path-traversal` | CWE-22 | A01 | high | → `path-traversal` / `file-write` |
| `ssrf` | CWE-918 | A10 | high | → `ssrf` |
| `open-redirect` | CWE-601 | A01 | medium | → `open-redirect` |
| `xss` | CWE-79 | A03 | high | → `xss` |
| `template-injection` | CWE-1336 | A03 | high | → `template-injection` |
| `insecure-deserialization` | CWE-502 | A08 | high | → `insecure-deserialization` |
| `weak-crypto` | CWE-327 | A02 | medium | `SecurityLocation` subcategory `weak-crypto` (no taint) |
| `hardcoded-secret` | CWE-798 | A07 | high | `SecretLocation` (regex + entropy) |
| `missing-authorization` | CWE-862 | A01 | medium | parameterised route **and** resource lookup in/below the handler **and** zero `AuthPoint` on it |

## Confidence factors (`confidence.py`)

Additive, clamped to [0,1], and capped by the path's static-certainty ceiling:

| factor | weight |
|---|---|
| source identified | +0.20 |
| sink identified | +0.20 |
| complete path (certainty ≥ likely) | +0.25 |
| no sanitiser on path | +0.15 |
| no authorization on the handler | +0.10 |
| reaches an HTTP entry point | +0.05 |
| an existing test covers it | −0.05 |
| per inter-procedural hop beyond the first | −0.08 |

Bands: `<0.31` low · `0.31–0.60` medium · `0.61–0.80` high · `≥0.81` very-high.

## Severity adjustments

- Flow through a detected **sanitiser** → severity `low`, `status="suppressed"`,
  confidence ×0.4. Visible for audit, hidden from `findings --severity high`.
- `certainty == "possible"` **and** not reaching an endpoint (e.g. a dynamically
  built SQL string with unproven source) → severity dropped one level, reasoning
  says so.

## Non-claims

A finding is a **lead with evidence**, not a proof of exploitability.
`missing-authorization` in particular is "review this" — it needs a
parameterised route + a detected resource access + no detected authz, and custom
auth schemes can produce a false positive.
