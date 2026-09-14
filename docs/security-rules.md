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
| `llm-excessive-agency` | CWE-862 | [LLM08:2025-Excessive Agency](https://genai.owasp.org/llmrisk/llm08-excessive-agency/) (OWASP GenAI/LLM Top 10) | high | `langchain-tool` endpoint (a LangChain/`@tool` agent tool — see below) whose handler has an identifier-shaped parameter (`userId`, `pk`, `uuid`, `slug`, ...) **and** zero `AuthPoint` on it |
| `llm-prompt-injection-surface` | *(none — see below)* | [LLM01:2025-Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) (OWASP GenAI/LLM Top 10) | high | a ReAct-style agent-executor construction (`AgentExecutor(.from_agent_and_tools)?`, `initialize_agent`, `create_react_agent`, `create_*_agent`) **and** at least one `langchain-tool` endpoint with backend/data-access reach |
| `osv:<id>` (`repomap/osv.py`, opt-in `--osv`) | — | — | from OSV severity, default medium | a declared dependency version matches a known advisory in [osv.dev](https://osv.dev) (CVE/GHSA/PYSEC) — the only rule here that is a database lookup, not a static-analysis predicate |

### LLM-agent tool endpoints

`analyzers/python_ast.py` recognises `Tool(name=..., func=...)` /
`StructuredTool(...)` / `StructuredTool.from_function(...)` calls and a bare
`@tool` decorator (LangChain / LangChain-core) and records them as an
`Endpoint` with `framework="langchain-tool"` — the same IR concept as an HTTP
route, method `"TOOL"`, path = the tool's declared name. Every endpoint-based
view and rule (attack surface, `missing-authorization`'s pattern) therefore
sees agent tools for free. `llm-excessive-agency` is the tool-specific sibling
of `missing-authorization`: instead of a URL path shape, it inspects the
handler function's own parameter names (`rules.py::_looks_like_id_param`,
tokenised so `valid`/`paid`/`grid` don't false-positive on "ends with id").
Static analysis cannot see the natural-language prompt-injection delivery
mechanism an attacker would use — this rule flags the missing server-side
identity check that would stop it regardless of delivery. Python only today;
JS/TS LangChain.js is unimplemented.

`llm-prompt-injection-surface` deliberately maps to **no CWE** — MITRE has no
crisp, widely-agreed CWE id for "LLM prompt injection" as such (CWE-1039 is
about ML classifier evasion, not agent control-flow hijacking); OWASP's LLM
Top 10 is the framework that actually names this risk, so that's the only
mapping given rather than forcing a poor-fit CWE. It is a structural finding —
it fires once per agent-executor construction site, not per data-flow path,
because the risk is inherent to the framework shape, not one traceable line.

### Correlating findings into an attack chain

A single rule reports one location; `repomap investigate` with an objective
like *"prompt injection attack chain"* additionally correlates
`llm-excessive-agency` + an injection-family finding (+ `llm-prompt-injection-
surface` when present) into one end-to-end hypothesis — see
`docs/agent-architecture.md`'s `llm-agent-attack-chain` section.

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
