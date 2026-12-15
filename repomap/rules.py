"""Deterministic security rule engine.

A rule is a small declarative record + a predicate over the security context
(data-flow paths, endpoints, auth points, db operations, secrets, tests). It
emits :class:`~repomap.model.Finding` objects whose **confidence is computed from
evidence** (see :mod:`repomap.confidence`), never asserted.

No rule fires without a concrete evidence chain pointing at real ``file:line``
locations. Flows that pass through a detected sanitiser are reported at
``info``/``low`` with ``status="suppressed"`` — visible for audit, hidden from
``--severity high``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import RULES_VERSION
from .confidence import score
from .model import Finding

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _down(sev: str) -> str:
    i = SEV_ORDER.index(sev)
    return SEV_ORDER[max(0, i - 1)]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    cwe: str
    owasp: str
    severity: str
    sink_categories: tuple[str, ...]
    description: str
    remediation: str
    source_required: bool = True
    impact: str = ""
    # NIST SP 800-53 control id (e.g. "SI-10") and MITRE ATT&CK Enterprise
    # technique id (e.g. "T1190"). Left None where there is no clean,
    # widely-agreed fit rather than forcing one — same policy already used
    # for `cwe` below (see the llm-prompt-injection-surface rule).
    nist: str | None = None
    mitre: str | None = None


RULES: list[Rule] = [
    Rule("sqli", "SQL injection", "CWE-89", "A03:2021-Injection", "high",
         ("sql-execution",),
         "User-controlled data reaches a SQL execution API without parameterisation.",
         "Use parameterised queries / bound parameters; never concatenate input into SQL.",
         impact="Attacker-controlled input can read, modify, or delete arbitrary database "
                "rows, or escalate to full database/host compromise depending on the "
                "engine and privileges in use.",
         nist="SI-10", mitre="T1190"),
    Rule("command-injection", "OS command injection", "CWE-78",
         "A03:2021-Injection", "critical", ("command-execution",),
         "User-controlled data reaches a shell/command execution API.",
         "Avoid the shell; pass an argument vector; validate against an allowlist; use shlex.quote.",
         impact="Attacker-controlled input executes arbitrary OS commands with the "
                "service's privileges — typically full host compromise.",
         nist="SI-10", mitre="T1190"),
    Rule("code-injection", "Code injection / eval", "CWE-94",
         "A03:2021-Injection", "critical", ("code-eval",),
         "User-controlled data reaches a dynamic code evaluation primitive.",
         "Remove eval/exec/new Function on untrusted input; use a safe parser.",
         impact="Attacker-controlled input executes as code inside the application's own "
                "process — equivalent to full application compromise.",
         nist="SI-10", mitre="T1190"),
    Rule("path-traversal", "Path traversal", "CWE-22",
         "A01:2021-Broken Access Control", "high", ("path-traversal", "file-write"),
         "User-controlled data reaches a filesystem path without normalisation.",
         "Resolve against a fixed base dir and verify the result stays inside it; use secure_filename.",
         impact="Attacker-controlled input reads or writes files outside the intended "
                "directory — exposing secrets/config or overwriting application files.",
         nist="SI-10", mitre="T1190"),
    Rule("ssrf", "Server-side request forgery", "CWE-918",
         "A10:2021-SSRF", "high", ("ssrf",),
         "User-controlled data reaches an outbound HTTP client.",
         "Allowlist destination hosts/schemes; block internal ranges; disable redirects.",
         impact="Attacker-controlled input makes the server issue requests to internal-only "
                "hosts (cloud metadata endpoints, internal APIs) it should never reach.",
         nist="SI-10", mitre="T1190"),
    Rule("open-redirect", "Open redirect", "CWE-601",
         "A01:2021-Broken Access Control", "medium", ("open-redirect",),
         "User-controlled data reaches an HTTP redirect target.",
         "Redirect only to a fixed allowlist of relative paths.",
         impact="An attacker crafts a link that appears to originate from this application "
                "but redirects victims to an attacker-controlled site — used to support "
                "phishing and credential theft.",
         nist="SI-10"
         # No MITRE ATT&CK technique mapped deliberately: ATT&CK models an
         # adversary's intrusion-stage behaviour, and open redirect is a
         # weakness that *supports* a separate phishing technique rather than
         # being an intrusion technique itself.
         ),
    Rule("xss", "Cross-site scripting", "CWE-79",
         "A03:2021-Injection", "high", ("xss",),
         "User-controlled data reaches an HTML/DOM output sink.",
         "Contextually output-encode; avoid innerHTML / |safe / Html.Raw on untrusted data.",
         impact="Attacker-controlled input executes as script in another user's browser "
                "session — session/token theft or actions performed as that user.",
         nist="SI-10", mitre="T1190"),
    Rule("template-injection", "Server-side template injection", "CWE-1336",
         "A03:2021-Injection", "high", ("template-injection",),
         "User-controlled data reaches a template compiled from a string.",
         "Never build templates from input; pass data as template variables.",
         impact="Attacker-controlled input compiles as template logic on the server — "
                "typically equivalent to remote code execution.",
         nist="SI-10", mitre="T1190"),
    Rule("insecure-deserialization", "Insecure deserialization", "CWE-502",
         "A08:2021-Software and Data Integrity Failures", "high",
         ("insecure-deserialization",),
         "User-controlled data reaches an unsafe deserialisation API.",
         "Use a safe format (JSON) and schema validation; never unpickle/readObject untrusted bytes.",
         impact="Attacker-controlled bytes deserialize into live objects — a common path "
                "to remote code execution.",
         nist="SI-10", mitre="T1190"),
    Rule("weak-crypto", "Weak cryptography", "CWE-327",
         "A02:2021-Cryptographic Failures", "medium", ("weak-crypto",),
         "A broken or weak cryptographic primitive is used (MD5/SHA-1/DES/ECB).",
         "Use SHA-256+/bcrypt/argon2 for hashing; AES-GCM for encryption.", source_required=False,
         impact="Hashes or ciphertexts produced with this primitive can be feasibly cracked "
                "or forged, undermining the confidentiality/integrity they exist to provide.",
         nist="SC-13"
         # No MITRE ATT&CK technique mapped: this is a design weakness found
         # by static analysis, not an adversary behaviour observed during an
         # intrusion.
         ),
    Rule("llm-excessive-agency", "LLM agent tool missing identity check", "CWE-862",
         "LLM06:2025-Excessive Agency", "high", (),
         "An LLM-agent tool accepts a resource/user identifier as a tool-call argument with "
         "no check that it matches the caller's own authenticated identity — an attacker who "
         "can influence the agent's reasoning (prompt injection, or a hijacked "
         "Thought/Observation in a ReAct-style loop) can supply an arbitrary identifier and "
         "read another user's data, without touching an HTTP endpoint at all.",
         "Resolve the identifier from the authenticated session server-side; never let the "
         "LLM/tool-call arguments decide *whose* data a tool operates on. If an identifier "
         "argument is unavoidable, validate it equals the caller's own id before use.",
         source_required=False,
         impact="An attacker who influences the agent's reasoning can make the tool act on "
                "an arbitrary identifier, reading or modifying another user's data without "
                "ever touching an HTTP endpoint.",
         nist="AC-3"
         # No MITRE ATT&CK Enterprise technique mapped: MITRE's ML-specific
         # framework (ATLAS) is the better fit for LLM/agent attack classes,
         # but that's a distinct framework from ATT&CK Enterprise — not
         # conflated here rather than forced into an ATT&CK technique id.
         ),
    # No CWE mapped deliberately: MITRE has no crisp, widely-agreed CWE id for
    # "LLM prompt injection" as such (CWE-1039 is about ML classifier evasion,
    # not agent control-flow hijacking) — OWASP's LLM Top 10 is the framework
    # that actually names this, so that's the only mapping given.
    Rule("llm-prompt-injection-surface", "LLM agent trusts conversation/tool content", None,
         "LLM01:2025-Prompt Injection", "high", (),
         "The application wires a ReAct-style LLM agent executor to tool(s) with backend data "
         "access. Every agent framework of this shape reasons over prior conversation turns and "
         "tool observations with no cryptographic or schema-level boundary between system- and "
         "model/user-authored content — an attacker who controls any part of the input (a direct "
         "message, or content a tool later retrieves and re-feeds to the model) can inject fake "
         "Thought/Action/Observation text and redirect which tool is called and with what "
         "arguments. This is a structural property of the framework, not a specific misconfiguration.",
         "Enforce authorization and identity resolution in the tool/application layer, never via "
         "prompt instructions alone (see llm-excessive-agency). Treat every tool argument the LLM "
         "supplies as fully untrusted input, exactly like an HTTP parameter. Prefer structured/"
         "function-calling APIs with server-side argument validation, and monitor tool-call "
         "arguments for anomalies.",
         source_required=False,
         impact="Any content the model reasons over — a direct message, or data a tool later "
                "retrieves and re-feeds to it — can redirect which tool is invoked and with "
                "what arguments, turning a data-read into an attacker-directed action.",
         nist="SI-10"
         # No MITRE ATT&CK Enterprise technique mapped, for the same reason
         # as llm-excessive-agency above (ATLAS, not ATT&CK, is the matching
         # framework).
         ),
    # Structural correlation, not a taint rule — see its dedicated block in
    # `evaluate()` below. sink_categories left empty like the two LLM rules
    # above; this fires once per existing `sqli` finding, not via `_BY_SINK`.
    Rule("sqli-credential-exposure", "SQL injection reaching a credential-bearing schema",
         "CWE-200", "A02:2021-Cryptographic Failures", "critical", (),
         "An unparameterised SQL injection sink exists in a codebase whose schema also "
         "declares a credential-shaped column (password/token/secret/...) in another "
         "table — most SQL engines permit a UNION SELECT (or similar) from the same "
         "connection to read that column with no additional privilege check, even "
         "though the vulnerable query never references it.",
         "Parameterise the underlying query (see the paired sqli finding). "
         "Independently, apply least-privilege database credentials or a restricted "
         "view so the application's own DB user cannot read columns it has no "
         "legitimate need for — this contains the class of exposure even if another "
         "injection point appears elsewhere.",
         source_required=False,
         impact="An attacker can extend this injection point (e.g. a UNION SELECT) to "
                "read credential-shaped columns from unrelated tables in the same "
                "database, even though the vulnerable query itself never references "
                "them.",
         nist="IA-5"
         # No MITRE ATT&CK technique mapped: the entry vector is already captured
         # by the paired `sqli` finding's own T1190 mapping, and no single ATT&CK
         # Enterprise technique cleanly names "injection sink structurally
         # correlated with an unrelated schema's credential column" without
         # forcing a poor fit (T1552 concerns credentials in files/registries,
         # not exfiltration via an injected query).
         ),
]

_BY_SINK: dict[str, Rule] = {}
for _r in RULES:
    for _sc in _r.sink_categories:
        _BY_SINK[_sc] = _r


# ===========================================================================

_OPERATOR_SOURCES = ("environment", "cli-argument", "config-value")
#: values read back from the application's own database: attacker-controlled only if they could write the row first (second-order)
_STORED_SOURCES = ("stored-data",)


def evaluate(ctx: dict[str, Any]) -> list[Finding]:
    """`ctx` is the SecurityModel dict from securityscan.py."""
    findings: list[Finding] = []

    endpoints = {e["handler"]: e for e in ctx.get("endpoints", [])}
    authz_syms = {a.get("symbol") for a in ctx.get("auth_points", [])
                  if a["kind"] in ("authorization", "role-check", "ownership-check", "guard")}
    authz_eps = {a.get("endpoint") for a in ctx.get("auth_points", []) if a.get("endpoint")}
    tests_cover = set()
    for t in ctx.get("tests", []):
        tests_cover.update(t.get("covers", []))

    # -- flow-based rules ------------------------------------------
    flow_findings: list[Finding] = []
    for p in ctx.get("data_flow_paths", []):
        rule = _BY_SINK.get(p["sink_category"])
        if rule is None:
            continue
        sink_step = p["steps"][-1]
        src_step = p["steps"][0]
        enclosing = sink_step.get("symbol")
        reaches_ep = bool(src_step.get("kind") == "param") or any(
            s.get("kind") == "param" for s in p["steps"])
        no_authz = enclosing not in authz_syms
        test_present = enclosing in tests_cover
        conf = score(
            source_identified=True, sink_identified=True,
            complete_path=(p["certainty"] in ("proven", "likely")),
            no_sanitizer=not p["sanitized"],
            no_authorization=no_authz, reaches_endpoint=reaches_ep,
            test_present=test_present, hops=p["hops"], certainty=p["certainty"],
        )
        severity = rule.severity
        status = "reported"
        reasoning = (f"{p['source_category']} flows to {p['sink_category']} "
                     f"({p['certainty']}, {p['hops']} inter-procedural hop(s)).")
        # a "possible" flow with no proven attacker source (e.g. dynamically
        # built SQL string, source unknown) is downgraded one severity level.
        if p["certainty"] == "possible" and not reaches_ep:
            severity = _down(severity)
            reasoning += (" Source is not proven attacker-controlled; reported as a "
                          "dynamic-query-construction lead for review.")
        # environment variables and CLI arguments are set by whoever operates
        # the process, not by a remote attacker — a flow that starts there is
        # a hygiene lead (worth a look if the process runs with elevated
        # privilege on someone else's behalf), not a remotely-exploitable
        # finding. Confirmed noise source on a real repo: ~25 "path-traversal"
        # /"command-injection" findings whose only source was process.env or
        # sys.argv. Downgraded to low (so it lands in the report's
        # Observations), never dropped.
        # `JSON.parse(...)`/`json.loads(...)` says how a value was decoded, not
        # where it came from: a config manifest read from local disk and a
        # WebSocket message decode identically. Without a proven request origin
        # the flow is capped at medium rather than reported as high.
        if p["source_category"] == "deserialized-input" and severity in ("critical", "high"):
            severity = "medium"
            reasoning += (" The source is a decoded JSON value of unproven provenance "
                          "(a local file and a network message look identical to this "
                          "engine), so severity is capped at medium.")
        if p["source_category"] in _STORED_SOURCES and severity in ("critical", "high"):
            severity = "medium"
            reasoning += (" The source is a value read back from the database: exploitable only if an attacker can write that "
                          "row first (second-order injection), so severity is capped at medium. Check who can write it.")
        if p["source_category"] in _OPERATOR_SOURCES:
            severity = "low"
            reasoning += (f" The source ({p['source_category']}) is set by whoever operates "
                          "the process, not by a remote attacker — recorded as a hygiene "
                          "lead rather than a remotely-exploitable finding.")
        if p["sanitized"]:
            severity = "low"
            status = "suppressed"
            conf = round(conf * 0.4, 3)
            reasoning += (f" A sanitiser (`{p.get('sanitizer')}`) was detected on the "
                          f"path — reported for audit only.")
        f = Finding(
            rule_id=rule.id, title=rule.name, severity=severity, confidence=conf,
            cwe=rule.cwe, owasp=rule.owasp, file=sink_step["file"],
            line=sink_step["line"], language=_lang_of(ctx, sink_step["file"]),
            message=f"{rule.name}: {rule.description}",
            reasoning=reasoning, remediation=rule.remediation,
            impact=rule.impact, nist=rule.nist, mitre=rule.mitre,
            endpoint=_ep_key(endpoints.get(enclosing) or _ep_for_symbol(ctx, enclosing)),
            source=p["source_category"], sink=p["sink_category"],
            flow_id=p["id"],
            evidence=[f"{s['file']}:{s['line']} — {s['kind']}: {s['expr'][:80]}"
                      for s in p["steps"]],
            related_tests=[t["id"] for t in ctx.get("tests", [])
                           if enclosing in t.get("covers", [])],
            status=status,
        ).finalize()
        flow_findings.append(f)
    findings.extend(_merge_same_sink(flow_findings))

    # -- structural rule: weak crypto (no taint needed) -----------
    for loc in ctx.get("security_locations", []):
        if loc["subcategory"] == "weak-crypto":
            findings.append(Finding(
                rule_id="weak-crypto", title="Weak cryptography", severity="medium",
                confidence=score(sink_identified=True, base=0.15, certainty="likely"),
                cwe="CWE-327", owasp="A02:2021-Cryptographic Failures",
                file=loc["file"], line=loc["line"], language=loc.get("language", ""),
                message="Weak or broken cryptographic primitive in use.",
                reasoning="Static match on a known-weak algorithm identifier.",
                remediation=_BY_SINK["weak-crypto"].remediation,
                impact=_BY_SINK["weak-crypto"].impact, nist=_BY_SINK["weak-crypto"].nist,
                mitre=_BY_SINK["weak-crypto"].mitre,
                sink="weak-crypto",
                evidence=[f"{loc['file']}:{loc['line']} — {loc['evidence']}"],
            ).finalize())

    # -- structural rule: hardcoded secret -----------------------
    for s in ctx.get("secrets", []):
        findings.append(Finding(
            rule_id="hardcoded-secret", title="Hardcoded secret", severity="high",
            confidence=round(min(0.95, 0.45 + s.get("entropy", 0) / 12), 3),
            cwe="CWE-798", owasp="A07:2021-Identification and Authentication Failures",
            file=s["file"], line=s["line"], language="",
            message=f"Possible hardcoded {s['kind']} committed to the repository.",
            reasoning="Regex + entropy match on a credential-shaped literal.",
            remediation="Move the secret to a secrets manager / env var; rotate the exposed value.",
            impact="Anyone with repository read access — including through git history — can "
                   "extract and reuse this credential to access the associated system as if "
                   "they were the application.",
            nist="IA-5", mitre="T1552",
            evidence=[f"{s['file']}:{s['line']} — {s['evidence']}"],
        ).finalize())

    # -- structural rule: missing authorization / IDOR-lite -----
    for e in ctx.get("endpoints", []):
        if not _has_id_param(e["path"]):
            continue
        handler = e["handler"]
        if handler in authz_syms or _ep_key(e) in authz_eps:
            continue
        # require evidence the handler actually touches a resource
        touches_db = any(o.get("symbol") == handler for o in ctx.get("db_operations", [])) \
            or any(handler and handler in (s.get("symbol") or "")
                   for s in ctx.get("security_locations", [])
                   if s["subcategory"] == "sql-execution")
        reachable_db = handler in ctx.get("_handlers_reaching_db", set())
        if not (touches_db or reachable_db):
            continue
        conf = score(reaches_endpoint=True, no_authorization=True,
                     sink_identified=touches_db or reachable_db, base=0.15,
                     certainty="likely")
        findings.append(Finding(
            rule_id="missing-authorization", title="Missing function-level authorization",
            severity="medium", confidence=conf, cwe="CWE-862",
            owasp="A01:2021-Broken Access Control",
            file=e["file"], line=e["line"], language=e["language"],
            message=(f"Endpoint `{e['method']} {e['path']}` takes a resource identifier "
                     f"and performs a resource lookup, but no authorization check was "
                     f"detected on its handler."),
            reasoning="Parameterised route + resource access + zero detected authz points "
                      "on the handler.",
            remediation="Verify the caller is authenticated and owns / may access the "
                        "referenced resource before returning it.",
            impact="Any caller can view or modify another user's or tenant's resource by "
                   "supplying its identifier — a classic IDOR.",
            # No MITRE ATT&CK technique mapped: ATT&CK models intrusion-stage
            # adversary behaviour, not the missing server-side check itself.
            nist="AC-3",
            endpoint=_ep_key(e), source="http-parameter", sink="broken-access-control",
            evidence=[f"{e['file']}:{e['line']} — {e['method']} {e['path']} -> {handler}",
                      "no auth_point associated with this handler/endpoint"],
        ).finalize())

    # -- structural rule: LLM agent tool missing identity check (excessive agency) --
    llm_rule = next(r for r in RULES if r.id == "llm-excessive-agency")
    for e in ctx.get("endpoints", []):
        if e.get("framework") != "langchain-tool":
            continue
        handler = e["handler"]
        if handler in authz_syms or _ep_key(e) in authz_eps:
            continue
        params = ctx.get("_handler_params", {}).get(handler, [])
        id_param = next((p for p in params if _looks_like_id_param(p)), None)
        if not id_param:
            continue
        conf = score(reaches_endpoint=True, no_authorization=True, sink_identified=False,
                     base=0.2, certainty="likely")
        findings.append(Finding(
            rule_id=llm_rule.id, title=llm_rule.name, severity=llm_rule.severity,
            confidence=conf, cwe=llm_rule.cwe, owasp=llm_rule.owasp,
            file=e["file"], line=e["line"], language=e["language"],
            message=(f"Agent tool `{e['path']}` (handler `{handler}`) takes `{id_param}` as "
                     f"a tool-call argument and uses it to look up data, with no check that "
                     f"it matches the current user's own identity."),
            reasoning="LLM-agent tool endpoint + resource-identifier-shaped parameter + "
                      "zero detected authorization points on the handler. Static analysis "
                      "cannot see the natural-language prompt-injection delivery mechanism; "
                      "this flags the missing server-side check that would stop it.",
            remediation=llm_rule.remediation,
            impact=llm_rule.impact, nist=llm_rule.nist, mitre=llm_rule.mitre,
            endpoint=_ep_key(e), source="llm-tool-parameter",
            sink="broken-access-control",
            evidence=[f"{e['file']}:{e['line']} — tool `{e['path']}` -> {handler}({id_param})",
                      "no auth_point associated with this handler/endpoint"],
        ).finalize())

    # -- structural rule: LLM agent trusts conversation/tool content --------
    # Fires once per detected agent-executor construction, but only when the
    # repo actually wires it to a tool with backend data access — an agent
    # executor with no data-touching tools has nothing worth hijacking.
    pi_rule = next(r for r in RULES if r.id == "llm-prompt-injection-surface")
    tool_eps = [e for e in ctx.get("endpoints", []) if e.get("framework") == "langchain-tool"]
    data_touching = [
        e for e in tool_eps
        if e["handler"] in ctx.get("_handlers_reaching_db", set())
        or any(o.get("symbol") == e["handler"] for o in ctx.get("db_operations", []))
        or ctx.get("_handler_params", {}).get(e["handler"])  # has any argument at all
    ]
    for ex in ctx.get("_agent_executors", []):
        if not data_touching:
            continue
        findings.append(Finding(
            rule_id=pi_rule.id, title=pi_rule.name, severity=pi_rule.severity,
            confidence=score(sink_identified=True, base=0.25, certainty="likely"),
            cwe=pi_rule.cwe, owasp=pi_rule.owasp,
            file=ex["file"], line=ex["line"], language="python",
            message=(f"This agent ({ex['expr']}) drives {len(tool_eps)} tool(s) — "
                     f"{', '.join(e['path'] for e in tool_eps)} — through a ReAct-style loop "
                     f"with no protection against injected Thought/Action/Observation content."),
            reasoning=pi_rule.description,
            remediation=pi_rule.remediation,
            impact=pi_rule.impact, nist=pi_rule.nist, mitre=pi_rule.mitre,
            evidence=[f"{ex['file']}:{ex['line']} — {ex['expr']}"] + [
                f"{e['file']}:{e['line']} — tool `{e['path']}` -> {e['handler']}"
                for e in tool_eps],
        ).finalize())

    # -- structural rule: SQLi sink correlated with a credential-bearing schema --
    # Not a taint rule: fires once per already-reported `sqli` finding when the
    # codebase separately declares a credential-shaped schema column anywhere —
    # the injection can plausibly reach it (e.g. UNION SELECT) even though the
    # vulnerable query itself never references that table.
    cred_cols = ctx.get("schema_credential_columns", [])
    if cred_cols:
        cred_rule = next(r for r in RULES if r.id == "sqli-credential-exposure")
        cols_desc = ", ".join(sorted({f"{c['table']}.{c['column']}" for c in cred_cols})[:5])
        for f in [f for f in findings if f.rule_id == "sqli" and f.status == "reported"]:
            findings.append(Finding(
                rule_id=cred_rule.id, title=cred_rule.name, severity=cred_rule.severity,
                confidence=round(f.confidence * 0.85, 3),
                cwe=cred_rule.cwe, owasp=cred_rule.owasp,
                file=f.file, line=f.line, language=f.language,
                message=(f"This SQL injection point can plausibly be extended (e.g. a "
                         f"UNION SELECT) to read credential-shaped column(s) declared "
                         f"elsewhere in the schema: {cols_desc}."),
                reasoning="Structural correlation: an unparameterised SQL sink exists in a "
                          "codebase that also declares a credential-shaped schema column — "
                          "most SQL engines permit cross-table UNION SELECT from the same "
                          "connection with no additional privilege check.",
                remediation=cred_rule.remediation, impact=cred_rule.impact,
                nist=cred_rule.nist, mitre=cred_rule.mitre,
                endpoint=f.endpoint, source=f.source, sink=f.sink, flow_id=f.flow_id,
                evidence=[f"{f.file}:{f.line} — unparameterised SQL sink (see finding {f.id})"]
                         + [f"{c['file']}:{c['line']} — table `{c['table']}` declares "
                            f"column `{c['column']}`" for c in cred_cols[:5]],
            ).finalize())

    findings.sort(key=lambda f: (-SEV_ORDER.index(f.severity), -f.confidence))
    return findings


# -- helpers ------------------------------------------------------------

def _merge_same_sink(flow_findings: list[Finding]) -> list[Finding]:
    """Multiple data-flow paths can converge on the exact same sink call
    (same rule, same file:line) — that's one dangerous call reachable via
    several attacker-controlled entry points, not several distinct
    vulnerabilities, and reporting one near-identical row per path is noise,
    not evidence. Collapse each such group to its highest-confidence,
    least-suppressed finding, noting the other paths' source categories in
    its evidence rather than repeating the row.

    Deliberately scoped to flow-based findings only: a structural finding
    (e.g. `missing-authorization`) sharing a line with another is usually a
    *different* entity that happens to share a source line — two HTTP
    methods declared on one Flask route decorator, for instance — and
    merging those would hide that both are independently exposed."""
    groups: dict[tuple[str, str, int], list[Finding]] = {}
    order: list[tuple[str, str, int]] = []
    for f in flow_findings:
        key = (f.rule_id, f.file, f.line)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    out: list[Finding] = []
    for key in order:
        group = groups[key]
        if len(group) == 1:
            out.append(group[0])
            continue
        group.sort(key=lambda f: (f.status == "suppressed", -f.confidence))
        primary, others = group[0], group[1:]
        other_sources = sorted({o.source for o in others if o.source} - {primary.source})
        primary.evidence.append(
            f"{len(others)} additional incoming path(s) reach this same sink"
            + (f" (also from: {', '.join(other_sources)})" if other_sources else "") + ".")
        out.append(primary)
    return out


def _lang_of(ctx, file: str) -> str:
    return ctx.get("_lang_by_file", {}).get(file, "")


def _ep_key(e) -> str | None:
    return f"{e['method']} {e['path']}" if e else None


def _ep_for_symbol(ctx, sym):
    if not sym:
        return None
    for e in ctx.get("endpoints", []):
        if e["handler"] == sym or sym.endswith("." + e["handler"]):
            return e
    return None


def _has_id_param(path: str) -> bool:
    import re
    return bool(re.search(r"[:{<]\s*\w*(id|pk|uuid|slug|key|name)\b|/:\w+|/<\w+>", path, re.I))


_ID_WORDS = {"id", "pk", "uuid", "slug"}


def _looks_like_id_param(name: str) -> bool:
    """A bare parameter name shaped like a resource/user identifier
    (`userId`, `user_id`, `accountId`, `pk`, `uuid`, ...) — the tool-call
    equivalent of `_has_id_param`'s URL-path check, but for a function
    signature with no URL to inspect. Splits camelCase/snake_case and checks
    only the *last* word, so `valid`/`paid`/`grid` (end in "id" as plain text
    but aren't identifier-shaped) don't false-positive."""
    import re
    if name in ("self", "cls"):
        return False
    words = re.findall(r"[A-Za-z][a-z0-9]*", name)
    return bool(words) and words[-1].lower() in _ID_WORDS
