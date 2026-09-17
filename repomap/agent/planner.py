"""Objective → investigation plan.

Deterministic plan templates per objective family. Each step names a tool (or an
internal routine) and a short intent. The investigator may prune/reorder steps
as evidence accumulates; an optional LLM can re-rank candidates within a step.
"""
from __future__ import annotations

import re

_FAMILIES = {
    "llm-agent-attack-chain": [
        ("get_endpoints", "enumerate agent tools (framework=langchain-tool) and HTTP endpoints"),
        ("get_findings", "pull deterministic findings: excessive-agency, injection, prompt-injection surface"),
        ("_hypothesise_llm_attack_chain", "correlate excessive-agency + injection (+ prompt-"
                                         "injection-surface) findings into one attack-chain hypothesis"),
        ("_gather_evidence", "collect handler snippets"),
        ("_validate", "re-verify every constituent finding still resolves on disk"),
    ],
    "broken-access-control": [
        ("get_endpoints", "enumerate the HTTP attack surface"),
        ("get_authorization_points", "locate authorization / ownership checks"),
        ("get_database_operations", "locate resource lookups"),
        ("get_findings", "pull deterministic missing-authorization findings"),
        ("_hypothesise_idor", "form IDOR / missing-authz hypotheses per id-endpoint"),
        ("_gather_evidence", "collect handler snippets + authz/db facts"),
        ("_validate", "deterministically verify each hypothesis"),
    ],
    "injection": [
        ("get_security_locations", "map sources and sinks"),
        ("find_source_sink_paths", "pull tainted source→sink data-flow paths"),
        ("get_findings", "pull deterministic injection findings"),
        ("_hypothesise_flows", "form one hypothesis per unsanitised path"),
        ("_gather_evidence", "collect the full flow + snippets"),
        ("_validate", "verify source, sink and connecting steps exist"),
    ],
    "secrets": [
        ("get_secrets", "list redacted secret candidates"),
        ("get_findings", "pull deterministic hardcoded-secret findings"),
        ("_hypothesise_secrets", "form one hypothesis per candidate"),
        ("_gather_evidence", "snippet the surrounding lines"),
        ("_validate", "confirm the literal is committed and not a placeholder"),
    ],
    "ssrf": [
        ("get_external_services", "list outbound HTTP calls"),
        ("find_source_sink_paths", "pull input→ssrf paths"),
        ("get_findings", "pull deterministic SSRF findings"),
        ("_hypothesise_flows", "one hypothesis per path"),
        ("_gather_evidence", "flow + snippets"),
        ("_validate", "verify the flow"),
    ],
    "general-audit": [
        ("get_findings", "pull every deterministic finding"),
        ("_hypothesise_findings", "wrap each reported finding as a hypothesis"),
        ("_gather_evidence", "attach evidence + snippets"),
        ("_validate", "re-verify each finding's evidence chain"),
    ],
    "business-logic": [
        ("get_endpoints", "enumerate the application's state-changing/external-effect surface"),
        ("get_authorization_points", "locate authorization / ownership checks"),
        ("get_database_operations", "locate resource writes"),
        ("get_external_services", "locate outbound calls (payment, notification, webhook, ...)"),
        ("_hypothesise_business_logic", "assemble Auth -> Endpoint -> Function -> DB/External "
                                        "flow per endpoint as a review lead — there is no "
                                        "deterministic ground truth for a business-rule "
                                        "violation, so this never confirms or rejects, only "
                                        "flags the flow shape and the concrete gaps to check"),
        ("_gather_evidence", "collect handler snippets"),
        ("_validate", "confirm the endpoint/handler still resolves on disk"),
    ],
}

_KEYWORDS = {
    # checked before "injection" — "prompt injection" would otherwise match
    # the generic injection family's bare "inject" substring first.
    "llm-agent-attack-chain": r"prompt inject|llm agent|react hijack|excessive agency|"
                              r"agent tool|tool.call|jailbreak|attack chain|thought.action|"
                              r"observation inject",
    "broken-access-control": r"broken access|idor|access control|authoriz|ownership|"
                             r"privilege|forbidden|insecure direct object",
    "injection": r"inject|sqli|sql injection|command inject|rce|xss|template inject|eval|"
                 r"deserializ",
    "secrets": r"secret|credential|api key|hardcoded|token|password",
    "ssrf": r"ssrf|server.side request|outbound request|url fetch",
    "business-logic": r"business logic|business.rule|state transition|state machine|"
                      r"workflow|race condition|toctou|replay attack|idempotenc|"
                      r"price manipulat|discount|coupon|step.skip|sequence.*(bypass|skip)",
}


def classify(objective: str) -> str:
    o = objective.lower()
    for fam, rx in _KEYWORDS.items():
        if re.search(rx, o):
            return fam
    return "general-audit"


def plan(objective: str) -> list[dict]:
    fam = classify(objective)
    return [{"step": i + 1, "action": a, "intent": intent, "family": fam}
            for i, (a, intent) in enumerate(_FAMILIES[fam])]
