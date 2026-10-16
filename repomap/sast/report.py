"""Agentic SAST reports: the human-readable attack-path report, JSON, SARIF 2.1.0 and a standalone HTML page.

Reports never contain prompts, transcripts or API keys; free text is passed through `scrub` before it is
written.
"""
from __future__ import annotations

import html
import json

from .coverage import format_ledger
from .lead import ScanResult
from .providers import scrub
from .schema import CONFIRMED, AgentFinding

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _flow(f: AgentFinding) -> list[str]:
    out = []
    for i, step in enumerate(f.attack_path):
        out.append(f"        {step}")
        if i < len(f.attack_path) - 1:
            out.append("                ↓")
    return out


def render_text(result: ScanResult, findings: list[AgentFinding] | None = None) -> str:
    findings = result.findings if findings is None else findings
    lines = ["AGENTIC SAST REPORT", "===================", ""]
    m = result.metrics
    lines.append(f"{len(findings)} finding(s) shown · confirmed {m.get('confirmed', 0)} · likely {m.get('likely', 0)} · "
                 f"uncertain {m.get('uncertain', 0)} · rejected {m.get('rejected', 0)} · "
                 f"{m.get('steps', 0)} model turns, {m.get('tool_calls', 0)} tool calls, "
                 f"{m.get('tokens_in', 0) + m.get('tokens_out', 0)} tokens, {m.get('seconds', 0)}s")
    lines.append(f"Models: reasoning={result.router.get('reasoning')}  fast={result.router.get('fast')}"
                 + ("  (local only: no source left this machine)" if result.router.get("local_only") else ""))
    if "native_candidates" in m:
        lines.append(f"Native candidates {m['native_candidates']} (confirmed by the agent {m['native_confirmed']}, dismissed with "
                     f"evidence {m['native_dismissed']}, not reviewed {m['native_unreviewed']}) · agent-discovered "
                     f"{m['ai_discovered']} ({m['ai_discovered_confirmed']} confirmed) · surfaces {m['surfaces']} "
                     f"({m['items_investigated']} investigated, {m['items_unresolved']} unresolved)")
    lines.append("")
    for f in findings:
        lines += [f"Finding: {f.title}", "", f"Severity: {f.severity.upper()}", f"Confidence: {f.confidence:.2f}"
                  f"   Verdict: {f.verdict}", f"Category: {f.category}", ""]
        if f.attack_path:
            lines += ["Attack path:", ""] + _flow(f) + [""]
        if f.attacker_controlled:
            lines += ["Attacker-controlled:", f"        {f.attacker_controlled}", ""]
        if f.security_invariant:
            lines += ["Expected security control:", f"        {f.security_invariant}", ""]
        lines += ["Observed:", f"        {f.description}", ""]
        if f.exploitability:
            lines += ["Exploitability:", f"        {f.exploitability}", ""]
        if f.security_control_missing is not None or f.exploitability_confidence is not None:
            lines += ["Control gap vs exploitability:",
                      f"        security control missing: {f.security_control_missing}   "
                      f"exploitability confidence: {f.exploitability_confidence}"]
            if f.deployment_assumptions:
                lines += ["        deployment assumptions: " + "; ".join(f.deployment_assumptions)]
            lines.append("")
        lines += ["Impact:", f"        {f.impact or 'not stated'}", "", "Evidence:"]
        for e in f.evidence:
            mark = "✓" if e.verified else "✗"
            lines.append(f"        {mark} file: {e.file}  lines: {e.start_line}-{e.end_line or e.start_line}"
                         + (f"  symbol: {e.symbol}" if e.symbol else "") + (f"\n          {e.reason}" if e.reason else ""))
        if f.recommendation:
            lines += ["", "Recommendation:", f"        {f.recommendation}"]
        lines += ["", "Verification:", f"        {f.verification}"]
        if f.limitation:
            lines += ["", "STATIC ANALYSIS LIMITATION:", f"        {f.limitation}"]
        if f.sources:
            lines += ["", f"Reported by: {', '.join(f.sources)}"]
        lines += ["", "-" * 72, ""]
    for a in result.analysts:
        if a["limit_hit"]:
            lines.append(f"note: {a['analyst']} stopped at the {a['limit_hit']} limit")
    if result.ledger:
        lines += ["", format_ledger(result.ledger)]
    pending = [c for c in result.candidates if c["status"] in ("unreviewed", "uncertain")]
    if pending:
        lines += ["", "Native candidates the agent did not settle (leads, not findings):"]
        lines += [f"  {c['id']} {c['rule']} {c['file']}:{c['line']} {c['title'][:80]} [{c['status']}]" for c in pending[:40]]
    return scrub("\n".join(lines))


def to_json(result: ScanResult, findings: list[AgentFinding] | None = None) -> str:
    findings = result.findings if findings is None else findings
    return scrub(json.dumps({"tool": "repomap-agentic-sast", "manifest": result.manifest, "metrics": result.metrics,
                             "notes": result.notes, "ledger": result.ledger, "native_candidates": result.candidates, "work_items": result.items, "pre_merge": result.pre_merge, "merge_decisions": result.merge_decisions, "analysts": [{k: v for k, v in a.items() if k not in ("plan", "transcript", "states")}
                                                                for a in result.analysts],
                             "findings": [f.as_dict() for f in findings]}, indent=2, ensure_ascii=False))


def to_sarif(result: ScanResult, findings: list[AgentFinding] | None = None) -> str:
    findings = result.findings if findings is None else findings
    rules, results = {}, []
    for f in findings:
        rid = f"agentic/{(f.category or 'general').replace(' ', '-')}"
        rules.setdefault(rid, {"id": rid, "name": f.category or "general", "shortDescription": {"text": f.category or "general"}})
        loc = [{"physicalLocation": {"artifactLocation": {"uri": e.file},
                                     "region": {"startLine": max(e.start_line, 1), "endLine": max(e.end_line or e.start_line, 1)}}}
               for e in f.evidence[:1]]
        res = {"ruleId": rid, "level": _SARIF_LEVEL.get(f.severity, "warning"),
               "message": {"text": f"{f.title}. {f.description}"[:1500]}, "locations": loc,
               "properties": {"confidence": f.confidence, "verdict": f.verdict, "severity": f.severity,
                              "attackPath": f.attack_path, "impact": f.impact, "securityInvariant": f.security_invariant,
                              "verification": f.verification, "recommendation": f.recommendation,
                              "evidence": [{"file": e.file, "startLine": e.start_line, "endLine": e.end_line,
                                            "symbol": e.symbol, "reason": e.reason, "verified": e.verified}
                                           for e in f.evidence]}}
        if len(f.evidence) > 1:
            res["relatedLocations"] = [{"physicalLocation": {"artifactLocation": {"uri": e.file},
                                                             "region": {"startLine": max(e.start_line, 1)}},
                                        "message": {"text": e.reason[:200]}} for e in f.evidence[1:6]]
        if f.attack_path and len(f.attack_path) > 1:
            res["codeFlows"] = [{"threadFlows": [{"locations": [{"location": {"message": {"text": s}}} for s in f.attack_path]}]}]
        results.append(res)
    return scrub(json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                             "runs": [{"tool": {"driver": {"name": "RepoMap Agentic SAST", "informationUri": "https://github.com/",
                                                           "rules": list(rules.values())}}, "results": results}]}, indent=2))


def to_html(result: ScanResult, findings: list[AgentFinding] | None = None) -> str:
    findings = result.findings if findings is None else findings
    e = html.escape
    cards = []
    for f in findings:
        ev = "".join(f"<li><code>{e(x.file)}:{x.start_line}-{x.end_line or x.start_line}</code> "
                     f"{'✓' if x.verified else '✗'} {e(x.reason)}</li>" for x in f.evidence)
        path = " → ".join(e(s) for s in f.attack_path)
        cards.append(f"<section class='f {e(f.severity)}'><h2>{e(f.title)} <small>{e(f.severity)} · {e(f.verdict)} · "
                     f"{f.confidence:.2f}</small></h2><p>{e(f.description)}</p>"
                     + (f"<p><b>Attack path</b><br>{path}</p>" if path else "")
                     + (f"<p><b>Invariant</b> {e(f.security_invariant)}</p>" if f.security_invariant else "")
                     + f"<p><b>Impact</b> {e(f.impact)}</p><ul>{ev}</ul>"
                     f"<p><b>Recommendation</b> {e(f.recommendation)}</p><p class='v'>{e(f.verification)}</p></section>")
    m = result.metrics
    body = (f"<h1>Agentic SAST report</h1><p>{len(findings)} findings · {m.get('steps', 0)} model turns · "
            f"{m.get('tokens_in', 0) + m.get('tokens_out', 0)} tokens · {e(str(result.router.get('reasoning')))}</p>" + "".join(cards))
    return scrub("<!doctype html><meta charset=utf-8><title>Agentic SAST report</title><style>"
                 "body{font:15px/1.5 system-ui;max-width:900px;margin:2rem auto;padding:0 1rem}"
                 ".f{border-left:5px solid #888;padding:.5rem 1rem;margin:1rem 0;background:#fafafa}"
                 ".critical,.high{border-color:#c0392b}.medium{border-color:#e67e22}.low{border-color:#2980b9}"
                 "small{font-weight:normal;color:#555}.v{color:#555;font-size:13px}code{background:#eee;padding:0 3px}"
                 "</style>" + body)
