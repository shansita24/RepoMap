"""Security Analysis Report (Markdown) from a model that has a ``security`` block.

Structure follows a real professional security-review report as closely as
RepoMap's deterministic engine can honestly back: a findings section with a
rich per-finding template (Location / Frameworks / Confidence / Entry point /
Path / Impact / Evidence / Remediation), an Observations section for
low-confidence/suppressed leads, and reference material (attack surface,
auth points, dependencies, secrets, the security graph) as an appendix.

Fields that would require judgment RepoMap cannot ground — an effort
estimate, an "owner area," a per-finding verification step, a Confirmed/
Probable/Unconfirmed verdict distinct from the existing confidence score —
are deliberately **omitted**, not guessed at. See docs/security-rules.md and
docs/limitations.md for what the confidence score does and doesn't mean.

An Executive summary narrative and an Attack chains section are produced
**only** when an LLM is configured (`narrate=` an `agent.llm.LLM` other than
`NullLLM`) — both require synthesising a story across findings, which is
reasoning, not pattern matching. The LLM is handed only the deterministic
findings already in this report and is instructed to reference nothing else;
see `_narrate_summary`/`_narrate_chains`.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

_SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "info": "·"}
_SEV_ORDER = ("critical", "high", "medium", "low", "info")

#: mirrors `model.Finding.band` — that property is never itself serialised
#: into the JSON/dict form this module reads, so it's recomputed here from
#: the one field that is: confidence.
_BAND_CUTS = (0.81, "very-high"), (0.61, "high"), (0.31, "medium")


def _band(confidence: float) -> str:
    for cut, name in _BAND_CUTS:
        if confidence >= cut:
            return name
    return "low"


def write_security_markdown(model: dict[str, Any], out: Path, *, narrate=None) -> None:
    """`narrate`: an `agent.llm.LLM`. Omit (or pass `NullLLM()`/`None`) for a
    fully deterministic report — the default, and what every other command
    in RepoMap does unless a real provider is explicitly configured."""
    repo = model["repository"]
    sec = model.get("security") or {}
    summ = sec.get("summary", {})
    all_reported = [f for f in sec.get("findings", []) if f["status"] == "reported"]
    # only critical/high/medium get a full per-finding write-up, matching a
    # real review's own practice of reserving that weight for real severity
    # tiers; low/info severity (mostly scanner boilerplate — e.g. Bandit's
    # "assert used") goes to Observations alongside sanitiser-suppressed
    # leads, as a compact one-liner instead of drowning the report.
    ranked = sorted(
        (f for f in all_reported if f["severity"] in ("critical", "high", "medium")),
        key=lambda f: (_SEV_ORDER.index(f["severity"]), -f["confidence"]))
    minor = [f for f in all_reported if f["severity"] in ("low", "info")]
    reported, ids = _group_findings(ranked)

    L: list[str] = []
    w = L.append

    w(f"# Security Review — `{repo['name']}`")
    w("")
    w(f"**Target:** `{repo['root']}`" + (f" @ `{repo['commit']}`" if repo.get("commit") else ""))
    w(f"**Scope:** {_scope_line(model)}")
    w(f"**Date:** {model['analysis'].get('generated_at', '?')[:10]}  "
      f"**Method:** {_method_line(sec)}")
    oos = _out_of_scope_line(model)
    if oos:
        w(f"**Out of scope:** {oos}")
    w("")
    w("---")
    w("")

    suppressed = [f for f in sec.get("findings", []) if f["status"] == "suppressed"]
    _executive_summary(w, sec, summ, reported, len(minor), len(suppressed), narrate)
    if narrate is not None and not _is_null(narrate):
        _priority_actions(w, reported, ids, narrate)
        _attack_chains(w, reported, ids, narrate)

    w("## Findings")
    w("")
    if not reported:
        w("_No findings._")
        w("")
    for f in reported:
        _finding_block(w, f, sec, ids[f["id"]])

    _observations(w, sec, minor)

    w("---")
    w("")
    w("## Appendix")
    w("")
    _attack_surface(w, sec)
    _auth(w, sec)
    _data_flow(w, sec)
    _dependencies(w, sec)
    _secrets(w, sec)
    _external(w, sec, summ)
    _graph(w, sec)
    _limitations(w)
    _metadata(w, sec)

    out.write_text("\n".join(L) + "\n", encoding="utf-8")


def _group_findings(ranked: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """Collapse findings that share (rule_id, file) into one entry listing every
    line — 20 near-identical "path traversal" blocks for one file are one
    problem to read and fix, and a real review merges the same way. The paired
    `sqli-credential-exposure` finding (same file:line as its `sqli`) is folded
    into that `sqli` as a note instead of getting its own block. Every member
    finding's id maps to its group's F-NN so narration can still cite it. The
    underlying security.json is untouched — this is presentation only."""
    cred = {(f["file"], f["line"]): f for f in ranked if f["rule_id"] == "sqli-credential-exposure"}
    order: list[tuple[str, str]] = []
    groups: dict[tuple[str, str], list[dict]] = {}
    for f in ranked:
        if f["rule_id"] == "sqli-credential-exposure":
            continue
        # every Checkov check on one file is one hardening review of that file
        key = (("checkov:*" if f["rule_id"].startswith("checkov:") else f["rule_id"]), f["file"])
        if key not in groups:
            order.append(key)
            groups[key] = []
        groups[key].append(f)
    out: list[dict] = []
    ids: dict[str, str] = {}
    for i, key in enumerate(order):
        members = sorted(groups[key], key=lambda m: m["line"])
        rep = dict(members[0])
        rep["_lines"] = sorted({m["line"] for m in members})
        rep["_members"] = len(members)
        seen: set[str] = set()
        ev: list[str] = []
        for m in members:
            for e in m["evidence"]:
                if e not in seen:
                    seen.add(e)
                    ev.append(e)
        if key[0] == "checkov:*" and len({m["rule_id"] for m in members}) > 1:
            rep["title"] = f"{len({m['rule_id'] for m in members})} infrastructure hardening checks failed"
            rep["rule_id"] = "checkov (" + ", ".join(sorted({m["rule_id"].split(":", 1)[1] for m in members})) + ")"
            ev = [f"{m['rule_id'].split(':', 1)[1]} — {m['title']}" for m in members]
            rep["remediation"] = " ".join(dict.fromkeys(m["remediation"] for m in members
                                                        if m["remediation"]))[:600]
            rep["_lines"] = []
        rep["evidence"] = ev[:12] + ([f"… (+{len(ev) - 12} more evidence lines)"]
                                      if len(ev) > 12 else [])
        notes = [cred[(m["file"], m["line"])]["message"] for m in members
                 if (m["file"], m["line"]) in cred]
        if notes:
            rep["impact"] = (rep.get("impact") or "") + (" " if rep.get("impact") else "") + notes[0]
        out.append(rep)
        fid = f"F-{i+1:02d}"
        for m in members:
            ids[m["id"]] = fid
        ids[rep["id"]] = fid
    return out, ids


def _is_null(llm) -> bool:
    return getattr(llm, "name", "") == "null"


# ---------------------------------------------------------------------------
# header
# ---------------------------------------------------------------------------

def _scope_line(model: dict[str, Any]) -> str:
    langs = ", ".join(f"{l['language']}({l['files']})" for l in model.get("languages", [])[:8]
                      if l["language"] != "(unknown)")
    return langs or "whole repository"


def _method_line(sec: dict[str, Any]) -> str:
    parts = ["deterministic static taint + rule engine"]
    ext = sec.get("external", {})
    if ext.get("requested"):
        ran = [d["engine"] for d in ext.get("diagnostics", []) if d.get("ran")]
        if ran:
            parts.append(f"+ external scanners ({', '.join(ran)})")
    if sec.get("history", {}).get("requested"):
        parts.append("+ git-history secret scan")
    net_bits = []
    if sec.get("osv", {}).get("requested"):
        net_bits.append("osv.dev dependency lookup")
    method = ", ".join(parts)
    if net_bits:
        method += f". Network calls: {', '.join(net_bits)} only"
    else:
        method += ". No network calls were made"
    return method


def _out_of_scope_line(model: dict[str, Any]) -> str:
    cov = model.get("coverage") or []
    metadata_only = [c["language"] for c in cov if c.get("status") == "metadata-only" and c.get("files")]
    if not metadata_only:
        return ""
    return f"{', '.join(metadata_only)} — no analyzer, symbols/metadata only, not security-scanned"


# ---------------------------------------------------------------------------
# executive summary
# ---------------------------------------------------------------------------

def _executive_summary(w, sec, summ, reported, minor_count, suppressed_count, narrate) -> None:
    w("## Executive summary")
    w("")
    if narrate is not None and not _is_null(narrate):
        prose = _narrate_summary(narrate, reported)
        if prose:
            w(prose)
            w("")
    by_sev = Counter(f["severity"] for f in reported)
    w("| Severity | Count |")
    w("|---|--:|")
    for s in _SEV_ORDER:
        if by_sev.get(s):
            w(f"| {_SEV_ICON[s]} {s} | {by_sev[s]} |")
    w(f"| **Total findings** | **{len(reported)}** |")
    w("")
    w(f"- **Findings:** {len(reported)} (critical/high/medium, grouped by rule and file — see Findings below); "
      f"{minor_count} lower-severity and {suppressed_count} sanitiser-suppressed lead(s) "
      f"in Observations")
    w(f"- **Data-flow paths:** {summ.get('data_flow_paths', 0)} "
      f"({summ.get('unsanitized_paths', 0)} unsanitised)")
    w(f"- **Endpoints:** {summ.get('endpoints', 0)} "
      f"({summ.get('endpoints_without_authz', 0)} with no detected authorization)")
    if summ.get("corroborated_findings"):
        w(f"- **Corroborated:** {summ['corroborated_findings']} finding(s) "
          f"confirmed independently by more than one engine")
    w("")
    w("> Every finding below carries a real `file:line` evidence chain from a deterministic "
      "taint + rule engine. Confidence is a calibrated score (see docs/security-rules.md), "
      "not a Confirmed/Probable verdict — RepoMap does not re-verify a finding through a "
      "second adversarial pass, so none is claimed here.")
    w("")
    w("---")
    w("")


def _narrate_summary(llm, reported: list[dict]) -> str | None:
    if not reported:
        return None
    facts = [f"- [{f['severity']}] {f['title']} ({f['rule_id']}) at {f['file']}:{f['line']} "
            f"— {f['message']}" for f in reported[:60]]
    system = (
        "You are a security analyst writing the executive summary of a static-analysis "
        "report. Use ONLY the findings listed below — never invent a file, line, rule, or "
        "claim that isn't listed, and never assign a severity or confidence different from "
        "what's given. Identify cross-cutting patterns across multiple findings if any "
        "genuinely exist (e.g. several findings sharing a root cause or a missing control); "
        "if there is no such pattern, just summarise what's here in plain terms. 2-4 "
        "sentences, no headers, no bullet points.")
    user = "Findings:\n" + "\n".join(facts)
    try:
        return _grounded_summary(llm.converse(system, user), reported)
    except Exception:
        return None


_FID = re.compile(r"\bF-\d{2,3}\b")


def _grounded_summary(text: str | None, reported: list[dict]) -> str | None:
    """Print the model's summary only if it obeyed the format it was given
    (2-4 sentences of prose: no headers, lists or advice sections). A small
    model routinely ignores the prompt — one produced a "Recommendations" list
    of generic best practice ("Enable HTTPS") and a wrong definition of SSRF
    for a report containing neither — and a system prompt saying "use only the
    findings" is a request, not an enforcement, so the enforcement lives here."""
    if not text:
        return None
    text = text.strip()
    if len(text) > 1200 or re.search(r"(?m)^\s*(#|[-*] |\d+[.)] )", text):
        return None
    if re.search(r"(?i)\brecommend|best practice|should implement|enable https", text):
        return None
    return text


def _grounded_lines(text: str | None, valid: set[str]) -> list[str]:
    """Keep only list lines that cite at least one real F-NN id, cite no
    unknown one, and say something beyond the id itself. A model that answers
    "1. F-01 / 2. F-02 / ..." has ranked nothing and explained nothing."""
    out: list[str] = []
    for ln in (text or "").splitlines():
        ln = ln.strip()
        cited = set(_FID.findall(ln))
        if not cited or not cited <= valid:
            continue
        if re.search(r"\[(critical|high|medium|low)\]|source:|sink:", ln):
            continue    # an echo of the fact line the model was handed
        rest = _FID.sub("", re.sub(r"^\s*\d+[.)]\s*", "", ln)).strip(" -—:*")
        if len(rest) < 25:
            continue
        out.append(ln)
    return out


def _grounded_chains(text: str | None, valid: set[str]) -> list[str]:
    """Keep only paragraphs that genuinely chain: at least two distinct real
    F-NN ids, no unknown ones, and not an echo of the raw fact lines the model
    was handed (which is what a model that found no chain tends to return)."""
    if not text or text.strip().upper() == "NONE":
        return []
    out: list[str] = []
    for para in re.split(r"\n\s*\n", text.strip()):
        cited = set(_FID.findall(para))
        if len(cited) < 2 or not cited <= valid:
            continue
        if "source:" in para and "sink:" in para:
            continue
        out.append(para.strip())
    return out


def _priority_actions(w, reported, ids, narrate) -> None:
    top = [f for f in reported if f["severity"] in ("critical", "high")][:8]
    if not top:
        return
    facts = [f"- {ids[f['id']]} [{f['severity']}] {f['title']} at {f['file']}:{f['line']} "
            f"— fix: {f['remediation']}" for f in top]
    system = (
        "You are ordering remediation work for a development team from a fixed list of "
        "findings. Use ONLY the findings given — reference them by their F-NN id, never "
        "invent one. Output a numbered list, one line per item, ranking the most urgent or "
        "highest-leverage fix first. If two findings share an obvious fix, say so. No "
        "preamble, no extra commentary, just the numbered list.")
    user = "Findings:\n" + "\n".join(facts)
    try:
        text = narrate.converse(system, user)
    except Exception:
        text = None
    lines = _grounded_lines(text, set(ids.values()))
    if not lines:
        return
    w("## Priority actions")
    w("")
    for ln in lines:
        w(ln)
    w("")
    w("---")
    w("")


def _attack_chains(w, reported, ids, narrate) -> None:
    if len(reported) < 2:
        return
    facts = [f"- {ids[f['id']]} [{f['severity']}] {f['title']} at {f['file']}:{f['line']} "
            f"— source: {f.get('source') or '?'}, sink: {f.get('sink') or '?'}, "
            f"endpoint: {f.get('endpoint') or '?'} — {f['message']}" for f in reported[:40]]
    system = (
        "You look for findings, from the fixed list below, that chain into a realistic "
        "multi-step attack (e.g. one finding's sink feeds another's source, or they share "
        "an endpoint or file in a way that composes). Use ONLY the findings given, referenced "
        "by their F-NN id — never invent a step, a file, or a finding not listed. If you find "
        "one or more genuine chains, describe each in 2-4 sentences naming the F-NN ids "
        "involved in order. If no findings here genuinely chain together, reply with exactly: "
        "NONE")
    user = "Findings:\n" + "\n".join(facts)
    try:
        text = narrate.converse(system, user)
    except Exception:
        text = None
    paras = _grounded_chains(text, set(ids.values()))
    if not paras:
        return
    w("## Attack chains")
    w("")
    for para in paras:
        w(para)
        w("")
    w("---")
    w("")


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------

def finding_block(w, f, sec) -> None:
    """Public, id-less variant — used by ci.py's PR-comment summary, which
    has its own compact per-PR context rather than a full report's F-NN
    numbering."""
    _finding_block(w, f, sec, fid=None)


def _finding_block(w, f, sec, fid: str | None) -> None:
    heading = f"[{fid}] {f['title']}" if fid else f["title"]
    w(f"### {heading} — {f['severity'].capitalize()}")
    w("")
    w(f"- **Rule:** `{f['rule_id']}`")
    if len(f.get("_lines", [])) > 1:
        shown = ", ".join(str(n) for n in f["_lines"][:12])
        more = f" (+{len(f['_lines']) - 12} more)" if len(f["_lines"]) > 12 else ""
        w(f"- **Location:** `{f['file']}` — {len(f['_lines'])} sites, lines {shown}{more}")
    else:
        w(f"- **Location:** `{f['file']}:{f['line']}`")
    frameworks = " · ".join(x for x in (
        f["cwe"], f["owasp"],
        f"NIST {f['nist']}" if f.get("nist") else None,
        f"MITRE {f['mitre']}" if f.get("mitre") else None,
    ) if x)
    if frameworks:
        w(f"- **Frameworks:** {frameworks}")
    w(f"- **Confidence:** {f['confidence']:.0%} ({_band(f['confidence'])})")
    engines = f.get("engines") or ["repomap"]
    if len(engines) > 1:
        w(f"- **Engines:** {', '.join(engines)} (corroborated)")
    entry = _entry_point(f, sec)
    if entry:
        w(f"- **Entry point:** {entry}")
    path = _path_line(f, sec)
    if path:
        w(f"- **Path:** {path}")
    if f.get("impact"):
        w(f"- **Impact:** {f['impact']}")
    w("")

    w("**Evidence**")
    w("")
    w("```" + (f["language"] or ""))
    for ev in f["evidence"]:
        w(ev)
    w("```")
    w("")

    w("**Remediation**")
    w("")
    w(f["remediation"] or "_none recorded_")
    w("")
    w("---")
    w("")


def _entry_point(f, sec) -> str | None:
    if not f.get("endpoint"):
        return None
    guarded = {a.get("endpoint") for a in sec.get("auth_points", []) if a.get("endpoint")}
    az = "authorization detected" if f["endpoint"] in guarded else "no authorization detected"
    return f"`{f['endpoint']}` ({az})"


def _path_line(f, sec) -> str | None:
    if not f.get("flow_id"):
        return None
    flow = next((p for p in sec.get("data_flow_paths", []) if p["id"] == f["flow_id"]), None)
    if not flow:
        return None
    steps = " → ".join(f"`{st['expr'][:60]}`" for st in flow["steps"])
    return steps


def _observations(w, sec, minor: list[dict]) -> None:
    supp = [f for f in sec.get("findings", []) if f["status"] == "suppressed"]
    items = minor + supp
    if not items:
        return
    w("## Observations")
    w("")
    w("Low/info-severity leads and findings a sanitiser/downstream check reduced — no "
     "demonstrated exploitability, recorded for review rather than given a full write-up. "
     "Grouped by rule where the same pattern repeats across many locations, rather than "
     "one near-identical line per occurrence.")
    w("")
    by_rule: dict[str, list[dict]] = {}
    for f in items:
        by_rule.setdefault(f["rule_id"], []).append(f)
    for rule_id, group in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        if len(group) == 1:
            f = group[0]
            w(f"- `{rule_id}` at `{f['file']}:{f['line']}` — {f['reasoning'] or f['message']}")
        else:
            locs = ", ".join(f"`{f['file']}:{f['line']}`" for f in group[:4])
            more = f" (+{len(group) - 4} more)" if len(group) > 4 else ""
            w(f"- `{rule_id}` — {len(group)} occurrences, e.g. {locs}{more} — "
              f"{group[0]['reasoning'] or group[0]['message']}")
    w("")


# ---------------------------------------------------------------------------
# appendix (reference material — unchanged in spirit from the previous report)
# ---------------------------------------------------------------------------

def _attack_surface(w, sec) -> None:
    w("### Attack surface")
    w("")
    eps = sec.get("endpoints", [])
    if eps:
        guarded = {a.get("endpoint") for a in sec.get("auth_points", []) if a.get("endpoint")}
        guarded |= {a.get("symbol") for a in sec.get("auth_points", [])
                    if a["kind"] != "authentication"}
        w("| Method | Path | Handler | Authz? | Location |")
        w("|---|---|---|:--:|---|")
        for e in sorted(eps, key=lambda e: (e["path"], e["method"])):
            key = f"{e['method']} {e['path']}"
            az = "✅" if (key in guarded or e["handler"] in guarded) else "—"
            w(f"| {e['method']} | `{e['path']}` | `{e['handler']}` | {az} "
              f"| `{e['file']}:{e['line']}` |")
    else:
        w("_No HTTP endpoints detected._")
    w("")


def _auth(w, sec) -> None:
    w("### Authentication & authorization")
    w("")
    ap = sec.get("auth_points", [])
    if ap:
        for kind in ("authentication", "authorization", "role-check", "ownership-check", "guard"):
            items = [a for a in ap if a["kind"] == kind]
            if items:
                w(f"**{kind}** ({len(items)})")
                for a in items[:20]:
                    w(f"- `{a['file']}:{a['line']}` — {a['mechanism']}: `{a['evidence']}`"
                      + (f" → `{a['endpoint']}`" if a.get("endpoint") else ""))
                w("")
    else:
        w("_No authentication or authorization points detected._")
        w("")


def _data_flow(w, sec) -> None:
    w("### Data flow (tainted source → sink)")
    w("")
    flows = sec.get("data_flow_paths", [])
    unsan = [f for f in flows if not f["sanitized"]]
    w(f"{len(flows)} path(s), {len(unsan)} unsanitised. "
      + ", ".join(f"{k}: {v}" for k, v in Counter(f['sink_category'] for f in unsan).most_common()))
    w("")
    for f in unsan[:25]:
        w(f"<details><summary><code>{f['source_category']} → {f['sink_category']}</code> "
          f"— {f['certainty']}, {f['hops']} hop(s) — <code>{f['file']}:{f['line']}</code></summary>")
        w("")
        w("```")
        for st in f["steps"]:
            w(f"  [{st['kind']:9}] {st['expr'][:88]}    ({st['file']}:{st['line']})")
        w("```")
        w("</details>")
    w("")


def _dependencies(w, sec) -> None:
    w("### Dependencies")
    w("")
    deps = sec.get("dependencies", [])
    if deps:
        by_eco = Counter(d["ecosystem"] for d in deps)
        w("By ecosystem: " + ", ".join(f"{k} {v}" for k, v in by_eco.most_common()))
        w("")
        w("<details><summary>All declared dependencies</summary>")
        w("")
        for d in sorted(deps, key=lambda d: (d["ecosystem"], d["name"])):
            w(f"- `{d['ecosystem']}` **{d['name']}** {d.get('version') or ''} "
              f"({d.get('scope') or 'runtime'}) — `{d['manifest']}`")
        w("")
        w("</details>")
        w("")
    else:
        w("_No dependency manifests found._")
    w("")


def _secrets(w, sec) -> None:
    w("### Hardcoded secrets")
    w("")
    secrets = sec.get("secrets", [])
    if secrets:
        w("| Kind | Location | Evidence (redacted) | Entropy |")
        w("|---|---|---|--:|")
        for s in secrets:
            w(f"| {s['kind']} | `{s['file']}:{s['line']}` | `{s['evidence']}` | {s['entropy']} |")
    else:
        w("_No hardcoded secrets detected in the working tree._")
    hist = sec.get("history", {})
    if hist.get("requested"):
        w("")
        if hist.get("error"):
            w(f"Git-history scan: skipped — {hist['error']}")
        else:
            w(f"Git-history scan: {hist.get('findings', 0)} credential(s) found in history "
              f"not visible at HEAD (see Findings above).")
    w("")


def _external(w, sec, summ) -> None:
    ext = sec.get("external", {})
    if not ext.get("requested"):
        return
    w("### External scanners")
    w("")
    w("| Engine | Ran | Findings | Duration | Note |")
    w("|---|:--:|--:|--:|---|")
    for d in ext.get("diagnostics", []):
        note = "⚠ suspicious" if d.get("suspicious") else (d.get("error") or "")
        w(f"| {d['engine']} | {'✅' if d['ran'] else '—'} | {d['findings']} | "
          f"{d['duration_sec']}s | {note} |")
    w("")
    w(f"{summ.get('corroborated_findings', 0)} finding(s) above were reported "
      f"independently by more than one engine.")
    w("")


def _graph(w, sec) -> None:
    w("### Security knowledge graph")
    w("")
    mm = sec.get("mermaid", "")
    if mm:
        w("```mermaid")
        w(mm)
        w("```")
    else:
        w("_Graph is empty._")
    w("")


def _limitations(w) -> None:
    w("### Limitations")
    w("")
    for line in _LIMITS:
        w(f"- {line}")
    w("")


def _metadata(w, sec) -> None:
    w("### Metadata")
    w("")
    w("```json")
    w(json.dumps({"summary": sec.get("summary", {}), "taint_stats": sec.get("taint_stats", {}),
                  "versions": sec.get("versions", {})}, indent=2))
    w("```")


_LIMITS = [
    "Taint analysis is intra-procedural with shallow (≤3 hop) inter-procedural "
    "chaining across **resolved** call edges only; deeper or dynamic flows are missed.",
    "Argument→parameter mapping is positional; keyword/spread arguments and "
    "overloads reduce precision.",
    "Sanitiser recognition is pattern-based — a custom validator is not detected and "
    "may cause a false positive; an ineffective one may cause a false negative.",
    "Framework auth/route detection covers common decorators/middleware; custom "
    "schemes may be missed (leading to false 'missing authorization').",
    "`missing-authorization` requires a parameterised route + a detected resource "
    "lookup + zero authz points; it is a lead for review, not a proven IDOR.",
    "No claim in this report was re-verified by a second adversarial pass — confidence "
    "is a calibrated score from the evidence chain, not a Confirmed/Probable verdict.",
    "External scanners (`--external`) run only when explicitly requested and only "
    "against local files with `--metrics=off` / `--no-git` — never over the network. "
    "Their findings keep the engine's own rule id (`engine:rule`) and are merged "
    "with RepoMap's native findings only on file + category + nearby line; a "
    "confidence bump from corroboration is capped and never implies proof.",
    "An Executive summary narrative and Attack chains section appear only when an LLM "
    "was configured for this report (`--llm`); both are generated strictly from the "
    "findings already listed above, never from anything outside this report.",
]
