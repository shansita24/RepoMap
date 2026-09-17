"""Security Analysis Report (Markdown) from a model that has a ``security`` block."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

_SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "info": "·"}


def write_security_markdown(model: dict[str, Any], out: Path) -> None:
    repo = model["repository"]
    sec = model.get("security") or {}
    summ = sec.get("summary", {})
    L: list[str] = []
    w = L.append

    w(f"# Security Analysis Report — `{repo['name']}`")
    w("")
    w(f"> RepoMap {model['analysis'].get('pipeline_version', '?')} · "
      f"{model['analysis']['generated_at']} · deterministic (no LLM) · "
      f"taint v{sec.get('versions', {}).get('taint')} rules v{sec.get('versions', {}).get('rules')}")
    w("")

    # -- 1 executive summary --------------------------------------
    w("## 1. Executive summary")
    w("")
    langs = ", ".join(f"{l['language']}({l['files']})" for l in model["languages"][:6]
                      if l["language"] != "(unknown)")
    w(f"- **Repository:** `{repo['root']}`" + (f" @ `{repo['commit']}`" if repo['commit'] else ""))
    w(f"- **Languages:** {langs}")
    w(f"- **Endpoints:** {summ.get('endpoints', 0)} "
      f"({summ.get('endpoints_without_authz', 0)} with no detected authorization)")
    w(f"- **Data-flow paths (source→sink):** {summ.get('data_flow_paths', 0)} "
      f"({summ.get('unsanitized_paths', 0)} unsanitised)")
    w(f"- **Findings:** {summ.get('findings_reported', 0)} reported "
      f"(+{summ.get('findings_total', 0) - summ.get('findings_reported', 0)} suppressed by sanitiser)")
    sv = summ.get("by_severity", {})
    w(f"- **By severity:** " + " · ".join(
        f"{_SEV_ICON.get(k,'')} {k} {v}" for k, v in sv.items()) or "- none")
    ext = sec.get("external", {})
    if ext.get("requested"):
        ran = [d["engine"] for d in ext.get("diagnostics", []) if d.get("ran")]
        skipped = [d["engine"] for d in ext.get("diagnostics", []) if not d.get("ran")]
        w(f"- **External scanners:** ran {', '.join(ran) or 'none'}"
          + (f"; skipped {', '.join(skipped)}" if skipped else "")
          + f" · {summ.get('corroborated_findings', 0)} finding(s) corroborated by >1 engine")
    w("")
    w("> Findings are produced by a **deterministic** taint + rule engine. Each has "
      "an evidence chain pointing at real `file:line` locations. A finding is not a "
      "proof of exploitability — review the flow and context.")
    w("")

    # -- 2 risk summary -----------------------------------------
    w("## 2. Risk summary")
    w("")
    w("| Severity | Count | Rules |")
    w("|---|--:|---|")
    by_rule_sev: dict[str, Counter] = {}
    for f in sec.get("findings", []):
        if f["status"] != "reported":
            continue
        by_rule_sev.setdefault(f["severity"], Counter())[f["rule_id"]] += 1
    for s in ("critical", "high", "medium", "low", "info"):
        if s in by_rule_sev:
            rules = ", ".join(f"{k}×{v}" for k, v in by_rule_sev[s].most_common())
            w(f"| {_SEV_ICON[s]} {s} | {sum(by_rule_sev[s].values())} | {rules} |")
    w("")

    # -- 3 attack surface -------------------------------------
    w("## 3. Attack surface")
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

    # -- 4 authn / authz ------------------------------------
    w("## 4. Authentication & authorization")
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

    # -- 5 data flow -------------------------------------
    w("## 5. Data flow (tainted source → sink)")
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

    # -- 6 dependencies -------------------------------
    w("## 6. Dependencies")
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
        w("_CVE/OSV correlation is a planned phase — RepoMap does not embed vulnerability data._")
    else:
        w("_No dependency manifests found._")
    w("")

    # -- 7 secrets ----------------------------------
    w("## 7. Hardcoded secrets")
    w("")
    secrets = sec.get("secrets", [])
    if secrets:
        w("| Kind | Location | Evidence (redacted) | Entropy |")
        w("|---|---|---|--:|")
        for s in secrets:
            w(f"| {s['kind']} | `{s['file']}:{s['line']}` | `{s['evidence']}` | {s['entropy']} |")
    else:
        w("_No hardcoded secrets detected._")
    w("")

    # -- 8 findings --------------------------------
    w("## 8. Findings")
    w("")
    reported = [f for f in sec.get("findings", []) if f["status"] == "reported"]
    if not reported:
        w("_No findings._")
    for f in reported:
        finding_block(w, f, sec)
    supp = [f for f in sec.get("findings", []) if f["status"] == "suppressed"]
    if supp:
        w("### Suppressed (sanitiser detected on the flow)")
        w("")
        for f in supp:
            w(f"- `{f['rule_id']}` at `{f['file']}:{f['line']}` — {f['reasoning']}")
        w("")

    # -- 8b external scanners (only when --external was used) --
    ext = sec.get("external", {})
    if ext.get("requested"):
        w("### External scanners")
        w("")
        w("| Engine | Ran | Findings | Duration | Note |")
        w("|---|:--:|--:|--:|---|")
        for d in ext.get("diagnostics", []):
            w(f"| {d['engine']} | {'✅' if d['ran'] else '—'} | {d['findings']} | "
              f"{d['duration_sec']}s | {d.get('error') or ''} |")
        w("")
        w(f"{summ.get('corroborated_findings', 0)} finding(s) above were reported "
          f"independently by more than one engine.")
        w("")

    # -- 9 security graph -----------------------
    w("## 9. Security knowledge graph")
    w("")
    mm = sec.get("mermaid", "")
    if mm:
        w("```mermaid")
        w(mm)
        w("```")
    else:
        w("_Graph is empty._")
    w("")

    # -- 10 limitations ------------------------
    w("## 10. Limitations")
    w("")
    for line in _LIMITS:
        w(f"- {line}")
    w("")
    w("## 11. Metadata")
    w("")
    w("```json")
    w(json.dumps({"summary": summ, "taint_stats": sec.get("taint_stats", {}),
                  "versions": sec.get("versions", {})}, indent=2))
    w("```")

    out.write_text("\n".join(L) + "\n", encoding="utf-8")


def finding_block(w, f, sec):
    w(f"### {_SEV_ICON.get(f['severity'],'')} [{f['severity'].upper()}] {f['title']} "
      f"— {f['rule_id']}")
    w("")
    engines = f.get("engines") or ["repomap"]
    w(f"- **Confidence:** {f['confidence']:.0%} ({f.get('band', '')}) · "
      f"**{f['cwe']}** · {f['owasp']}")
    frameworks = " · ".join(x for x in (
        f"NIST {f['nist']}" if f.get("nist") else None,
        f"MITRE {f['mitre']}" if f.get("mitre") else None,
    ) if x)
    if frameworks:
        w(f"- **Framework mapping:** {frameworks}")
    if engines != ["repomap"]:
        w(f"- **Engines:** {', '.join(engines)}"
          + (" (corroborated)" if len(engines) > 1 else ""))
    if f.get("endpoint"):
        w(f"- **Endpoint:** `{f['endpoint']}`")
    w(f"- **Location:** `{f['file']}:{f['line']}`")
    if f.get("source") and f.get("sink"):
        w(f"- **Flow:** `{f['source']}` → `{f['sink']}`")
    w("")
    w(f"{f['message']}")
    w("")
    if f.get("reasoning"):
        w(f"*Reasoning:* {f['reasoning']}")
        w("")
    if f["flow_id"]:
        flow = next((p for p in sec.get("data_flow_paths", []) if p["id"] == f["flow_id"]), None)
        if flow:
            w("```")
            for st in flow["steps"]:
                w(f"  [{st['kind']:9}] {st['expr'][:80]}   ({st['file']}:{st['line']})")
            w("```")
    w("**Evidence:**")
    for ev in f["evidence"]:
        w(f"- {ev}")
    if f.get("related_tests"):
        w(f"- related tests: {', '.join(f['related_tests'])}")
    w("")
    if f.get("impact"):
        w(f"**Impact:** {f['impact']}")
        w("")
    w(f"**Remediation:** {f['remediation']}")
    w("")
    w("---")
    w("")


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
    "No data reaches an LLM. No dynamic execution. No CVE database.",
    "External scanners (`--external`) run only when explicitly requested and only "
    "against local files with `--metrics=off` / `--no-git` — never over the network. "
    "Their findings keep the engine's own rule id (`engine:rule`) and are merged "
    "with RepoMap's native findings only on file + category + nearby line; a "
    "confidence bump from corroboration is capped and never implies proof.",
]
