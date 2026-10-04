"""Markdown + JSON output for a workspace (cross-repo) analysis."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

_REASON_TEXT = {
    "same-origin": "relative URL with no host — the caller's own origin (often its own server routes, "
                   "which the extractors may not model)",
    "target-has-no-endpoints": "the target was found but no endpoints could be extracted from it",
    "no-matching-endpoint": "the target was found but none of its endpoints matches the path",
    "method-mismatch": "an endpoint matches the path but not the HTTP method",
    "target-unresolved": "an outbound host that matches no workspace member (third-party or unlisted repo)",
    "target-not-analyzed": "the target is in a tier that was not analysed — add `--tier` to include it",
    "dynamic-target": "the URL is only known at runtime",
    "ambiguous-target": "more than one member fits the evidence equally well",
    "channel-not-modeled": "a channel this tool does not know how to link",
    "external-service": "a managed service outside the workspace (e.g. a hosted Supabase project)",
}


def write_workspace_json(model: dict[str, Any], path: Path) -> None:
    path.write_text(json.dumps(model, indent=2, default=list), encoding="utf-8")


def _id(name: str) -> str:
    return re.sub(r"\W", "_", name)


def _mermaid(model: dict[str, Any]) -> str:
    lines = ["graph LR"]
    tiers = {s["name"]: s for s in model["services"]}
    used = {e["caller"] for e in model["edges"]} | {e["callee"] for e in model["edges"]}
    for n in sorted(used):
        s = tiers.get(n, {})
        shape = ('["{0}"]' if s.get("tier", "prod") == "prod" else '(["{0} · {1}"])').format(n, s.get("tier"))
        lines.append(f"  {_id(n)}{shape}")
    for e in model["edges"]:
        lines.append(f"  {_id(e['caller'])} -->|{e['links']}| {_id(e['callee'])}")
    return "\n".join(lines)


def build_workspace_markdown(model: dict[str, Any], *, limit: int = 40) -> str:
    st = model["stats"]
    ws = model["workspace"]
    out: list[str] = [f"# Workspace `{ws['name']}` — cross-repo analysis", ""]
    out.append(f"{st['services']} members ({st['analyzed']} analysed; tiers: "
               f"{ws['tiers_analyzed'] if isinstance(ws['tiers_analyzed'], str) else ', '.join(ws['tiers_analyzed'])}). "
               f"{st['http_calls']} outbound HTTP calls: **{st['linked']} linked** to an endpoint in another member, "
               f"{st['intra_repo']} to the caller's own routes, {st['unlinked']} unlinked. "
               f"{st['service_edges']} service-to-service edges.")
    out.append("")
    if model["edges"]:
        out += ["## Service dependencies", "", "```mermaid", _mermaid(model), "```", "",
                "| caller | callee | calls | resolved by | confidence |", "|---|---|---:|---|---|"]
        for e in model["edges"]:
            out.append(f"| {e['caller']} | {e['callee']} | {e['links']} | {', '.join(e['how'])} | "
                       f"{e['min_confidence']:.2f}–{e['max_confidence']:.2f} |")
        out.append("")
    out += ["## Members", "", "| member | tier | analysed | endpoints | outbound calls | languages |",
            "|---|---|---|---:|---:|---|"]
    for s in model["services"]:
        langs = ", ".join(f"{k}" for k, _ in sorted(s["languages"].items(), key=lambda kv: -kv[1])[:3])
        out.append(f"| {s['name']} | {s['tier']} | {'yes' if s['analyzed'] else 'no'} | "
                   f"{s['endpoints']} | {s['http_calls']} | {langs} |")
    out.append("")

    links = sorted(model["links"], key=lambda l: (l["caller"], l["callee"], -l["confidence"]))
    if links:
        out += ["## Linked calls", "",
                "| caller | → | callee endpoint | match | conf | how |", "|---|---|---|---|---:|---|"]
        if any(l.get("channel", "http") != "http" for l in links):
            out[-2] = "| caller | → | callee endpoint | channel | match | conf | how |"
            out[-1] = "|---|---|---|---|---|---:|---|"
        for l in links[:limit * 4]:
            tgt = (f"{l['endpoint_method']} `{l['effective_path']}`" if l["effective_path"]
                   else "*(service only)*")
            amb = " ⚠ ambiguous" if l["ambiguous"] else ""
            chan = f" {l.get('channel', 'http')} |" if any(x.get("channel", "http") != "http" for x in links) else ""
            out.append(f"| `{l['caller_file']}:{l['caller_line']}` {l['method'] or ''} `{l['call_path'] or ''}` "
                       f"| {l['callee']} | {tgt} |{chan} {l['match']}{amb} | {l['confidence']:.2f} | {l['target_how']} |")
        if len(links) > limit * 4:
            out.append(f"\n*…{len(links) - limit * 4} more in workspace.json*")
        out.append("")

    unl: dict[str, list[dict]] = defaultdict(list)
    for u in model["unlinked"]:
        unl[u["reason"]].append(u)
    if unl:
        out += ["## Unlinked calls", "",
                "Every outbound call is accounted for. These could not be linked, and why:", ""]
        for reason, items in sorted(unl.items(), key=lambda kv: -len(kv[1])):
            out.append(f"### {reason} — {len(items)}")
            out.append(f"*{_REASON_TEXT.get(reason, '')}*")
            out.append("")
            for u in items[:8]:
                out.append(f"- `{u['caller']}` `{u['file']}:{u['line']}` {u['method'] or ''} "
                           f"`{u['path'] or ''}` {('— ' + u['detail']) if u['detail'] and reason != 'same-origin' else ''}")
            if len(items) > 8:
                out.append(f"- …{len(items) - 8} more")
            out.append("")

    if model.get("reachability"):
        out += ["## Findings reachable from other repositories", "",
                "| severity | service | finding | endpoint | reachable from |", "|---|---|---|---|---|"]
        for r in model["reachability"][:limit]:
            out.append(f"| {r['severity']} | {r['service']} | {r['rule_id']} `{r['file']}:{r['line']}` | "
                       f"`{r['endpoint']}` | {', '.join(r['reachable_from'][:3])} |")
        out.append("")

    unreached = {k: v for k, v in model["unreached"].items() if v}
    if unreached:
        out += ["## Endpoints nothing in the workspace calls", "",
                "Candidates for external entry points (browsers, mobile apps, other teams) — or dead routes.", ""]
        for svc, eps in sorted(unreached.items(), key=lambda kv: -len(kv[1])):
            sample = ", ".join(f"`{e['method']} {e['path']}`" for e in eps[:5])
            out.append(f"- **{svc}** — {len(eps)}: {sample}{' …' if len(eps) > 5 else ''}")
        out.append("")

    out += ["## Coverage and limits", "",
            "- HTTP/REST is linked route by route. WebSocket and GraphQL calls are linked to a matching route "
            "when one is extracted, otherwise to the service (`service-only`); Supabase realtime is a managed "
            "service and is reported as `external-service`. Message-level matching (which event, which "
            "GraphQL operation) is not attempted.",
            "- Endpoints come from the per-language extractors; a service whose framework is not modeled shows "
            "up as `target-has-no-endpoints`, never as a silent miss.",
            "- Service identity needs evidence: a host literal, an env var bound in a deployment file, or an "
            "env var named for the service. Calls with none of these are reported, not guessed.", ""]
    return "\n".join(out)


def write_workspace_markdown(model: dict[str, Any], path: Path) -> None:
    path.write_text(build_workspace_markdown(model), encoding="utf-8")
