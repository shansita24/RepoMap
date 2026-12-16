"""Phase H: render verified findings with Jinja2.

The templates only display what is in the verified JSON. They make no security decision: which findings are listed, their
status, severity and evidence were all fixed before this module runs, and the context handed to a template contains nothing
else. HTML is auto-escaped, the environment is sandboxed, and rendered text gets a last secret-redaction pass.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .standards import remediation_for
from jinja2 import FileSystemLoader, StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from .redact import redact_text
from .schema import State

TEMPLATES = Path(__file__).parent / "templates"
FORMATS = {"html": "report.html.j2", "md": "report.md.j2", "sarif": "report.sarif.j2", "summary": "summary.md.j2"}
#: The file each format is written to. `triage-report.html` is THE report for every run (the same template, always); `triage-summary.md` is the condensed few-line
#: version meant for a pull-request comment next to the attached report.
FILENAMES = {"html": "triage-report.html", "md": "triage-report.md", "sarif": "triage-report.sarif", "json": "triage-report.json", "summary": "triage-summary.md", "comment": "pr-comment.md"}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _env() -> SandboxedEnvironment:
    """HTML is auto-escaped (repository text is untrusted); Markdown and SARIF are not HTML, and SARIF strings go through tojson."""
    return SandboxedEnvironment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=lambda name: bool(name and name.endswith(".html.j2")),
                                undefined=StrictUndefined)


#: families whose instances are one defect repeated (the same flag in ten apps): reported once with every location. A family that mixes
#: different root causes (a hard-coded secret, an injection) is never grouped.
from .families import GROUPABLE
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def group_rows(rows: list[dict]) -> list[dict]:
    """One entry per repeatable defect, with all its locations; everything else is untouched. The first row (highest severity) represents the
    group and keeps its own reasoning; the others contribute their locations only."""
    out: list[dict] = []
    groups: dict[tuple, dict] = {}
    for r in rows:
        r.setdefault("locations", [r["location"]])
        key = (r.get("family"), r.get("status"), r.get("verification_status"), bool(r.get("by_design")), bool(r.get("unverified")))
        if r.get("family") not in GROUPABLE:
            out.append(r)
        elif key in groups:
            g = groups[key]
            g["locations"].append(r["location"])
            g["ids"].append(r["id"])
            if _ORDER.get(r["severity"], 5) < _ORDER.get(g["severity"], 5):
                g["severity"] = r["severity"]
        else:
            r["ids"] = [r["id"]]
            groups[key] = r
            out.append(r)
    for g in groups.values():
        n = len(g["locations"])
        if n > 1:
            g["title"] = f"{g['title']} ({n} locations)"
    return out


def build_context(verified: list[dict], metrics: dict, meta: dict, notes: list[str] | None = None) -> dict:
    """Everything a template may use, derived from the verified JSON and the run metadata and nothing else."""
    final = (metrics or {}).get("final", {})
    rules: dict[str, dict] = {}
    rows = []
    for f in verified:
        r = dict(f)
        r["sarif_level"] = _SARIF_LEVEL.get(f["severity"], "warning")
        r.setdefault("missing_information", [])
        r.setdefault("also_reported_by", [])
        r.setdefault("origin", "scanner")
        r.setdefault("attack_surface", None)
        r.setdefault("entrypoint", None)
        r.setdefault("by_design", False)
        for k in ("verified_severity", "scanner_severity", "verified_impact", "inconclusive_reason", "no_action_reason"):
            r.setdefault(k, "")                     # records written before these fields existed still render
        r.setdefault("engines", [r.get("scanner", "")])
        r.setdefault("by_design_reason", "")
        r.setdefault("unverified", False)
        r.setdefault("facts", [])
        r.setdefault("group_note", "")
        r.setdefault("affected_locations", [])
        r.setdefault("location_status", {})
        r.setdefault("needs_review_reason", "")
        r.setdefault("stale_verdict", False)
        r.setdefault("logic_version", "")
        r.setdefault("assessment_mode", "")
        r.setdefault("cache_hit", False)
        r.setdefault("cache_saved_tokens", 0)
        r.setdefault("family", "")
        r.setdefault("fingerprint", "")                 # G5: records written before the root-cause fingerprint was surfaced still render
        r.setdefault("cwe", "")
        r.setdefault("cwe_all", [r["cwe"]] if r.get("cwe") else [])
        r.setdefault("cwe_source", "")
        r.setdefault("owasp", "")
        r.setdefault("confidence", {"label": "n/a", "score": None, "basis": "this record predates per-finding confidence"})
        r["remediation"] = r.get("remediation") or remediation_for(r.get("category", ""))
        rows.append(r)
        rid = f"{f['scanner']}/{f['rule_id']}"
        rules.setdefault(rid, {"id": rid, "name": f["title"]})
    rows = group_rows(rows)
    no_action = [r for r in rows if r.get("status") == "CONFIRMED_NO_ACTION" and not r["by_design"]]
    main = [r for r in rows if not r["by_design"] and not r["unverified"] and r.get("status") != "CONFIRMED_NO_ACTION"]
    by_design = [r for r in rows if r["by_design"]]
    unverified = [r for r in rows if r["unverified"] and not r["by_design"]]
    pc = (metrics or {}).get("precision") or {}
    context = (pc.get("repo_context") or {})
    inv = (metrics or {}).get("dependencies") or {}
    o = inv.get("osv") or {}
    check = ("Advisory check (osv.dev): not run (opt in with --osv); no conclusion about known vulnerabilities." if o.get("state") == "not_run" else
             f"Advisory check (osv.dev): FAILED ({o.get('error')}); no conclusion about known vulnerabilities." if o.get("state") == "failed" else
             "Advisory check (osv.dev): " + "; ".join(o.get("notes") or ["ran"]) + "." if o.get("state") == "ran" else "")
    dep_line = (f"Dependencies: {inv['packages']} packages ({inv['direct']} direct, {inv['transitive']} transitive); {inv['resolved_exactly']} at an exact "
                f"version, {inv['unresolved']} unresolved (cannot be checked against advisories). " + check + (
                    f" Version conflicts: {len(inv.get('version_conflicts') or [])}." if inv.get("version_conflicts") else "") if inv else "")
    return {"findings": main, "dependency_line": dep_line, "by_design": by_design, "no_action": no_action, "unverified": unverified, "rules": list(rules.values()), "notes": notes or [],
            "usage_text": _usage_text(metrics),
            "run_summary": _run_summary(metrics), "run_summary_data": (metrics or {}).get("run_summary") or {},
            "purpose": context if context.get("kind") == "intentionally_vulnerable" else None,
            "removed_before_models": pc.get("removed_before_models") or {},
            "meta": {"run_id": meta.get("run_id", ""), "repository_name": Path(str(meta.get("repository", ""))).name or meta.get("repository", "")},
            "models": {k: (meta.get("models") or {}).get(k, "") for k in ("prefilter", "confidence", "hypothesis", "verification")},
            "summary": {"confirmed": final.get("confirmed_vulnerabilities", 0), "direct": final.get("direct_reports", 0),
                        "inconclusive": final.get("inconclusive", 0), "refuted": final.get("false_positives_refuted", 0),
                        "low_priority": final.get("low_priority_logged", 0), "by_design": final.get("by_design", 0),
                        "listed": len(main), "unverified": len(unverified), "no_action": len(no_action), "needs_review": final.get("needs_review", 0),
                        **{k: sum(1 for r in rows if r["severity"] == k) for k in ("critical", "high", "medium", "low", "info")},
                        **_scope_fields(metrics), **_cost_fields(metrics)}}


def _scope_fields(metrics: dict | None) -> dict:
    """How many findings the scan produced, how many were in scope and how many reached a model, from the candidate funnel the pipeline recorded."""
    funnel = (metrics or {}).get("funnel") or []
    raw = funnel[0].get("remaining") if funnel else None
    scoped = next((x for x in funnel if str(x.get("stage", "")).startswith("after scope")), None)
    ai = ((metrics or {}).get("usage") or {}).get("ai_candidates")
    return {"scanner_findings": f"{int(raw):,}" if raw is not None else "n/a", "in_scope": f"{int(scoped['remaining']):,}" if scoped else "",
            "sent_to_review": f"{int(ai):,}" if ai is not None else "n/a"}


def _cost_fields(metrics: dict | None) -> dict:
    """The run's spend as display strings (thousands separators), from the usage block the pipeline recorded. Missing data is shown as 0, never guessed."""
    t = (((metrics or {}).get("usage") or {}).get("total") or {})
    u = (metrics or {}).get("usage") or {}
    n = lambda k: f"{int(t.get(k) or 0):,}"
    hosted_calls = (((metrics or {}).get("accounting") or {}).get("hosted") or {}).get("calls")          # provider calls that cost hosted tokens, retries included
    return {"hosted_tokens": n("hosted_tokens"), "tokens_in": n("tokens_in"), "tokens_out": n("tokens_out"),
            "model_calls": f"{int(hosted_calls):,}" if hosted_calls is not None else n("model_calls"),
            "tool_calls": n("tool_calls"), "runtime_seconds": f"{float(u.get('runtime_seconds') or 0):,.0f}"}


def _run_summary(metrics: dict | None) -> str:
    from .run_summary import markdown
    try:
        return markdown((metrics or {}).get("run_summary"))
    except (KeyError, TypeError, ValueError):
        return ""


def _usage_text(metrics: dict | None) -> str:
    from .pipeline import format_usage
    try:
        return format_usage(metrics or {})
    except (KeyError, TypeError):                       # metrics from an older or partial run: show no cost block rather than fail the report
        return ""


COMMENT_MARKER = "<!-- repomap-review -->"
COMMENT_LIMIT = 60000                      # GitHub rejects a comment over 65,536 characters
_COMMENT_ROWS = 10


def _cell(text, cap: int = 170) -> str:
    t = " ".join(str(text or "").split()).replace("|", "\\|")
    return t if len(t) <= cap else t[: cap - 1].rstrip() + "…"


def pr_comment(verified: list[dict], metrics: dict, meta: dict, notes: list[str] | None = None, full_report_line: str = "",
               banner: str = "") -> str:
    """The pull-request comment (`pr_summary.py`): review status, counts from one population of findings, highest priority, removed
    security controls, unresolved and incomplete analysis, AI usage, the findings with their attribution, verification, evidence and fix,
    pre-existing findings and backlog, fixed findings. Advisory text only; it decides nothing."""
    from . import pr_summary
    name = Path(str(meta.get("repository", ""))).name or meta.get("repository", "")
    header = f"{COMMENT_MARKER}\n### RepoMap security review\n{name} · run `{meta.get('run_id', '')}`"
    m = pr_summary.build(verified, metrics, notes)
    text = pr_summary.render(m, header=header, usage=_cost_fields(metrics), banner=banner)
    rs = _run_summary(metrics)
    if rs:
        text += "\n<details><summary>Run summary: code reviewed, tokens by stage and model, time</summary>\n\n" + rs + "\n\n</details>\n"
    if full_report_line:
        text += "\n" + full_report_line + "\n"
    text = redact_text(text)
    return text if len(text) <= COMMENT_LIMIT else text[:COMMENT_LIMIT].rsplit("\n", 1)[0] + "\n\n_(truncated)_"


def render(fmt: str, verified: list[dict], metrics: dict, meta: dict, notes: list[str] | None = None) -> str:
    if fmt == "json":
        return json.dumps({"tool": "repomap-triage", "run": {k: meta.get(k) for k in ("run_id", "repository", "models", "config_fingerprint")},
                           "metrics": metrics, "notes": notes or [], "findings": verified}, indent=2, ensure_ascii=False)
    if fmt == "comment":
        return pr_comment(verified, metrics, meta, notes)
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r}; choose from {', '.join([*FORMATS, 'json'])}")
    text = _env().get_template(FORMATS[fmt]).render(**build_context(verified, metrics, meta, notes))
    if fmt == "sarif":
        json.loads(text)                                    # a malformed SARIF file must fail here, not in the consumer
        return text
    return redact_text(text)


def write_reports(out_dir: Path, verified: list[dict], metrics: dict, meta: dict, formats=("html", "md", "sarif", "json", "summary", "comment"),
                  notes: list[str] | None = None) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        p = out_dir / FILENAMES.get(fmt, f"triage-report.{fmt}")
        p.write_text(render(fmt, verified, metrics, meta, notes), encoding="utf-8")
        written.append(p)
    return written
