"""The pull-request comment, built from one population of records.

Three properties of a finding are kept apart and never inferred from one another:

* severity      -- critical / high / medium / low, the detector's (adjusted only by deterministic rules);
* attribution   -- why it belongs to this pull request: new, worsened (from the merge-base comparison, baseline.py), or a
                   candidate in the changed files when no comparison ran;
* verification  -- confirmed (a verifier checked the evidence, or a deterministic fact), refuted (counted, not listed),
                   unresolved (a verdict was attempted and not reached, or the verifier could not decide: the recorded
                   reason is shown), unverified (no model looked at it).

Every count is computed from the same records:

* `detections`  scanner hits attributed to the change; a hit merged into another finding of the same issue counts once, as a
                merged duplicate, and nowhere else;
* `unique`      findings attributed to the change after merging; each is in exactly one final state;
* `listed`      the unique findings still open after review (reportable states) plus removed security controls, which are a
                fact comparison with no scanner behind them. Severity, attribution and verification breakdowns all describe
                exactly this population.

The status is decided by explicit rules (`status`), and a review with unresolved findings, unanalysed changes, a scanner that
did not run or no AI verification is never reported as clean."""
from __future__ import annotations

from .schema import State

SEV = ["critical", "high", "medium", "low", "info"]
_VER_ORDER = {"confirmed": 0, "unresolved": 1, "unverified": 2}
LIST_CAP = 15


def verification(row: dict) -> tuple[str, str]:
    """(label, reason) for one report row, from its recorded state and failure. Severity plays no part."""
    state, failure = row.get("status"), (row.get("failure") or "").strip()
    if row.get("_control"):
        return "unverified", "a fact from comparing the guards at the merge base and the head; no model reviewed it"
    if state == State.CONFIRMED.value:
        return "confirmed", "a verifier checked the evidence in the repository"
    if state == State.CONFIRMED_NO_ACTION.value:
        return "confirmed, no action", row.get("no_action_reason") or "the verifier confirmed it and found no change is needed"
    if state == State.DIRECT_REPORT.value:
        return "confirmed", "established without a model (a deterministic fact)"
    if state == State.NEEDS_REVIEW.value:
        return "unresolved", row.get("needs_review_reason") or "a refutation was attempted but its evidence did not hold; a person must decide"
    if state == State.UNVERIFIED.value and failure.startswith("no_model"):
        return "unverified", "no AI verification ran for this finding (scanner lead)"
    if failure:
        return "unresolved", failure
    if state == State.INCONCLUSIVE.value:
        why = (row.get("verifier_reasoning") or "").strip() or "; ".join(row.get("missing_information") or [])
        return "unresolved", ("the verifier could not decide" + (f": {why}" if why else ""))
    if state == State.UNVERIFIED.value:
        return "unresolved", "no verdict was obtained; the reason was not recorded"
    return "unresolved", f"state {state}; the reason was not recorded"


def _control_rows(metrics: dict) -> list[dict]:
    out = []
    for c in ((metrics or {}).get("pr_baseline") or {}).get("removed_controls") or []:
        out.append({"_control": True, "rule_id": "security-control-removed", "scanner": "repomap", "title": c.get("title") or "Security check removed",
                    "severity": c.get("severity") or "high", "file": c.get("file"), "line_start": c.get("line"), "line_end": c.get("line"),
                    "cwe": c.get("cwe") or "", "owasp": c.get("owasp") or "", "evidence": c.get("evidence") or [], "pr_attribution": "worsened",
                    "pr_reason": c.get("reason") or "", "remediation": c.get("remediation") or "", "impact": c.get("impact") or "",
                    "endpoint": c.get("endpoint")})
    return out


def build(verified: list[dict], metrics: dict, notes: list[str] | None = None) -> dict:
    """The comment's content, before rendering."""
    notes = notes or []
    pb = (metrics or {}).get("pr_baseline") or None
    rows = [dict(r) for r in verified if not r.get("by_design")]
    controls = [c for c in _control_rows(metrics)
                if not any(r.get("rule_id") == "security-control-removed" and r.get("file") == c["file"] and r.get("line_start") == c["line_start"]
                           for r in rows)]
    listed = rows + controls
    for r in listed:
        r["_ver"], r["_why_ver"] = verification(r)
        r["_attr"] = r.get("pr_attribution") or ("candidate" if pb else "")
    listed.sort(key=lambda r: (_VER_ORDER.get(r["_ver"], 3), SEV.index(r["severity"]) if r.get("severity") in SEV else 9,
                               0 if r["_attr"] == "worsened" else 1, str(r.get("file")), int(r.get("line_start") or 0)))
    final = (metrics or {}).get("final") or {}
    outcomes = (metrics or {}).get("pr_outcomes") or None

    gaps = []
    for n in notes:
        for prefix, kind in (("INCONCLUSIVE: ", "not fully analysed"), ("PR BASELINE UNAVAILABLE: ", "no merge-base comparison")):
            if n.startswith(prefix):
                gaps.append({"kind": kind, "detail": n[len(prefix):]})
        if n.startswith("scanner ") and "DID NOT RUN" in n:
            gaps.append({"kind": "scanner did not run", "detail": n})
    unresolved = [r for r in listed if r["_ver"] == "unresolved"]
    unverified = [r for r in listed if r["_ver"] == "unverified" and not r.get("_control")]
    confirmed = [r for r in listed if r["_ver"] == "confirmed"]
    incomplete = bool(unresolved or gaps or unverified)
    action = bool(confirmed or controls)
    status = ("Action required" + (" · review incomplete" if incomplete else "") if action else
              "Review incomplete" if incomplete else
              "No new issues detected")
    return {"status": status, "action": action, "incomplete": incomplete, "listed": listed, "controls": controls,
            "confirmed": confirmed, "unresolved": unresolved, "unverified": unverified, "gaps": gaps,
            "severity": {s: sum(1 for r in listed if r.get("severity") == s) for s in SEV},
            "attribution": {a: sum(1 for r in listed if r["_attr"] == a) for a in ("new", "worsened", "candidate", "")},
            "refuted": int(final.get("false_positives_refuted", 0) or 0), "outcomes": outcomes, "pr_baseline": pb,
            "by_design": sum(1 for r in verified if r.get("by_design"))}


def _loc(r: dict) -> str:
    a, b = r.get("line_start"), r.get("line_end")
    return f"{r.get('file') or '?'}" + (f":{a}" if a else "") + (f"-{b}" if a and b and b != a else "")


def _cell(text, cap: int = 120) -> str:
    t = " ".join(str(text or "").split()).replace("|", "\\|")
    return t if len(t) <= cap else t[: cap - 1].rstrip() + "…"


def _evidence_lines(r: dict, n: int = 3) -> list[str]:
    out = []
    for e in r.get("evidence") or []:
        if isinstance(e, dict):                  # a verifier's evidence record: file, start_line, end_line, quote, reason, verified
            a, b = e.get("start_line") or e.get("line"), e.get("end_line")
            where = f"{e.get('file') or '?'}" + (f":{a}" if a else "") + (f"-{b}" if a and b and b != a else "")
            what = e.get("reason") or e.get("claim") or e.get("why") or e.get("quote") or ""
            e = f"{where}: {what}" + (" (checked by the verifier)" if e.get("verified") else "")
        if str(e).strip():
            out.append(_cell(e, 160))
        if len(out) >= n:
            break
    return out


_VER_LABEL = {"confirmed": "Confirmed", "unresolved": "Unresolved", "unverified": "Unverified"}
_ATTR_LABEL = {"new": "New", "worsened": "Worsened", "candidate": "Changed files", "": "—"}


def render(m: dict, *, header: str, usage: dict, banner: str = "") -> str:
    """Markdown for the comment. `usage`: hosted_tokens / model_calls / runtime_seconds display strings."""
    out = [header, ""]
    out += [f"**Review status: {m['status']}**", ""]
    if banner:
        out += [f"> {banner}", ""]

    # 2. counts
    listed, sev, att = m["listed"], m["severity"], m["attribution"]
    out += ["#### Findings attributed to this pull request", ""]
    sev_line = ", ".join(f"{sev[s]} {s}" for s in SEV if sev[s]) or "none"
    attr_bits = [f"{att[a]} {_ATTR_LABEL[a].lower()}" for a in ("new", "worsened", "candidate") if att[a]]
    ver_count = {k: sum(1 for r in listed if r["_ver"] == k) for k in ("confirmed", "unresolved", "unverified")}
    ver_bits = [f"{ver_count[k]} {k}" for k in ("confirmed", "unresolved", "unverified") if ver_count[k]]
    out.append(f"**{len(listed)} open finding(s)**" + (f" ({', '.join(attr_bits)})" if attr_bits else "") +
               (f" · verification: {', '.join(ver_bits)}" if ver_bits else "") + f" · severity: {sev_line}")
    o = m["outcomes"]
    if o:
        refuted = sum(v.get(State.REFUTED.value, 0) for v in o["by_attribution"].values())
        filtered = sum(v.get(State.DROPPED.value, 0) + v.get(State.LOW_PRIORITY.value, 0) for v in o["by_attribution"].values())
        out.append(f"From {o['detections']} scanner detection(s) attributed to this change: {o['merged_duplicates']} merged as duplicates of the "
                   f"same issue, leaving {o['unique']} unique finding(s): {o['unique'] - refuted - filtered} still open, {refuted} refuted by the "
                   f"verifier (not listed), {filtered} filtered or deprioritised before review (reasons in the full report)." +
                   (f" Plus {len(m['controls'])} removed security control(s), found by comparing guards rather than by a scanner." if m["controls"] else ""))
    elif m["refuted"]:
        out.append(f"{m['refuted']} finding(s) refuted by the verifier are not listed.")
    out.append("")

    # 3. highest priority
    if listed:
        out += ["#### Highest priority", ""]
        for r in listed[:3]:
            out.append(f"- **{r.get('severity', '?').capitalize()} · {_VER_LABEL[r['_ver']]} · {_ATTR_LABEL.get(r['_attr'], '—')}:** "
                       f"{_cell(r.get('title'), 90)} (`{_loc(r)}`)")
        out.append("")

    # 4. removed controls
    if m["controls"]:
        out += [f"#### Removed security controls ({len(m['controls'])})", ""]
        for c in m["controls"]:
            out.append(f"- **{c.get('endpoint') or c['title']}** at `{_loc(c)}`: {_cell(c.get('pr_reason'), 260)}. "
                       f"{_cell(c.get('impact'), 160)} Classified as *worsened*; {c['_why_ver']}.")
        out.append("")

    # 5. unresolved / incomplete
    if m["unresolved"] or m["gaps"] or m["unverified"]:
        out += ["#### Unresolved or incomplete analysis", ""]
        for r in m["unresolved"]:
            out.append(f"- **Unresolved:** {_cell(r.get('title'), 80)} (`{_loc(r)}`): {_cell(r['_why_ver'], 220)}")
        if m["unverified"]:
            out.append(f"- **Unverified:** {len(m['unverified'])} finding(s) were not reviewed by AI (scanner leads).")
        for g in m["gaps"]:
            out.append(f"- **{g['kind'].capitalize()}:** {_cell(g['detail'], 240)}")
        out += ["", "These are not cleared: none of them is treated as safe. Re-run the review (`--retry-failed`) or investigate them "
                    "manually.", ""]

    # 6. AI usage
    out += [f"**AI usage:** {usage.get('hosted_tokens', '0')} hosted tokens, {usage.get('model_calls', '0')} model calls, "
            f"{usage.get('runtime_seconds', '0')} s.", ""]

    # findings table + details
    if listed:
        out += [f"#### Findings ({len(listed)})", "",
                "| # | Severity | Verification | PR | Finding | Location | CWE · OWASP |", "|---|---|---|---|---|---|---|"]
        for i, r in enumerate(listed[:LIST_CAP], 1):
            std = " · ".join(x for x in (r.get("cwe") or "", (r.get("owasp") or "").split("-")[0]) if x) or "n/a"
            out.append(f"| {i} | {r.get('severity', '?').capitalize()} | {_VER_LABEL[r['_ver']]} | {_ATTR_LABEL.get(r['_attr'], '—')} | "
                       f"**{_cell(r.get('title'), 70)}**<br>`{_cell(r.get('rule_id'), 60)}` | `{_loc(r)}` | {std} |")
        if len(listed) > LIST_CAP:
            out.append(f"| | | | | _{len(listed) - LIST_CAP} more in the full report_ | | |")
        out += ["", "<details><summary>Details: why each finding belongs to this pull request, evidence, verification, fix</summary>", ""]
        for i, r in enumerate(listed[:LIST_CAP], 1):
            out.append(f"**{i}. {_cell(r.get('title'), 90)}** (`{_loc(r)}`)")
            if r.get("pr_reason"):
                out.append(f"- Why this pull request: {_cell(r['pr_reason'], 260)}")
            ev = _evidence_lines(r)
            if ev:
                out.append("- Evidence: " + "; ".join(ev))
            out.append(f"- Verification: {_VER_LABEL[r['_ver']]}, {_cell(r['_why_ver'], 220)}")
            if r.get("remediation"):
                out.append(f"- Fix: {_cell(r['remediation'], 260)}")
            out.append("")
        out.append("</details>")
        out.append("")

    # 7. pre-existing
    pb = m["pr_baseline"]
    if pb:
        u = pb.get("unique") or {}
        t, b = u.get("pre_existing_touched", pb.get("pre_existing_touched", 0)), u.get("pre_existing", pb.get("pre_existing", 0))
        out += ["#### Pre-existing findings and backlog", "",
                f"{t} pre-existing issue(s) in code this pull request edits and {b} elsewhere were present at the merge base "
                f"(`{str(pb.get('merge_base', ''))[:12]}`). They were not re-investigated by AI in this review and are not necessarily safe or fixed; "
                "the scheduled full scan tracks them.", ""]
        if pb.get("touched_list"):
            out += [f"<details><summary>{len(pb['touched_list'])} pre-existing issue(s) in code this pull request edits (FYI)</summary>", ""]
            for d in pb["touched_list"]:
                out.append(f"- `{d.get('file')}:{d.get('line')}` {_cell(d.get('title'), 80)}: {_cell(d.get('reason'), 140)}")
            out += ["", "</details>", ""]

        # 8. fixed
        fixed, sup = pb.get("fixed_list") or [], pb.get("superseded_list") or []
        out += ["#### Fixed findings", ""]
        if fixed:
            for d in fixed:
                out.append(f"- Resolved: `{d.get('file')}:{d.get('line')}` (line at the merge base) {_cell(d.get('title'), 90)}")
        else:
            out.append("None: no finding present at the merge base is gone after this change.")
        for d in sup:
            out.append(f"- Not fixed, replaced by a worse finding: `{d.get('file')}:{d.get('line')}` {_cell(d.get('title'), 80)} is now "
                       f"`{d.get('by')}`")
        out.append("")
    return "\n".join(out).rstrip() + "\n"
