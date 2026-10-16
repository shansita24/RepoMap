"""Per-finding diagnosis of a benchmark run: for every reviewed finding, which layer of the pipeline lost it.

A score says how many reviewed findings were credited. It does not say why the others were not. The pipeline has
distinct layers, and a miss in each calls for a different fix:

  ENUMERATION          was the code that holds the defect on the agent's work list at all?
  INVESTIGATION        did an analyst open that code and judge it?
  HYPOTHESIS           did any hypothesis, of any eventual verdict, describe this defect?
  EVIDENCE             did that hypothesis keep verified evidence?
  VERIFICATION         did the independent verifier confirm it (not reject or leave it uncertain)?
  FINDING SEPARATION   was it judged an issue and then filed inside a finding about something else?
  DEDUPLICATION        did a confirmed hypothesis disappear into a merged finding that no longer describes it?
  REPORTING            did a confirmed, unmerged finding fail to reach the final list?
  JUDGE                did the semantic judge's votes disagree about this row?

Every layer is PASS, FAIL or n/a; the root cause is the first FAIL. Nothing here changes a finding: it only reads
the run.
"""
from __future__ import annotations

from .schema import CONFIRMED, AgentFinding, Evidence

LAYERS = ("ENUMERATION", "INVESTIGATION", "HYPOTHESIS", "EVIDENCE", "VERIFICATION", "FINDING SEPARATION",
          "DEDUPLICATION", "REPORTING", "JUDGE")
_WINDOW = 40


def _near(item: dict, truth: dict) -> bool:
    files = {str(f).replace("\\", "/") for f in truth["files"]}
    if item["file"] not in files:
        return False
    spans = truth.get("lines") or []
    if not spans or item["line"] <= 1:
        return True
    return any(a - _WINDOW <= item["line"] <= b + _WINDOW for a, b in spans if isinstance(a, int) and isinstance(b, int))


def pre_merge_findings(run) -> list[AgentFinding]:
    """Every verified hypothesis before deduplication, whatever its verdict, as AgentFindings the judge can read."""
    out = []
    for d in run.result.pre_merge:
        ev = [Evidence(e[0], e[1], e[2], verified=True) for e in d.get("evidence", [])]
        f = AgentFinding(title=d["title"], description=d.get("description", ""), severity=d.get("severity", "medium"),
                         attack_path=d.get("attack_path", []), evidence=ev, verdict=d["verdict"], family=d.get("family", ""),
                         related=d.get("related", []))
        f.id = d["id"]
        out.append(f)
    return out


def diagnose(truth_rows: list[dict], run, router) -> list[dict]:
    from .benchmark import evaluate
    raw = pre_merge_findings(run)
    hyp = {m.finding_id: m for m in evaluate(truth_rows, raw, router, counted=("CONFIRMED", "LIKELY", "UNCERTAIN", "REJECTED"))}
    final = {m.finding_id: m for m in run.matches.get("confirmed", [])}
    rows = []
    for t in truth_rows:
        fid = t["finding_id"]
        items = [i for i in run.result.items if _near(i, t)]
        h, f = hyp.get(fid), final.get(fid)
        raw_hit = next((r for r in raw if h and h.matched == r.id), None)
        judged_issue = [i for i in items if i["result"] == "issue"]
        L: dict[str, str] = {}
        note: dict[str, str] = {}
        L["ENUMERATION"] = "PASS" if items else "FAIL"
        if not run.result.items:
            L["ENUMERATION"] = "n/a"
        read = [i for i in items if i["read"] and i["result"] in ("issue", "safe")]
        L["INVESTIGATION"] = "n/a" if not items else ("PASS" if read else "FAIL")
        if items and not read:
            note["INVESTIGATION"] = f"{len(items)} item(s) on the list, none judged after reading"
        L["HYPOTHESIS"] = "PASS" if raw_hit else "FAIL"
        L["EVIDENCE"] = "n/a" if not raw_hit else ("PASS" if raw_hit.evidence else "FAIL")
        L["VERIFICATION"] = "n/a" if not raw_hit else ("PASS" if raw_hit.verdict == CONFIRMED else "FAIL")
        if raw_hit and raw_hit.verdict != CONFIRMED:
            note["VERIFICATION"] = f"verdict {raw_hit.verdict}: {raw_hit.title[:70]}"
        if raw_hit:
            L["FINDING SEPARATION"] = "n/a"
        elif judged_issue:
            L["FINDING SEPARATION"] = "FAIL"
            titles = sorted({i["finding"] for i in judged_issue if i["finding"]})
            note["FINDING SEPARATION"] = ("judged an issue, " + (f"filed inside finding(s) {', '.join(titles)[:60]}"
                                                                 if titles else "never filed as a finding"))
        else:
            L["FINDING SEPARATION"] = "n/a"
        counted = bool(f and f.matched)
        if raw_hit and raw_hit.verdict == CONFIRMED:
            L["DEDUPLICATION"] = "PASS" if counted else "FAIL"
            if not counted:
                note["DEDUPLICATION"] = "a confirmed hypothesis exists before merging but no final finding is credited"
            L["REPORTING"] = "PASS" if counted or L["DEDUPLICATION"] == "FAIL" else "FAIL"
        else:
            L["DEDUPLICATION"] = L["REPORTING"] = "n/a"
        dis = f.disagreement if f else ""
        L["JUDGE"] = "DISAGREE " + dis if dis else ("PASS" if f and f.votes else "n/a")
        cause = "FINDING SEPARATION" if L["FINDING SEPARATION"] == "FAIL" else next((k for k in LAYERS if L[k] == "FAIL"), "")
        if counted:
            cause = ""
        elif not cause:
            cause = "JUDGE" if dis else "UNKNOWN"
        rows.append({"id": fid, "title": t["title"], "found": counted, "final_finding": f.matched if f else None,
                     "layers": L, "notes": note, "root_cause": cause,
                     "hypothesis_title": raw_hit.title if raw_hit else None,
                     "hypothesis_verdict": raw_hit.verdict if raw_hit else None,
                     "judge_votes": f.votes if f else [], "judge_disagreement": dis,
                     "work_items_near": [i["id"] for i in items][:12]})
    return rows


def format_diagnosis(rows: list[dict], run) -> str:
    out = [f"{run.name}: diagnostic matrix", ""]
    out.append(f"{'SR':<7}{'result':<8}" + "".join(f"{k[:6]:<8}" for k in LAYERS) + "root cause")
    for r in rows:
        out.append(f"{r['id']:<7}{('FOUND' if r['found'] else 'MISSED'):<8}"
                   + "".join(f"{r['layers'][k].split()[0]:<8}" for k in LAYERS) + (r["root_cause"] or "-"))
    out.append("")
    for r in rows:
        if r["found"]:
            continue
        out.append(f"{r['id']} missed because {r['root_cause']}"
                   + (f": {r['notes'].get(r['root_cause'], '')}" if r["notes"].get(r["root_cause"]) else ""))
    votes = [r for r in rows if r["judge_disagreement"]]
    out += ["", f"judge disagreement on {len(votes)}/{len(rows)} credited rows"
            + ("".join(f"; {r['id']} {r['judge_disagreement']}" for r in votes) if votes else "")]
    return "\n".join(out)
