"""Score a finished triage-pipeline run against a reviewed benchmark, and say which layer lost each miss.

    python -m evaluation.triage_benchmark --run-dir <.../triage/run-id> --truth <ground-truth.json> --benchmark <name> --out <dir>

Matching is semantic (the judge in `repomap.sast.benchmark`, three votes, all recorded). The ground truth is read here, after the
run: the pipeline never sees it. A reference finding is DETECTED when a CONFIRMED or DIRECT_REPORT pipeline finding describes the
same underlying defect; INCONCLUSIVE findings are matched separately and reported as "reported but undecided", never as detections.

For every reference finding that is not detected, the layer that lost it is named, from the findings the pipeline did produce at that
location:

    SCANNER        no scanner reported anything on the reference location, OR it reported only findings that do not describe the
                   reference defect (a different issue nearby is not progress: the judge decides whether a nearby finding is the same defect)
    PREFILTER      a finding existed and the pre-filter dropped it
    CLEF           a finding existed and Clef routed it to low priority
    HYPOTHESIS     a finding existed and the investigation failed to produce a hypothesis
    VERIFICATION   a finding existed and was REFUTED or ended INCONCLUSIVE
    WRONG_ISSUE    findings were confirmed at the location but none describes the reference defect (the scanner saw a different issue)
    JUDGE          a confirmed finding that looks like the reference was not credited (inspect the votes before blaming the pipeline)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from repomap.sast.benchmark import evaluate, load_truth                                    # noqa: E402
from repomap.sast.schema import CONFIRMED, LIKELY, AgentFinding, Evidence                 # noqa: E402
from repomap.triage.schema import Finding, FindingAnalysis                               # noqa: E402
from repomap.triage.store import RunStore                                                 # noqa: E402

PROGRESS = ["SCANNER", "PREFILTER", "CLEF", "HYPOTHESIS", "VERIFICATION", "WRONG_ISSUE"]
STATE_LAYER = {"DROPPED": "PREFILTER", "LOW_PRIORITY": "CLEF", "REFUTED": "VERIFICATION", "INCONCLUSIVE": "VERIFICATION",
               "CONFIRMED": "WRONG_ISSUE", "DIRECT_REPORT": "WRONG_ISSUE"}


def load_run(run_dir: Path) -> tuple[list[Finding], dict[str, FindingAnalysis], dict]:
    store = RunStore(run_dir.parent, run_dir.name)
    meta = store.load_meta()
    findings, analyses = store.load()
    return findings, analyses, meta


def to_agent_findings(findings: list[Finding], analyses: dict) -> list[AgentFinding]:
    """The pipeline's reportable findings as AgentFindings the semantic judge can read. CONFIRMED / DIRECT_REPORT -> CONFIRMED,
    INCONCLUSIVE -> LIKELY (so the two can be scored apart); everything else is not offered to the judge."""
    out = []
    for f in findings:
        if f.state not in ("CONFIRMED", "DIRECT_REPORT", "INCONCLUSIVE"):
            continue
        a = analyses.get(f.id) or FindingAnalysis(f.id)
        h = a.hypothesis or {}
        title = f"{f.title} ({h.get('vulnerability_type') or f.category})"
        desc = " ".join(x for x in (h.get("root_cause"), f.message, (a.verifier_reasoning or "")[:500], (a.reasoning or "")[:200]) if x)
        ev = [Evidence(e["file"], e.get("start_line", 0), e.get("end_line", 0), reason=e.get("reason", ""), verified=True) for e in a.evidence]
        ev = ev or [Evidence(f.file, f.line_start, f.line_end, verified=True)]
        af = AgentFinding(title=title[:200], category=f.category, severity=f.severity, description=desc[:2400], evidence=ev,
                          verdict=CONFIRMED if f.state in ("CONFIRMED", "DIRECT_REPORT") else LIKELY,
                          attack_path=h.get("attack_path") or [])
        af.finalize()
        af.id = "pf_" + f.id                                           # keep the pipeline finding id recoverable from the match
        out.append(af)
    return out


def candidate_findings(findings: list[Finding], analyses: dict, ref: dict) -> list[AgentFinding]:
    """Every finding near a reference, in ANY state (dropped, refuted, low priority too), as judgeable findings: the question this answers is
    "did the pipeline ever hold a finding about this defect", whatever became of it."""
    out = []
    for f in findings:
        if not near(f, ref):
            continue
        a = analyses.get(f.id) or FindingAnalysis(f.id)
        h = a.hypothesis or {}
        desc = " ".join(x for x in (h.get("root_cause"), f.message, f.snippet[:300]) if x)
        af = AgentFinding(title=f"{f.title} ({h.get('vulnerability_type') or f.category})"[:200], category=f.category, severity=f.severity,
                          description=desc[:1800], evidence=[Evidence(f.file, f.line_start, f.line_end, verified=True)], verdict=CONFIRMED,
                          attack_path=h.get("attack_path") or [])
        af.finalize()
        af.id = "pf_" + f.id
        out.append(af)
    return out


def judge_relevance(refs: list[dict], findings: list[Finding], analyses: dict, router) -> dict:
    """ref id -> Match: does any finding near the reference describe the same defect, whatever its state?"""
    out = {}
    for ref in refs:
        cands = candidate_findings(findings, analyses, ref)
        out[ref["finding_id"]] = evaluate([ref], cands, router, counted=(CONFIRMED,))[0] if cands else None
    return out


def near(f: Finding, ref: dict, slack: int = 15) -> bool:
    """Is this finding on a reference location? A reference without line numbers (or a directory) matches by file."""
    for i, path in enumerate(ref["files"]):
        p = path.replace("\\", "/")
        in_file = f.file == p or (not re.search(r"\.\w+$", p.rsplit("/", 1)[-1]) and f.file.startswith(p.rstrip("/") + "/"))
        if not in_file:
            continue
        spans = ref.get("lines") or []
        span = spans[i] if i < len(spans) else None
        if not span or span[0] is None:
            return True
        if span[0] - slack <= f.line_end and f.line_start <= span[1] + slack:
            return True
    return False


def diagnose(refs: list[dict], findings: list[Finding], analyses: dict, strict: dict, inclusive: dict, scanner_total: int,
             relevance: dict | None = None) -> list[dict]:
    rows = []
    by_id = {"pf_" + f.id: f for f in findings}
    for ref in refs:
        fid = ref["finding_id"]
        cands = [f for f in findings if near(f, ref)]
        ms, mi = strict.get(fid), inclusive.get(fid)
        row = {"id": fid, "title": ref["title"], "severity": ref["severity"], "detected": bool(ms and ms.matched),
               "reported_undecided": bool(not (ms and ms.matched) and mi and mi.matched),
               "matched_pipeline_finding": (ms.matched if ms and ms.matched else (mi.matched if mi and mi.matched else None)),
               "votes_strict": ms.votes if ms else [], "judge_disagreement": ms.disagreement if ms else "",
               "candidates": [{"id": f.id, "scanner": f.scanner, "rule": f.rule_id.split(".")[-1], "location": f.normalized_location,
                               "category": f.category, "state": f.state,
                               "why": (analyses[f.id].prefilter.get("reason") if f.state == "DROPPED" and f.id in analyses else
                                       (analyses[f.id].failure or analyses[f.id].reasoning[:140]) if f.id in analyses else "")}
                              for f in cands]}
        if row["detected"]:
            row["layer"], row["explanation"] = "", "credited by the judge"
        elif not cands:
            row["layer"] = "SCANNER"
            row["explanation"] = (f"none of the {scanner_total} scanner findings is on the reference location "
                                  f"({', '.join(ref['files'])[:120]})")
        elif relevance is not None and not (relevance.get(fid) and relevance[fid].matched):
            rules = sorted({f.rule_id.split(".")[-1] for f in cands})
            row["layer"] = "SCANNER"
            row["explanation"] = (f"{len(cands)} finding(s) near the location ({', '.join(rules)[:100]}) but none describes the reference "
                                  f"defect: a different issue, not the one that was missed")
            row["votes_relevance"] = relevance[fid].votes if relevance.get(fid) else []
        else:
            on_topic = by_id.get(relevance[fid].matched) if (relevance and relevance.get(fid)) else None
            pool = [on_topic] if on_topic is not None else cands
            best = max((STATE_LAYER.get(f.state, "HYPOTHESIS") for f in pool), key=lambda l: PROGRESS.index(l))
            states = sorted({f.state for f in pool})
            if best == "WRONG_ISSUE" and row["reported_undecided"]:
                best = "VERIFICATION"
            if best == "WRONG_ISSUE" and on_topic is not None:
                best = "JUDGE"                  # a confirmed finding on this very defect exists but the strict judge did not credit it
            row["layer"] = best
            row["explanation"] = (f"{'the finding about this defect' if on_topic is not None else str(len(cands)) + ' finding(s) on the location'}"
                                  f", states {states}; furthest progress: {best}")
        rows.append(row)
    return rows


def format_report(name: str, rows: list[dict], meta: dict, metrics: dict | None) -> str:
    det = sum(1 for r in rows if r["detected"])
    und = sum(1 for r in rows if r["reported_undecided"])
    lines = [f"RepoMap finding-driven pipeline vs {name}", "=" * 40, f"models: {meta.get('models')}",
             f"detected: {det}/{len(rows)}    reported but undecided (INCONCLUSIVE, not counted): {und}", ""]
    lines.append(f"{'ref':<7}{'result':<11}{'layer':<14}title")
    for r in rows:
        res = "DETECTED" if r["detected"] else ("undecided" if r["reported_undecided"] else "MISSED")
        lines.append(f"{r['id']:<7}{res:<11}{r['layer'] or '-':<14}{r['title'][:70]}")
    lines.append("")
    for r in rows:
        if r["detected"]:
            lines.append(f"{r['id']} DETECTED by {r['matched_pipeline_finding']}; judge votes {[v['pick'] is not None for v in r['votes_strict']]}"
                         + (f" (disagreement {r['judge_disagreement']})" if r["judge_disagreement"] else ""))
        else:
            lines.append(f"{r['id']} {r['layer']}: {r['explanation']}")
            for c in r["candidates"][:6]:
                lines.append(f"      - {c['scanner']} {c['rule']} {c['location']} [{c['category']}] {c['state']}  {c['why'][:90]}")
    layers: dict[str, list[str]] = {}
    for r in rows:
        if r["layer"]:
            layers.setdefault(r["layer"], []).append(r["id"])
    lines += ["", "misses by layer: " + ("; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(layers.items(), key=lambda kv: -len(kv[1]))) or "none")]
    if metrics:
        f = metrics.get("final", {})
        lines.append(f"pipeline: {f.get('confirmed_vulnerabilities')} confirmed, {f.get('direct_reports')} direct, {f.get('inconclusive')} inconclusive, "
                     f"{f.get('false_positives_refuted')} refuted, {f.get('dropped_by_prefilter')} dropped, {f.get('low_priority_logged')} low priority; "
                     f"scanner findings {metrics.get('scanner', {}).get('raw')}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--truth", type=Path, required=True, help="ground-truth file (see repomap/sast/benchmark.py)")
    ap.add_argument("--benchmark", required=True, help="the benchmark name inside --truth")
    ap.add_argument("--judge-model", default="gpt-5.6-sol")
    ap.add_argument("--judge-provider", default="openai")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()
    for line in (Path(__file__).resolve().parents[1] / ".env").read_text("utf-8").splitlines() if (Path(__file__).resolve().parents[1] / ".env").is_file() else []:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    os.environ["REPO_MAP_AI_FALLBACK"] = "0"
    from repomap.sast.providers import build_router
    router, _ = build_router(provider=a.judge_provider, model=a.judge_model)
    findings, analyses, meta = load_run(a.run_dir)
    refs = [t for t in load_truth(a.truth) if t["benchmark"] == a.benchmark]
    agent = to_agent_findings(findings, analyses)
    strict = {m.finding_id: m for m in evaluate(refs, agent, router, counted=(CONFIRMED,))}
    inclusive = {m.finding_id: m for m in evaluate(refs, agent, router, counted=(CONFIRMED, LIKELY))}
    relevance = judge_relevance(refs, findings, analyses, router)
    rows = diagnose(refs, findings, analyses, strict, inclusive, len(findings), relevance)
    metrics = meta.get("final_metrics")
    text = format_report(a.benchmark, rows, meta, metrics) + f"\njudge: {router.describe().get('reasoning')} (3 votes per reference)"
    print(text)
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / f"{a.benchmark}-comparison.txt").write_text(text, encoding="utf-8")
        (a.out / f"{a.benchmark}-comparison.json").write_text(json.dumps({"rows": rows, "judge": router.describe()}, indent=1, default=str),
                                                               encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
