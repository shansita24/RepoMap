"""Deterministic recall check of a finished triage run against a manually reviewed benchmark, plus what a Clef cutoff would have cost.

    python -m evaluation.reference_recall --run-dir <.../triage/run-id> [--run-dir ...] [--benchmark promptme]

No model is used: a reference finding is matched to pipeline findings by LOCATION (the file and lines the review cites) and by RULE FAMILY (the families
the reference's `hit_rules` name), so a nearby finding about a different issue is not credited. Each reference ends in one of:

    SETTLED            an on-topic finding is CONFIRMED or a DIRECT_REPORT
    HELD               on-topic findings exist but are NEEDS_REVIEW, INCONCLUSIVE or UNVERIFIED: a person must decide; nothing was dismissed
    WRONGLY_DISMISSED  every on-topic finding was REFUTED (the review says the defect is real): a false negative
    FILTERED           an on-topic finding existed but never reached a model (dropped by a filter or logged as low priority)
    NOT_REPORTED       no scanner finding on the location describes the defect

`cutoff_recall` answers the question the confidence cutoff raises: if only findings Clef scores at or above T were investigated, how many of the
reference defects would still reach a model? It only measures; nothing in the pipeline applies a cutoff by default, and with so few labelled
references (9 here) the result says whether a cutoff is unsafe, never that one is safe.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.triage_benchmark import load_run, near                      # noqa: E402
from repomap.sast.benchmark import load_truth                              # noqa: E402
from repomap.triage.families import rule_family                            # noqa: E402

SETTLED_STATES = {"CONFIRMED", "DIRECT_REPORT"}
HELD_STATES = {"NEEDS_REVIEW", "INCONCLUSIVE", "UNVERIFIED"}
RANK = ["NOT_REPORTED", "FILTERED", "WRONGLY_DISMISSED", "HELD", "SETTLED"]


def load_refs(benchmark: str) -> list[dict]:
    """The reviewed references: locations from the ground-truth file, the defect's rule families (`hit_rules`) from the benchmark file of the same name."""
    rules = {}
    path = Path(__file__).resolve().parent / "benchmarks" / f"{benchmark}.json"
    if path.is_file():
        rules = {x["id"]: x.get("hit_rules") or [] for x in json.loads(path.read_text("utf-8")).get("findings", [])}
    return [{**t, "hit_rules": t.get("hit_rules") or rules.get(t["finding_id"], [])} for t in load_truth() if t["benchmark"] == benchmark]


def families_for(ref: dict) -> set[str]:
    out = set()
    for r in ref.get("hit_rules") or []:
        out.add(r)
        out.add(rule_family("repomap", r, ""))
    return out


def on_topic(f, fams: set[str]) -> bool:
    return bool({f.rule_id, rule_family(f.scanner, f.rule_id, f.category)} & fams)


def outcome_for(states: list[str]) -> str:
    if any(s in SETTLED_STATES for s in states):
        return "SETTLED"
    if any(s in HELD_STATES for s in states):
        return "HELD"
    if states and all(s == "REFUTED" for s in states):
        return "WRONGLY_DISMISSED"
    if states:
        return "FILTERED"
    return "NOT_REPORTED"


def resolve(f, by_id: dict, analyses: dict):
    """A finding folded into another (the same defect grouped across apps, or a duplicate) is judged by the finding it was folded into: that is the one the
    pipeline investigated, and its verdict covers the others."""
    for _ in range(4):
        a = analyses.get(f.id)
        nxt = ((a.prefilter or {}).get("grouped_into") or (a.prefilter or {}).get("duplicate_of")) if a and f.state == "DROPPED" else None
        if not nxt or nxt not in by_id:
            return f
        f = by_id[nxt]
    return f


def score_findings(refs: list[dict], findings: list, analyses: dict) -> list[dict]:
    rows = []
    by_id = {f.id: f for f in findings}
    for ref in refs:
        fams = families_for(ref)
        cands = list({x.id: x for x in (resolve(f, by_id, analyses) for f in findings if near(f, ref) and on_topic(f, fams))}.values())
        scored = [analyses[f.id].clef.get("p_exploitable") for f in cands if f.id in analyses and analyses[f.id].clef and analyses[f.id].clef.get("p_exploitable") is not None]
        rows.append({"id": ref["finding_id"], "title": ref["title"], "severity": ref["severity"], "outcome": outcome_for([f.state for f in cands]),
                     "states": sorted({f.state for f in cands}), "clef_p_exploitable": round(max(scored), 2) if scored else None,
                     "needed_a_model": bool(cands) and not all(f.state in ("DIRECT_REPORT", "DROPPED", "LOW_PRIORITY") for f in cands) or any(
                         (analyses.get(f.id) and (analyses[f.id].cost.get("hypothesis") or analyses[f.id].cost.get("assessor") or analyses[f.id].cost.get("verifier"))) for f in cands),
                     "assessment_modes": sorted({analyses[f.id].assessment_mode or "deep" for f in cands if f.id in analyses and f.state in
                                                 ("CONFIRMED", "REFUTED", "NEEDS_REVIEW", "INCONCLUSIVE")})})
    return rows


def cutoff_recall(rows: list[dict], thresholds=(0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8)) -> list[dict]:
    """Of the references that were reported at all, how many would still reach a model if only findings scored >= T were investigated. A reference
    with no Clef score (a deterministic report, for example) never depends on a cutoff and is counted as kept."""
    reported = [r for r in rows if r["outcome"] != "NOT_REPORTED"]
    out = []
    for t in thresholds:
        kept = [r for r in reported if r["clef_p_exploitable"] is None or r["clef_p_exploitable"] >= t]
        lost = [r["id"] for r in reported if r not in kept]
        out.append({"cutoff": t, "references_kept": len(kept), "of": len(reported), "recall": round(len(kept) / len(reported), 2) if reported else None, "lost": lost})
    return out


def summarize(rows: list[dict]) -> dict:
    c = {k: sum(1 for r in rows if r["outcome"] == k) for k in RANK}
    return {"references": len(rows), **c, "false_negatives": c["WRONGLY_DISMISSED"], "reached_a_verdict_or_a_person": c["SETTLED"] + c["HELD"]}


def format_text(name: str, rows: list[dict], summary: dict, cutoffs: list[dict]) -> str:
    lines = [f"{name}: {summary['references']} reviewed reference findings", f"{'id':<7}{'outcome':<19}{'clef p':<8}{'modes':<22}states"]
    for r in rows:
        lines.append(f"{r['id']:<7}{r['outcome']:<19}{str(r['clef_p_exploitable']):<8}{','.join(r['assessment_modes']) or '-':<22}{','.join(r['states']) or '-'}")
    lines.append("settled {SETTLED}  held for a person {HELD}  wrongly dismissed {WRONGLY_DISMISSED}  filtered {FILTERED}  not reported {NOT_REPORTED}".format(**summary))
    lines.append("a Clef cutoff would keep: " + "  ".join(f"T={c['cutoff']}: {c['references_kept']}/{c['of']}" + (f" (loses {', '.join(c['lost'])})" if c["lost"] else "") for c in cutoffs))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, action="append", required=True)
    ap.add_argument("--benchmark", default="promptme")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    refs = load_refs(a.benchmark)
    out = {}
    for d in a.run_dir:
        findings, analyses, _ = load_run(d)
        rows = score_findings(refs, findings, analyses)
        out[d.name] = {"rows": rows, "summary": summarize(rows), "cutoffs": cutoff_recall(rows)}
        if not a.json:
            print(format_text(f"{d.name} vs {a.benchmark}", rows, out[d.name]["summary"], out[d.name]["cutoffs"]), "\n")
    if a.json:
        print(json.dumps(out, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
