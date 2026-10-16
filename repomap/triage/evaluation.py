"""Phase J instruments: calibrate Clef on labelled findings, and test whether a model can drive the investigation tools.

Neither experiment chooses anything automatically. `clef_experiment` reports precision, recall, false positives and
negatives at every threshold and how well the scores are calibrated; it may *suggest* thresholds, with the sample size beside
the suggestion. `toolcall_experiment` reports how reliably a model calls the four tools and finishes an investigation; it says
whether a configured acceptance bar was met. A person decides.

Corpus format (JSON):
    {"repo": "path/to/checkout",
     "findings": [{"id": "dvwa-1", "scanner": "semgrep", "rule_id": "...", "category": "sql-injection", "severity": "high",
                   "file": "vulnerabilities/sqli/source/low.php", "line_start": 12, "line_end": 12, "message": "...",
                   "label": "exploitable" | "false_positive" | "ambiguous", "complexity": "simple" | "cross_file" | "dataflow"}]}
"""
from __future__ import annotations

import json
import math
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import clef as K
from .config import Thresholds
from .hypothesis import HypothesisAgent
from .llm import StageClient
from .prefilter import _read
from .schema import Finding, FindingAnalysis
from .tools import TriageTools

LABELS = ("exploitable", "false_positive", "ambiguous")
COMPLEXITY = ("simple", "cross_file", "dataflow")


def load_corpus(path: Path) -> tuple[Path, list[tuple[Finding, dict]]]:
    doc = json.loads(Path(path).read_text("utf-8"))
    repo = Path(os.path.expandvars(doc["repo"]))              # "$DVWA_DIR" keeps a corpus portable across machines
    if "$" in str(repo) or "%" in str(repo):
        raise ValueError(f"corpus repo {doc['repo']!r} refers to an environment variable that is not set")
    if not repo.is_absolute():
        repo = (Path(path).parent / repo).resolve()
    out = []
    for d in doc["findings"]:
        if d.get("label") not in LABELS:
            raise ValueError(f"{d.get('id')}: label must be one of {LABELS}")
        lines = _read(repo, d["file"])
        start, end = int(d["line_start"]), int(d.get("line_end") or d["line_start"])
        snippet = "\n".join(lines[start - 1: end + 2]) if lines else ""
        f = Finding(d["scanner"], d["rule_id"], d.get("title") or d["rule_id"], d["category"], d.get("severity", "medium"),
                    d.get("confidence", "medium"), d["file"], start, end, d.get("message", ""), snippet=snippet, repository=repo.name,
                    metadata=d.get("metadata") or {})
        out.append((f, {"label": d["label"], "complexity": d.get("complexity", "simple"), "corpus_id": d.get("id", f.id)}))
    return repo, out


# ---------------------------------------------------------------------------
# Clef calibration
# ---------------------------------------------------------------------------

def auroc(pos: list[float], neg: list[float]) -> float | None:
    if not pos or not neg:
        return None
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return round(wins / (len(pos) * len(neg)), 4)


def confusion(rows: list[tuple[float, bool]], t: float) -> dict:
    tp = sum(1 for p, y in rows if p >= t and y)
    fp = sum(1 for p, y in rows if p >= t and not y)
    fn = sum(1 for p, y in rows if p < t and y)
    tn = sum(1 for p, y in rows if p < t and not y)
    return {"threshold": t, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None, "recall": round(tp / (tp + fn), 4) if tp + fn else None}


def calibration(rows: list[tuple[float, bool]], bins: int = 5) -> dict:
    """Brier score and expected calibration error: does a score of 0.9 mean ~90% are exploitable?"""
    if not rows:
        return {"brier": None, "ece": None, "bins": []}
    brier = sum((p - (1.0 if y else 0.0)) ** 2 for p, y in rows) / len(rows)
    out, ece = [], 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        inb = [(p, y) for p, y in rows if (lo <= p < hi) or (b == bins - 1 and p == 1.0)]
        if not inb:
            continue
        conf, acc = sum(p for p, _ in inb) / len(inb), sum(1 for _, y in inb if y) / len(inb)
        ece += len(inb) / len(rows) * abs(conf - acc)
        out.append({"range": [round(lo, 2), round(hi, 2)], "n": len(inb), "mean_score": round(conf, 3), "exploitable_rate": round(acc, 3)})
    return {"brier": round(brier, 4), "ece": round(ece, 4), "bins": out}


def clef_experiment(items: list[tuple[Finding, dict]], backend, *, repo: Path | None = None, with_context: bool = True, sweep: tuple[float, ...] = tuple(round(x / 20, 2) for x in range(1, 20)),
                    min_recall_for_low: float = 0.95, min_precision_for_high: float = 0.95) -> dict:
    """Score every labelled finding with Clef and report how well the scores separate real from false findings."""
    scored, errors = [], []
    for f, meta in items:
        a = FindingAnalysis(f.id)
        try:
            ctx_code = K.code_context(repo, f) if (repo and with_context) else None
            p, cp = K.parse_answers(backend.score(K.build_record(f, a, ctx_code)))
        except (K.ClefUnavailable, ValueError, KeyError) as e:
            errors.append({"id": meta["corpus_id"], "error": str(e)[:200]})
            continue
        scored.append({"id": meta["corpus_id"], "label": meta["label"], "complexity": meta["complexity"], "category": f.category,
                       "p_exploitable": p, "p_needs_context": cp})
    decided = [(s["p_exploitable"], s["label"] == "exploitable") for s in scored if s["label"] != "ambiguous"]
    ambiguous = [s["p_exploitable"] for s in scored if s["label"] == "ambiguous"]
    table = [confusion(decided, t) for t in sweep]
    pos = [p for p, y in decided if y]
    neg = [p for p, y in decided if not y]
    low = [r["threshold"] for r in table if r["recall"] is not None and r["recall"] >= min_recall_for_low]
    high = [r["threshold"] for r in table if r["precision"] is not None and r["precision"] >= min_precision_for_high]
    n = len(decided)
    lo, hi = (max(low) if low else None), (min(high) if high else None)
    separable = lo is not None and hi is not None and lo > hi
    if separable:                       # the classes do not overlap in this sample: any threshold between hi and lo works; use the middle
        lo = hi = round((lo + hi) / 2, 2)
    return {
        "n_scored": len(scored), "n_errors": len(errors), "errors": errors, "n_decided": n, "n_exploitable": len(pos), "n_false_positive": len(neg),
        "n_ambiguous": len(ambiguous), "auroc": auroc(pos, neg), "calibration": calibration(decided), "threshold_table": table,
        "ambiguous_scores": sorted(round(x, 3) for x in ambiguous),
        "mean_score": {"exploitable": round(sum(pos) / len(pos), 3) if pos else None, "false_positive": round(sum(neg) / len(neg), 3) if neg else None},
        "suggestion": {"clef_low": lo, "clef_high": hi, "classes_separate_cleanly_in_this_sample": separable,
                       "rule": f"low = the highest threshold keeping recall >= {min_recall_for_low}; high = the lowest keeping precision >= {min_precision_for_high}",
                       "sample_size": n,
                       "caveat": ("a suggestion, not a setting: " + (f"only {n} decided findings, far too few to trust a threshold; " if n < 100 else "")
                                  + ("a clean split on a small sample is not evidence of a clean split in general; " if separable else "")
                                  + "validate on findings from a different repository before using it")},
        "by_complexity": _by(scored, "complexity"), "by_category": _by(scored, "category"),
        "scored": scored,                                   # every finding's scores, so a miss can be inspected, not just averaged
    }


def _by(scored: list[dict], key: str) -> dict:
    out: dict[str, dict] = {}
    for s in scored:
        d = out.setdefault(s[key], {"n": 0, "mean_p": 0.0})
        d["n"] += 1
        d["mean_p"] += s["p_exploitable"]
    return {k: {"n": v["n"], "mean_p": round(v["mean_p"] / v["n"], 3)} for k, v in out.items()}


def estimate_clef_cost(items: list[tuple[Finding, dict]], backend, repo: Path | None = None) -> float:
    """Neurons a Clef experiment on this corpus would cost (hosted backends only): the experiment refuses to start if it would not fit."""
    model = getattr(backend, "model", "")
    return round(sum(K.estimate_neurons({"state": rec["state"], "questions": rec["questions"]}, model)
                     for rec in (K.build_record(f, FindingAnalysis(f.id), K.code_context(repo, f) if repo else None) for f, _ in items)), 2)


def format_clef_report(r: dict) -> str:
    lines = [f"Clef experiment: {r['n_scored']} scored ({r['n_errors']} errors); {r['n_exploitable']} exploitable, "
             f"{r['n_false_positive']} false positive, {r['n_ambiguous']} ambiguous",
             f"AUROC {r['auroc']}  Brier {r['calibration']['brier']}  ECE {r['calibration']['ece']}",
             f"mean score: exploitable {r['mean_score']['exploitable']}, false positive {r['mean_score']['false_positive']}", "",
             "threshold  precision  recall  TP  FP  FN  TN"]
    for t in r["threshold_table"]:
        lines.append(f"{t['threshold']:>9}  {str(t['precision']):>9}  {str(t['recall']):>6}  {t['tp']:>2}  {t['fp']:>2}  {t['fn']:>2}  {t['tn']:>2}")
    lines += ["", "per finding (label, P(exploitable), P(needs_context)):"]
    for x in sorted(r.get("scored", []), key=lambda x: -x["p_exploitable"]):
        lines.append(f"  {x['id']:<9} {x['label']:<14} {x['p_exploitable']:.3f}  {x['p_needs_context']:.3f}  {x['category']}")
    s = r["suggestion"]
    lines += ["", f"suggested clef_low={s['clef_low']} clef_high={s['clef_high']} ({s['rule']})", f"CAVEAT: {s['caveat']}"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# tool-calling reliability
# ---------------------------------------------------------------------------

@dataclass
class ToolCallBar:
    min_valid_call_rate: float = 0.90          # of tool calls made, the share that were well-formed and answerable
    min_investigation_success: float = 0.80    # of findings, the share ending in a schema-valid, evidence-verified hypothesis
    min_per_bucket: int = 3                    # a bucket smaller than this is reported but cannot pass


def toolcall_experiment(items: list[tuple[Finding, dict]], client: StageClient, ctx, structural=None, *, th: Thresholds | None = None,
                        bar: ToolCallBar | None = None) -> dict:
    """Run the hypothesis agent on labelled findings with one candidate model and measure how reliably it uses the tools."""
    th = th or Thresholds()
    bar = bar or ToolCallBar()
    agent = HypothesisAgent(client, th)
    rows = []
    for f, meta in items:
        tools = TriageTools(ctx, structural)
        a = FindingAnalysis(f.id)
        t0 = time.time()
        r = agent.investigate(f, a, ctx, tools)
        rows.append({"id": meta["corpus_id"], "complexity": meta["complexity"], "ok": r.ok, "error": r.error, "tool_calls": r.tool_calls,
                     "invalid_tool_args": r.invalid_tool_args, "evidence_calls": r.evidence_calls, "schema_failures": r.schema_failures,
                     "turns": r.turns, "verified_evidence": len(r.kept_evidence), "dropped_evidence": len(r.dropped_evidence),
                     "seconds": round(time.time() - t0, 1), "model": r.model, "tokens": r.tokens_in + r.tokens_out})
    buckets: dict[str, dict] = {}
    for key in COMPLEXITY:
        rs = [x for x in rows if x["complexity"] == key]
        if not rs:
            continue
        calls, bad = sum(x["tool_calls"] for x in rs), sum(x["invalid_tool_args"] for x in rs)
        valid = (calls - bad) / calls if calls else 0.0
        succ = sum(1 for x in rs if x["ok"]) / len(rs)
        buckets[key] = {"n": len(rs), "tool_calls": calls, "invalid_tool_args": bad, "tool_call_success_rate": round(valid, 3),
                        "schema_failures": sum(x["schema_failures"] for x in rs), "mean_tool_calls": round(calls / len(rs), 2),
                        "successful_investigation_rate": round(succ, 3),
                        "passes": len(rs) >= bar.min_per_bucket and valid >= bar.min_valid_call_rate and succ >= bar.min_investigation_success}
    allcalls, allbad = sum(x["tool_calls"] for x in rows), sum(x["invalid_tool_args"] for x in rows)
    return {"model": client.spec.label, "served_models": dict(client.stats.models_seen), "n": len(rows), "buckets": buckets,
            "overall": {"tool_call_success_rate": round((allcalls - allbad) / allcalls, 3) if allcalls else 0.0,
                        "invalid_tool_args": allbad, "schema_failures": sum(x["schema_failures"] for x in rows),
                        "successful_investigation_rate": round(sum(1 for x in rows if x["ok"]) / len(rows), 3) if rows else 0.0,
                        "tokens": sum(x["tokens"] for x in rows)},
            "acceptable_for_step3": bool(buckets) and all(b["passes"] for b in buckets.values()) and len(buckets) == len(COMPLEXITY),
            "bar": bar.__dict__, "rows": rows}


def format_toolcall_report(r: dict) -> str:
    lines = [f"Tool-call validation: {r['model']} (served by {r['served_models']}) on {r['n']} findings", ""]
    for k, b in r["buckets"].items():
        lines.append(f"{k:<11} n={b['n']:<3} tool-call success {b['tool_call_success_rate']:<6} invalid args {b['invalid_tool_args']:<3} "
                     f"schema failures {b['schema_failures']:<3} mean calls {b['mean_tool_calls']:<5} investigation success "
                     f"{b['successful_investigation_rate']:<6} {'PASS' if b['passes'] else 'FAIL'}")
    o = r["overall"]
    lines += ["", f"overall: tool-call success {o['tool_call_success_rate']}, investigation success {o['successful_investigation_rate']}, "
                  f"invalid args {o['invalid_tool_args']}, schema failures {o['schema_failures']}, tokens {o['tokens']}",
              f"ACCEPTABLE as the Step-3 model: {'YES' if r['acceptable_for_step3'] else 'NO'} (bar {r['bar']})"]
    return "\n".join(lines)
