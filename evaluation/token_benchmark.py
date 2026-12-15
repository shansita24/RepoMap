"""A clean, reproducible token benchmark on a repository you choose: one run, a fresh verdict cache, one consistent model layout, and the numbers that matter in one summary.

    python -m evaluation.token_benchmark --repo <checkout> --truth <ground-truth.json> --benchmark <name> --out <dir> [--config evaluation/lean_benchmark.yaml]

It never reads or prints a credential: the provider keys are taken from the environment (or `D:/repomap/.env` through the same loader the CLI launcher uses) and only reach the
provider clients. It starts the run in a NEW run id with an EMPTY verdict-cache directory (so no earlier verdict or hypothesis is reused), waits for it, and then writes
`summary.json` and `summary.md` next to the run's own reports:

  * hosted tokens (input / output / cached when the provider reports it), hosted calls including retries and failures, tool calls, wall clock;
  * the budget: limit, used, overshoot, requests denied before they were sent;
  * per-stage and per-candidate token and time medians and 95th percentiles;
  * the verdict-cache and hypothesis-cache hit rates (zero on a clean run, by construction);
  * the nine reviewed references, each as SETTLED / HELD / WRONGLY_DISMISSED / FILTERED / NOT_REPORTED (evaluation.reference_recall);
  * whether the run is COMPLETE: no candidate was left unverified because a quota or the budget ended the work.

A run that is not complete says so and lists why; it is never presented as a finished benchmark.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.reference_recall import cutoff_recall, load_refs, score_findings, summarize  # noqa: E402
from evaluation.triage_benchmark import load_run  # noqa: E402


def load_env(path: Path) -> None:
    if path.is_file():
        for line in path.read_text("utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def summarize_run(run_dir: Path, benchmark: str, truth_path: Path) -> dict:
    findings, analyses, meta = load_run(run_dir)
    m = meta.get("final_metrics") or {}
    acc, usage, budget = m.get("accounting") or {}, m.get("usage") or {}, (m.get("accounting") or {}).get("budget") or {}
    rows = score_findings(load_refs(benchmark, truth_path), findings, analyses)
    unresolved = {f.id: (analyses[f.id].failure or analyses[f.id].needs_review_reason or "genuinely undecided") for f in findings
                  if f.state in ("UNVERIFIED", "NEEDS_REVIEW") and f.id in analyses}
    incomplete = [i for i, why in unresolved.items() if "budget_exhausted" in why or "quota" in why.lower() or "provider error" in why.lower()]
    h = acc.get("hosted") or {}
    return {"run_id": run_dir.name, "complete": not incomplete, "incomplete_because": {i: unresolved[i][:160] for i in incomplete},
            "hosted": {"tokens_in": h.get("tokens_in"), "tokens_out": h.get("tokens_out"), "tokens_total": (h.get("tokens_in") or 0) + (h.get("tokens_out") or 0),
                       "cached_in": h.get("cached_in"), "provider_calls": h.get("calls"), "seconds_in_calls": h.get("seconds")},
            "tool_calls": (usage.get("total") or {}).get("tool_calls"), "runtime_seconds": usage.get("runtime_seconds"),
            "candidates": {"count": len(acc.get("candidates") or []), "tokens_p50": acc.get("candidate_tokens_p50"), "tokens_p95": acc.get("candidate_tokens_p95"),
                           "seconds_p50": acc.get("candidate_seconds_p50"), "seconds_p95": acc.get("candidate_seconds_p95")},
            "budget": budget, "verdict_cache": m.get("verdict_cache"), "stages": acc.get("stages"), "funnel": m.get("funnel"),
            "unresolved": acc.get("unresolved"), "final": m.get("final"), "references": rows, "reference_summary": summarize(rows),
            "clef_cutoff_would_lose": cutoff_recall(rows), "local_models": {k: v for k, v in (acc.get("stages") or {}).items() if v.get("local")},
            "repeated_material_not_re_sent_chars": usage.get("repeated_material_not_re_sent_chars")}


def to_markdown(s: dict) -> str:
    h, b, c = s["hosted"], s["budget"] or {}, s["candidates"]
    out = [f"# Token benchmark: {s['run_id']}", "", f"Complete: **{'yes' if s['complete'] else 'NO'}**" + ("" if s["complete"] else f" ({len(s['incomplete_because'])} finding(s) left unverified by a quota or the budget)"),
           "", f"* hosted tokens: {h['tokens_total']:,} ({h['tokens_in']:,} in / {h['tokens_out']:,} out); cached input: " + ("not reported by the provider" if h["cached_in"] is None else f"{h['cached_in']:,}"),
           f"* hosted provider calls (incl. retries and failures): {h['provider_calls']}; tool calls: {s['tool_calls']}; runtime {s['runtime_seconds']} s",
           f"* per candidate: p50 {c['tokens_p50']} / p95 {c['tokens_p95']} tokens; p50 {c['seconds_p50']} / p95 {c['seconds_p95']} s ({c['count']} candidates)",
           f"* budget: limit {b.get('limit')}, used {b.get('used')}, overshoot {b.get('overshoot')}, requests denied before being sent {b.get('requests_denied')}",
           f"* verdict cache: {json.dumps(s['verdict_cache'])}", "", "| reference | outcome | states |", "|---|---|---|"]
    out += [f"| {r['id']} | {r['outcome']} | {', '.join(r['states']) or '-'} |" for r in s["references"]]
    out += ["", json.dumps(s["reference_summary"])]
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--config", type=Path, default=ROOT / "evaluation" / "lean_benchmark.yaml")
    ap.add_argument("--truth", type=Path, required=True, help="ground-truth file (see repomap/sast/benchmark.py)")
    ap.add_argument("--benchmark", required=True, help="the benchmark name inside --truth")
    ap.add_argument("--run-id", default="token_bench_" + time.strftime("%Y%m%d_%H%M"))
    ap.add_argument("--env", type=Path, default=ROOT / ".env")
    ap.add_argument("--summarize-only", action="store_true", help="only summarize an existing run directory (--out/triage/<run-id>)")
    a = ap.parse_args()
    run_dir = a.out / "triage" / a.run_id
    if not a.summarize_only:
        load_env(a.env)
        a.out.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "REPOMAP_VERDICT_CACHE_DIR": str(a.out / "_empty_cache" / a.run_id), "PYTHONIOENCODING": "utf-8"}
        cmd = [sys.executable, "-m", "repomap", "security", str(a.repo), "--agentic", "--osv", "--triage-config", str(a.config), "--run-id", a.run_id, "-o", str(a.out), "--html"]
        print("running:", " ".join(cmd[:6]), "...", file=sys.stderr)
        rc = subprocess.run(cmd, env=env, cwd=str(ROOT)).returncode
        if rc not in (0, 1):
            print(f"the run exited with {rc}", file=sys.stderr)
    s = summarize_run(run_dir, a.benchmark, a.truth)
    (run_dir / "summary.json").write_text(json.dumps(s, indent=1, default=str), encoding="utf-8")
    (run_dir / "summary.md").write_text(to_markdown(s), encoding="utf-8")
    print(to_markdown(s))
    return 0 if s["complete"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
