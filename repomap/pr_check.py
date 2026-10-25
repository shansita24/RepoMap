"""`repomap pr-check`: the advisory pull-request review.

What it guarantees, each covered by a test:
  * it reviews only what the pull request changed (`--changed-since` against the PR's base),
  * it spends at most `--token-budget` hosted-model tokens and at most `--max-seconds` seconds (the pipeline stops starting new work and
    reports what it did not reach as unverified; it never runs over),
  * it never blocks a merge: it always exits 0, whatever happened (no models, a scanner crash, a bug), and it never uses `--fail-on`,
  * it always leaves a comment file: the findings, or the plain reason it could not produce them.

Without usable model credentials (a fork's pull request has no secrets) it still runs the scanners and posts their findings, clearly
labelled as unverified leads: the check degrades in what it claims, never in what it hides."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

DEFAULT_TOKEN_BUDGET = 150_000
DEFAULT_MAX_SECONDS = 900


def _argv(args, out: Path, run_id: str, no_ai: bool) -> list[str]:
    a = ["security", str(args.path), "--agentic", "--changed-since", args.base, "--profile", "lean", "--token-budget", str(args.token_budget),
         "--time-limit", str(args.max_seconds), "-o", str(out), "--run-id", run_id]
    if args.triage_config:
        a += ["--triage-config", str(args.triage_config)]
    if getattr(args, "pr_scope", "new") == "slice":
        a += ["--pr-scope", "slice"]
    if args.scanners:
        a += ["--scanners", args.scanners]
    if no_ai:
        a.append("--no-ai")
    return a


def _with_baseline(banner: str, notes: list[str]) -> str:
    """What the merge-base comparison decided (triage/baseline.py), for the comment: how many findings are this change's, and -- first, because
    it changes how everything else reads -- where the change was not fully analysed, so an empty findings table is never taken as a clean bill."""
    parts = [banner] if banner else []
    gaps = [n[len("INCONCLUSIVE: "):] for n in notes if n.startswith("INCONCLUSIVE: ")]
    if gaps:
        shown = "; ".join(gaps[:5]) + (f"; and {len(gaps) - 5} more" if len(gaps) > 5 else "")
        parts.insert(0, f"**Incomplete analysis, so this is not a clean result:** {len(gaps)} place(s) in this change were not fully analysed: {shown}.")
    removed = [n[len("CONTROL REMOVED: "):] for n in notes if n.startswith("CONTROL REMOVED: ")]
    if removed:
        parts.insert(0, f"**Security check removed by this change ({len(removed)}):** " + "; ".join(removed[:5])
                     + (f"; and {len(removed) - 5} more" if len(removed) > 5 else "") + ".")
    for n in notes:
        if n.startswith("PR BASELINE UNAVAILABLE: "):
            parts.append("**Baseline comparison unavailable:** " + n[len("PR BASELINE UNAVAILABLE: "):] + ".")
        elif n.startswith("PR BASELINE: "):
            parts.append("Only findings this change introduced or made worse were investigated. " + n[len("PR BASELINE: "):] + ".")
    return " ".join(parts)


def _failure_comment(reason: str) -> str:
    from .triage.report import COMMENT_MARKER
    return (f"{COMMENT_MARKER}\n### RepoMap security review\n\nThe review could not be completed: {reason}\n\n"
            "This is advisory. Nothing was blocked and no code was judged clean.")


def _read(run_dir: Path):
    doc = json.loads((run_dir / "triage-report.json").read_text(encoding="utf-8"))
    return doc["findings"], doc.get("metrics") or {}, doc.get("notes") or [], {"run_id": run_dir.name, "repository": (doc.get("run") or {}).get("repository", ""),
                                                       "repository_name": Path((doc.get("run") or {}).get("repository") or ".").name}


class _StageTee:
    """Forwards stderr unchanged and reports the pipeline's progress lines (`[triage] ...`) to the dashboard as the current stage."""

    def __init__(self, inner, reporter):
        self.inner, self.reporter, self._buf, self._last, self._at = inner, reporter, "", "", 0.0

    def write(self, text):
        n = self.inner.write(text)
        self._buf += text
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.startswith("[triage] "):
                msg = line[9:].strip()
                m = re.search(r"used so far ([\d,]+)", msg)
                if msg != self._last and (time.time() - self._at > 1.0 or m):
                    self._last, self._at = msg, time.time()
                    extra = {"tokens_used": int(m.group(1).replace(",", ""))} if m else {}
                    self.reporter.send("stage", stage=msg[:160], **extra)
        return n

    def flush(self):
        self.inner.flush()

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _result_fields(verified: list, metrics: dict, notes: list, run_dir: Path) -> dict:
    final = metrics.get("final") or {}
    shown = [v for v in verified if not v.get("by_design")]
    by_sev: dict = {}
    for v in shown:
        by_sev[v["severity"]] = by_sev.get(v["severity"], 0) + 1
    total = (metrics.get("usage") or {}).get("total") or {}
    html = run_dir / "triage-report.html"
    return {"counts": {"confirmed": final.get("confirmed_vulnerabilities", 0) + final.get("direct_reports", 0), "needs_review": final.get("needs_review", 0),
                       "undecided": final.get("inconclusive", 0), "refuted": final.get("false_positives_refuted", 0),
                       "by_severity": by_sev},
            "findings": sorted(shown, key=lambda v: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(v["severity"], 5)),
            "tokens_used": int(total.get("hosted_tokens", 0) or 0), "model_calls": int(total.get("model_calls", 0) or 0),
            "ai_candidates": len((metrics.get("accounting") or {}).get("candidates") or []),
            "runtime_seconds": (metrics.get("usage") or {}).get("runtime_seconds"),
            "scanners_down": [n.split(":", 1)[0].replace("scanner ", "").replace(" DID NOT RUN", "") for n in notes if n.startswith("scanner ") and "DID NOT RUN" in n],
            "report_html": html.read_text(encoding="utf-8") if html.is_file() else ""}


def run(args, main) -> int:
    """`main` is repomap.cli.main (re-entered so the review uses exactly the same code path as `security --agentic`)."""
    from .dashboard import Reporter, pr_meta_from_env, run_key
    from .triage.report import pr_comment
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    comment_path = Path(args.comment_file).resolve() if args.comment_file else out / "pr-comment.md"
    comment_path.parent.mkdir(parents=True, exist_ok=True)
    meta_env = pr_meta_from_env()
    if getattr(args, "pr_number", None):
        meta_env.setdefault("pr", {}).update({"number": args.pr_number, "title": args.pr_title or ""})
    meta_env.setdefault("repo", Path(args.path).resolve().name)
    reporter = Reporter(run_key(meta_env, Path(args.path).resolve().name),
                        directory=getattr(args, "dashboard_dir", None) or os.environ.get("REPOMAP_DASHBOARD_DIR"),
                        url=getattr(args, "dashboard_url", None) or os.environ.get("REPOMAP_DASHBOARD_URL"),
                        token=os.environ.get("REPOMAP_DASHBOARD_TOKEN"), meta={**meta_env, "budget_tokens": args.token_budget})
    reporter.send("stage", stage="review started")
    gaps: list[str] = []
    try:                                                # scanner preflight: a scanner that cannot run is a stated gap, not a quiet review
        from .preflight import failing, run_preflight
        health = run_preflight()
        gaps = [f"{h.name} ({h.detail})" for h in failing(health)]
        reporter.send("stage", stage="scanner preflight: " + ("all required scanners run" if not gaps else "FAILED for " + ", ".join(h.name for h in failing(health))))
        for h in health:
            print(f"[preflight] {h.line()}", file=sys.stderr)
    except Exception as e:                              # noqa: BLE001 - the preflight must never stop the review
        gaps = [f"preflight itself failed ({type(e).__name__})"]
    real_stderr = sys.stderr
    if reporter.enabled:
        sys.stderr = _StageTee(real_stderr, reporter)
    banner = ""
    try:
        run_id = args.run_id
        rc = main(_argv(args, out, run_id, no_ai=False))
        if rc == 2:                                     # the models are not configured or did not answer; nothing was spent
            run_id = f"{args.run_id}-noai"
            banner = ("**AI verification did not run** (model credentials are not available to this check, or the models did not answer). "
                      "The findings below are scanner leads that nobody has verified; treat them as hints, not conclusions.")
            reporter.send("stage", stage="models unavailable: scanner-only review")
            rc = main(_argv(args, out, run_id, no_ai=True))
        run_dir = out / "triage" / run_id
        if not (run_dir / "triage-report.json").is_file():
            comment_path.write_text(_failure_comment("the scan produced no report (see the job log)"), encoding="utf-8")
            reporter.send("finish", status="failed", error="the scan produced no report")
            return 0
        verified, metrics, notes, meta = _read(run_dir)
        down = [n.split(":", 1)[0].replace("scanner ", "").replace(" DID NOT RUN", "") for n in notes if n.startswith("scanner ") and "DID NOT RUN" in n]
        down = [*down, *[g.split(" (")[0] for g in gaps if g.split(" (")[0] not in down]]          # the preflight's findings count as gaps too
        if down:                                        # a scanner that did not run is a gap in coverage, never a clean result
            banner = (banner + " " if banner else "") + (f"**Coverage gap:** {', '.join(down)} did not run, so what it would have found is not in this "
                                                          "review. The absence of findings from it means nothing.")
        banner = _with_baseline(banner, notes)
        spent = int((((metrics.get("usage") or {}).get("total")) or {}).get("hosted_tokens", 0) or 0)
        text = pr_comment(verified, metrics, meta, banner=banner)
        comment_path.write_text(text, encoding="utf-8")
        fields = _result_fields(verified, metrics, notes, run_dir)
        fields["scanners_down"] = sorted({*fields["scanners_down"], *down})
        reporter.send("finish", status="completed", mode="scanner-only" if banner.startswith("**AI verification did not run") else "ai", **fields)
        print(f"pr-check: {len(verified)} finding(s) reported; comment written to {comment_path}; hosted tokens spent {spent:,} of "
              f"{args.token_budget:,}", file=real_stderr)
    except BaseException as e:                            # advisory: whatever went wrong, the merge is not blocked
        if isinstance(e, KeyboardInterrupt):
            raise
        traceback.print_exc()
        comment_path.write_text(_failure_comment(f"{type(e).__name__}: {str(e)[:200]}"), encoding="utf-8")
        reporter.send("finish", status="failed", error=f"{type(e).__name__}: {str(e)[:200]}")
    finally:
        sys.stderr = real_stderr
    return 0
