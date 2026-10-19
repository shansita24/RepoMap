"""Show the admin dashboard without waiting for a real pull request.

    python -m evaluation.dashboard_demo [--port 8765] [--no-open]

Starts `repomap dashboard` on a throw-away registry and fills it from a REAL recorded review (`docs/pr_check_demo/`, run 11 of the known-answer benchmark: Groq qwen3.8-27b, optimized lean profile, 31,871 hosted tokens):

  1. a finished review, shown immediately, with its findings, tokens and full report;
  2. a second review that is REPLAYED from the same record: it appears as queued (as when a PR is raised), moves through the stages the pipeline really reported
     with the token count the run printed at that point, and completes after about 45 seconds.

The replayed row is labelled "replay of a recorded run" in its title. Nothing is simulated beyond the timing: the stages, counts, tokens and findings are the recorded ones."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from repomap import dashboard as D                                       # noqa: E402
from repomap.pr_check import _result_fields                              # noqa: E402

DEMO = ROOT / "docs" / "pr_check_demo"
STAGES = [("base: main, branch pr against the local branch main", 0), ("stack: languages python (14), javascript (1); frameworks express, flask", 0),
          ("scanner plan: running semgrep, bandit, gitleaks, repomap; skipped checkov", 0), ("scanners: 36 findings (raw 36, errors none)", 0),
          ("scope: 16 changed file(s); 0 finding(s) elsewhere left out", 0), ("prefilter: 36 in, 15 kept, 21 dropped", 0),
          ("low-value notices logged without investigation: 3", 0), ("clef: 11 scored, 0 errors -> 11 to hypothesis", 0),
          ("lean: 10 finding(s) assessed in 2 batched call(s)", 0),
          ("investigating 10 finding(s); hosted-token budget 150000", 6022)]          # only the stage lines the run really printed; 6,022 is the count it printed there


def recorded():
    doc = json.loads((DEMO / "triage-report.json").read_text("utf-8"))
    return doc, _result_fields(doc["findings"], doc["metrics"], doc.get("notes") or [], DEMO)


def seed(registry_dir: Path, step: float = 4.0) -> threading.Thread:
    doc, fields = recorded()
    pr = {"number": 12, "title": "Add search, upload and admin endpoints", "author": "sam", "head": "feat/search", "base": "main", "url": ""}
    done = D.Reporter("demo/service#12@a1b2c3d4", directory=str(registry_dir), meta={"repo": "demo/service", "pr": {**pr, "title": pr["title"] + " (recorded run)"}, "budget_tokens": 150000})
    done.send("start", stage="PR raised, review queued")
    done.send("finish", status="completed", mode="ai", **fields)

    def replay():
        r = D.Reporter("demo/service#13@e5f6a7b8", directory=str(registry_dir),
                       meta={"repo": "demo/service", "pr": {**pr, "number": 13, "title": "Move payments to the new gateway (replay of a recorded run)", "head": "feat/payments"}, "budget_tokens": 150000})
        r.send("start", stage="PR raised, review queued")
        time.sleep(step)
        for stage, tokens in STAGES:
            r.send("stage", stage=stage, **({"tokens_used": tokens} if tokens else {}))
            time.sleep(step)
        r.send("finish", status="completed", mode="ai", **fields)

    t = threading.Thread(target=replay, daemon=True)
    t.start()
    return t


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-open", action="store_true")
    ap.add_argument("--step", type=float, default=4.0, help="seconds between replayed stages")
    a = ap.parse_args()
    reg_dir = Path(tempfile.mkdtemp(prefix="repomap-dashboard-demo-"))
    seed(reg_dir, a.step)
    if not a.no_open:
        threading.Timer(1.0, lambda: webbrowser.open(f"http://127.0.0.1:{a.port}/")).start()
    return D.serve(reg_dir, port=a.port)


if __name__ == "__main__":
    raise SystemExit(main())
