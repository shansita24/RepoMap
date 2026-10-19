"""Known-answer test of the pull-request check: a synthetic PR whose vulnerable and safe files were labelled in advance.

    python -m evaluation.pr_known_answer --out <dir> [--cases SQLI-001,SQLI-003,...] [--token-budget 150000] [--summarize-only]

It copies fixtures from tests/fixtures/coverage (each one a small program labelled `expected: true` = contains the weakness, or `false` = the safe
variant of the same code) into one repository: `main` holds only a README, the `pr` branch adds the cases. It then runs exactly what the GitHub
workflow runs, `repomap pr-check` with the lean profile, and scores the comment's findings against the labels:

    caught          a vulnerable case has a finding that the pipeline CONFIRMED (or reported directly, without a model)
    held            a vulnerable case has a reported finding that is not confirmed: a person must decide (not a catch, not a miss)
    missed          a vulnerable case has no reported finding
    false alarm     a safe case has a CONFIRMED finding (a wrong verdict)
    flagged         a safe case has any reported finding (confirmed or not): what a reader of the comment actually sees

The labels are the fixtures' own, written before this evaluation; this tool never edits them. Credentials come from the environment or `.env`
through the same loader the other benchmarks use; values are never printed."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "tests" / "fixtures" / "coverage"
DEFAULT_CASES = ("SQLI-001", "CMD-001", "PATH-001", "XSS-002", "DESER-001", "SSRF-001", "AUTHZ-001", "CFG-001",
                 "SQLI-003", "CMD-003", "PATH-002", "XSS-003", "DESER-002", "SSRF-003", "AUTHZ-002")
CONFIRMED = {"CONFIRMED", "DIRECT_REPORT"}


def load_env(path: Path) -> None:
    if path.is_file():
        for line in path.read_text("utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def build_repo(repo: Path, cases: list[str]) -> None:
    if repo.exists():
        shutil.rmtree(repo, ignore_errors=True)
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "bench@example.invalid")
    git(repo, "config", "user.name", "bench")
    (repo / "README.md").write_text("# demo service\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "checkout", "-q", "-b", "pr")
    for c in cases:
        shutil.copytree(FIXTURES / c, repo / c, ignore=shutil.ignore_patterns("__pycache__", ".git"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "add cases")


def manifest() -> dict[str, dict]:
    return {c["id"]: c for c in json.loads((FIXTURES / "manifest.json").read_text("utf-8"))["cases"]}


def labels(cases: list[str]) -> dict[str, bool]:
    m = manifest()
    return {c: str(m[c]["expected"]).lower() == "true" for c in cases}


def on_topic(f: dict, pattern: str) -> bool:
    """The finding describes the labelled weakness (the fixture's own `match` pattern against the rule, its family and its title)."""
    from repomap.triage.families import rule_family
    label = f"{f['scanner']}/{f['rule_id']} {f.get('family') or rule_family(f['scanner'], f['rule_id'], f['category'])} {f['title']}"
    return bool(re.search(pattern, label, re.I))


def score(findings: list[dict], truth: dict[str, bool]) -> dict:
    m = manifest()
    rows = []
    caught = held = missed = false_alarm = flagged = 0
    for case, vulnerable in truth.items():
        mine = [f for f in findings if f["file"].startswith(case + "/") and not f.get("by_design")]
        if vulnerable:
            topic = [f for f in mine if on_topic(f, m[case]["match"])]
            confirmed = [f for f in topic if f["status"] in CONFIRMED]
            verdict = "caught" if confirmed else "held" if topic else "missed"
            caught += verdict == "caught"
            held += verdict == "held"
            missed += verdict == "missed"
        else:
            confirmed = [f for f in mine if f["status"] in CONFIRMED]
            verdict = "false alarm" if confirmed else "flagged" if mine else "clean"
            false_alarm += verdict == "false alarm"
            flagged += bool(mine)
        rows.append({"case": case, "vulnerable": vulnerable, "verdict": verdict,
                     "findings": [{"status": f["status"], "severity": f["severity"], "rule": f"{f['scanner']}/{f['rule_id']}", "where": f["location"],
                                   "on_topic": on_topic(f, m[case]["match"]) if vulnerable else None} for f in mine]})
    v = sum(truth.values())
    s = len(truth) - v
    return {"vulnerable_cases": v, "safe_cases": s, "caught": caught, "held": held, "missed": missed, "false_alarms_confirmed": false_alarm,
            "safe_cases_flagged_at_all": flagged,
            "recall_confirmed": round(caught / v, 3) if v else None, "surfaced_to_a_human": round((caught + held) / v, 3) if v else None,
            "precision_confirmed": round(caught / (caught + false_alarm), 3) if caught + false_alarm else None, "cases": rows}


def summarize(out: Path, cases: list[str], run_id: str = "pr-check") -> dict:
    run_dir = out / "triage" / run_id
    doc = json.loads((run_dir / "triage-report.json").read_text("utf-8"))
    m = doc.get("metrics") or {}
    u = (m.get("usage") or {}).get("total") or {}
    acc = m.get("accounting") or {}
    h = acc.get("hosted") or {}
    result = score(doc["findings"], labels(cases))
    result["cost"] = {"hosted_tokens": u.get("hosted_tokens"), "tokens_in": h.get("tokens_in"), "tokens_out": h.get("tokens_out"),
                      "model_calls": u.get("model_calls"), "tool_calls": u.get("tool_calls"), "runtime_seconds": (m.get("usage") or {}).get("runtime_seconds"),
                      "budget": (acc.get("budget") or {})}
    result["funnel"] = m.get("funnel")
    result["final"] = m.get("final")
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cases", default=",".join(DEFAULT_CASES))
    ap.add_argument("--token-budget", type=int, default=150000)
    ap.add_argument("--max-seconds", type=int, default=1500)
    ap.add_argument("--config", type=Path, default=ROOT / "evaluation" / "lean_benchmark.yaml")
    ap.add_argument("--env", type=Path, default=ROOT / ".env")
    ap.add_argument("--summarize-only", action="store_true")
    ap.add_argument("--no-ai", action="store_true", help="scanners only (the comment says its findings are unverified)")
    a = ap.parse_args()
    cases = [c.strip() for c in a.cases.split(",") if c.strip()]
    repo = a.out / "repo"
    if not a.summarize_only:
        load_env(a.env)
        build_repo(repo, cases)
        env = {**os.environ, "REPOMAP_VERDICT_CACHE_DIR": str(a.out / "_empty_cache"), "PYTHONIOENCODING": "utf-8"}
        cmd = [sys.executable, "-m", "repomap", "pr-check", str(repo), "--token-budget", str(a.token_budget), "--max-seconds", str(a.max_seconds),
               "-o", str(a.out / "pr"), "--triage-config", str(a.config)]
        t0 = time.time()
        rc = subprocess.run(cmd if not a.no_ai else cmd + ["--scanners", "repomap"], env=env, cwd=str(ROOT)).returncode
        print(f"pr-check exited {rc} after {time.time() - t0:.0f}s", file=sys.stderr)
    res = summarize(a.out / "pr", cases, "pr-check")
    (a.out / "known_answer_result.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    c = res["cost"]
    print(f"vulnerable cases {res['vulnerable_cases']}: caught {res['caught']}, held {res['held']}, missed {res['missed']}; "
          f"safe cases {res['safe_cases']}: false alarms (confirmed) {res['false_alarms_confirmed']}, flagged at all {res['safe_cases_flagged_at_all']}; "
          f"hosted tokens {c['hosted_tokens']}, model calls {c['model_calls']}, {c['runtime_seconds']}s")
    for r in res["cases"]:
        print(f"  {r['case']:<10} {'VULN' if r['vulnerable'] else 'safe':<5} {r['verdict']:<12} " + "; ".join(f"{f['status']}:{f['rule']}{'' if f['on_topic'] in (None, True) else '(off-topic)'}" for f in r["findings"])[:110])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
