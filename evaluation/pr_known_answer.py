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


LAYOUTS = ("pr-adds-all", "mixed")
_COMMENT = {".py": "#", ".js": "//", ".ts": "//", ".java": "//", ".go": "//", ".php": "//", ".rb": "#", ".cs": "//", ".tf": "#", ".yaml": "#",
            ".yml": "#", ".sh": "#"}


def split_cases(cases: list[str], layout: str) -> tuple[list[str], list[str]]:
    """(already on main, added by the pull request). `mixed` alternates through the case list, so both sides get vulnerable and safe cases."""
    if layout == "mixed":
        return cases[0::2], cases[1::2]
    return [], list(cases)


def touch_case(repo: Path, case: str) -> int:
    """A harmless edit to every source file of a case already on main (an appended comment), so a changed-file scope reviews it again."""
    n = 0
    for p in sorted((repo / case).rglob("*")):
        mark = _COMMENT.get(p.suffix.lower())
        if p.is_file() and mark:
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(f"\n{mark} touched by the pull request\n")
            n += 1
    return n


def build_layout(repo: Path, cases: list[str], layout: str) -> tuple[list[str], list[str]]:
    """`pr-adds-all` (the original benchmark): main holds a README, the pull request adds every case. `mixed`: main already holds half the cases,
    and the pull request adds the other half and edits the first half harmlessly. Labels are the fixtures' own either way."""
    if layout == "pr-adds-all":
        build_repo(repo, cases)
        return [], list(cases)
    pre, added = split_cases(cases, layout)
    if repo.exists():
        _remove_tree(repo)
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "bench@example.invalid")
    git(repo, "config", "user.name", "bench")
    (repo / "README.md").write_text("# demo service\n", encoding="utf-8")
    for c in pre:
        shutil.copytree(FIXTURES / c, repo / c, ignore=shutil.ignore_patterns("__pycache__", ".git"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "checkout", "-q", "-b", "pr")
    for c in added:
        shutil.copytree(FIXTURES / c, repo / c, ignore=shutil.ignore_patterns("__pycache__", ".git"))
    for c in pre:
        touch_case(repo, c)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "add cases, touch the existing ones")
    return pre, added


def _remove_tree(path: Path) -> None:
    """Delete a previous run's repository. git writes its objects read-only, which `ignore_errors=True` would silently leave behind on Windows
    (and the next `mkdir` then fails), so clear the flag and retry."""
    import stat

    def unlock(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    shutil.rmtree(path, onerror=unlock)


def build_repo(repo: Path, cases: list[str]) -> None:
    if repo.exists():
        _remove_tree(repo)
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


def summarize(out: Path, cases: list[str], run_id: str = "pr-check", pre_existing: list[str] | None = None) -> dict:
    run_dir = out / "triage" / run_id
    doc = json.loads((run_dir / "triage-report.json").read_text("utf-8"))
    m = doc.get("metrics") or {}
    u = (m.get("usage") or {}).get("total") or {}
    acc = m.get("accounting") or {}
    h = acc.get("hosted") or {}
    pre = list(pre_existing or [])
    added = [c for c in cases if c not in pre]
    result = score(doc["findings"], labels(added))
    if pre:
        # cases already on main: whatever the comment reports there is not this pull request's doing (the edit is a comment line)
        old = [f for f in doc["findings"] if any(f["file"].startswith(c + "/") for c in pre) and not f.get("by_design")]
        result["pre_existing"] = {"cases": len(pre), "vulnerable": sum(labels(pre).values()), "findings_reported": len(old),
                                  "cases_with_a_reported_finding": len({f["file"].split("/", 1)[0] for f in old}),
                                  "sent_to_models": None}
    cand = acc.get("candidates") or []
    result["candidates_sent_to_models"] = len(cand)
    store = run_dir / "findings.json"
    file_of = {f["id"]: f["file"] for f in json.loads(store.read_text("utf-8"))} if store.is_file() else {}
    if pre:
        result["pre_existing"]["sent_to_models"] = sum(1 for c in cand if any(file_of.get(c["finding_id"], "").startswith(p + "/") for p in pre))
    run_meta = run_dir / "run.json"
    result["pr_baseline"] = json.loads(run_meta.read_text("utf-8")).get("pr_baseline") if run_meta.is_file() else None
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
    ap.add_argument("--no-ai", action="store_true", help="scanners only, and no model call: .env is not read and model credentials are "
                    "removed from the run's environment (the comment says its findings are unverified)")
    ap.add_argument("--layout", choices=LAYOUTS, default="pr-adds-all",
                    help="pr-adds-all (default, the original test): main holds a README and the pull request adds every case. mixed: main already "
                         "holds every other case and the pull request adds the rest and edits those harmlessly; detection is scored on the added "
                         "cases, and what is still reported or sent to a model for the pre-existing ones is counted separately")
    ap.add_argument("--pr-scope", choices=("new", "slice"), default=None,
                    help="pass `--scope` to pr-check: 'new' (whole-repository merge-base comparison) or 'slice' (impact slice only)")
    ap.add_argument("--code-root", type=Path, default=ROOT,
                    help="run the RepoMap in this checkout (e.g. a worktree of main), to compare two versions on identical fixtures")
    a = ap.parse_args()
    cases = [c.strip() for c in a.cases.split(",") if c.strip()]
    repo = a.out / "repo"
    if not a.summarize_only:
        if not a.no_ai:
            load_env(a.env)
        pre, _added = build_layout(repo, cases, a.layout)
        env = {**os.environ, "REPOMAP_VERDICT_CACHE_DIR": str(a.out / "_empty_cache"), "PYTHONIOENCODING": "utf-8",
               "PYTHONPATH": str(a.code_root.resolve())}
        if a.no_ai:
            # Model-free for certain: with credentials in the shell, pr-check would otherwise still call the models (it only falls back to the
            # scanners when they are unavailable). Without them it takes that documented fallback.
            for k in [k for k in env if k.endswith(("_API_KEY", "_API_TOKEN")) or k in ("CLOUDFLARE_ACCOUNT_ID",) or k.startswith("REPOMAP_LLM_")]:
                env.pop(k)
        cmd = [sys.executable, "-m", "repomap", "pr-check", str(repo), "--token-budget", str(a.token_budget), "--max-seconds", str(a.max_seconds),
               "-o", str(a.out / "pr"), "--triage-config", str(a.config)] + (["--scope", a.pr_scope] if a.pr_scope else [])
        t0 = time.time()
        rc = subprocess.run(cmd if not a.no_ai else cmd + ["--scanners", "repomap"], env=env, cwd=str(a.code_root.resolve())).returncode
        print(f"pr-check exited {rc} after {time.time() - t0:.0f}s", file=sys.stderr)
    # without model credentials pr-check runs the scanner-only review under "<run id>-noai"
    run_id = "pr-check" if (a.out / "pr" / "triage" / "pr-check" / "triage-report.json").is_file() else "pr-check-noai"
    res = summarize(a.out / "pr", cases, run_id, pre_existing=split_cases(cases, a.layout)[0])
    res["run_id"] = run_id
    res["layout"], res["code_root"], res["pr_scope"] = a.layout, str(a.code_root), a.pr_scope or "new"
    (a.out / "known_answer_result.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    c = res["cost"]
    print(f"vulnerable cases {res['vulnerable_cases']}: caught {res['caught']}, held {res['held']}, missed {res['missed']}; "
          f"safe cases {res['safe_cases']}: false alarms (confirmed) {res['false_alarms_confirmed']}, flagged at all {res['safe_cases_flagged_at_all']}; "
          f"hosted tokens {c['hosted_tokens']}, model calls {c['model_calls']}, {c['runtime_seconds']}s; "
          f"candidates sent to models {res['candidates_sent_to_models']}")
    if res.get("pre_existing"):
        pe = res["pre_existing"]
        print(f"pre-existing cases {pe['cases']} ({pe['vulnerable']} vulnerable): findings still reported {pe['findings_reported']} "
              f"(in {pe['cases_with_a_reported_finding']} case(s)), sent to models {pe['sent_to_models']}")
    for r in res["cases"]:
        print(f"  {r['case']:<10} {'VULN' if r['vulnerable'] else 'safe':<5} {r['verdict']:<12} " + "; ".join(f"{f['status']}:{f['rule']}{'' if f['on_topic'] in (None, True) else '(off-topic)'}" for f in r["findings"])[:110])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
