"""Scan every labelled security fixture, score it against its labels.json,
print the metrics table.

    python -m evaluation.run
    python -m evaluation.run --external semgrep,bandit,gitleaks,checkov
    python -m evaluation.run --json
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from repomap.core import analyze_repo

from .metrics import FixtureResult, score_fixture, summarize

FIXTURES_ROOT = Path(__file__).parent.parent / "tests" / "fixtures" / "security"


def find_labelled_fixtures() -> list[Path]:
    return sorted(p.parent for p in FIXTURES_ROOT.glob("**/labels.json"))


def scan_fixture(fixture_dir: Path, *, external: str | None = None) -> FixtureResult:
    labels = json.loads((fixture_dir / "labels.json").read_text("utf-8"))
    name = str(fixture_dir.relative_to(FIXTURES_ROOT)).replace("\\", "/")
    with tempfile.TemporaryDirectory() as td:
        model = analyze_repo(fixture_dir, Path(td) / "cache", security=True,
                             external=external)
        sec = model["security"]
        reported = [{"file": f["file"], "line": f["line"], "rule_id": f["rule_id"]}
                    for f in sec["findings"] if f["status"] == "reported"]
        secrets = [{"file": s["file"], "line": s["line"], "kind": s["kind"]}
                  for s in sec.get("secrets", [])]
    return score_fixture(name, labels, reported, secrets)


def scan_all(*, external: str | None = None) -> list[FixtureResult]:
    return [scan_fixture(f, external=external) for f in find_labelled_fixtures()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--external", default=None, metavar="ENGINES",
                   help="also run external scanners (semgrep,bandit,gitleaks,checkov) "
                        "and score the corroborated path, per docs/evaluation.md's "
                        "native-vs-external-vs-corroborated breakdown")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    results = scan_all(external=args.external)
    if not results:
        print("no labelled fixtures found (tests/fixtures/security/**/labels.json)",
             file=sys.stderr)
        return 1
    totals = summarize(results)

    if args.json:
        print(json.dumps({
            "fixtures": [{"fixture": r.fixture, "tp": len(r.true_positives),
                         "fp": len(r.false_positives), "fn": len(r.false_negatives),
                         "unexpected_secrets": len(r.unexpected_secrets)}
                        for r in results],
            "precision": totals.precision, "recall": totals.recall,
            "fp_rate": totals.fp_rate, "fn_rate": totals.fn_rate,
        }, indent=2))
        return 0

    print(f"{'fixture':38} {'TP':>3} {'FP':>3} {'FN':>3} {'unexpected secrets':>19}")
    for r in results:
        print(f"{r.fixture:38} {len(r.true_positives):>3} {len(r.false_positives):>3} "
              f"{len(r.false_negatives):>3} {len(r.unexpected_secrets):>19}")
    print()
    print(f"precision={totals.precision}  recall={totals.recall}  "
         f"fp_rate={totals.fp_rate}  fn_rate={totals.fn_rate}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
