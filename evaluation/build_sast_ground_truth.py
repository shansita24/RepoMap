"""Build `evaluation/benchmarks/sast_ground_truth.json`: the 60 reviewed findings (DonkAI 9, PromptMe 9,
anything-llm 42) as structured records for the agentic SAST evaluator.

    python -m evaluation.build_sast_ground_truth --reports DIR [--scans donkai=out.json ...]

Inputs are the existing frozen label files (`benchmarks/*.json`: files, lines, kind) and the three manual
review reports (`### [SR-NN] title — Severity` sections: description, path, impact, evidence). This file is
used only by the evaluator, after a scan has finished; the agent never reads it.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

HERE = Path(__file__).parent / "benchmarks"
REPORTS = {"donkai": "DonkAI_2026-09-22.md", "promptme": "www-project-promptme_2026-09-21.md",
           "anything-llm": "anything-llm_2026-09-21.md"}
LABELS = {"donkai": "donkai.json", "promptme": "promptme.json", "anything-llm": "anything_llm.json"}
_HEAD = re.compile(r"(?m)^### \[(SR-\d+)\]\s+(.*?)\s+—\s+(Critical|High|Medium|Low|Info)\b")
_FIELD = re.compile(r"(?m)^- \*\*([A-Za-z ]+):\*\*\s*(.*(?:\n(?!- \*\*|### |---|## ).*)*)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_REF = re.compile(r"([\w./-]+\.(?:py|js|jsx|ts|tsx|json|ya?ml|md|sh|go|java|cs|php|rb|html|css|toml|env)|Dockerfile|docker-compose\.yml)"
                  r"(?::(\d+)(?:-(\d+))?)?")


def _clean(s: str) -> str:
    s = _LINK.sub(r"\1", s)
    s = re.sub(r"`([^`]*)`", r"\1", s)
    return re.sub(r"\s+", " ", s).strip()


def parse_report(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    heads = list(_HEAD.finditer(text))
    for i, m in enumerate(heads):
        body = text[m.end(): heads[i + 1].start() if i + 1 < len(heads) else len(text)]
        fields = {k.strip().lower(): v for k, v in _FIELD.findall(body)}
        desc = " ".join(_clean(fields[k]) for k in ("path", "impact", "entry point") if k in fields)
        refs = [f"{f}:{a}" + (f"-{b}" if b else "") if a else f
                for f, a, b in _REF.findall(_LINK.sub(r"\1", fields.get("location", "")))]
        out[m.group(1)] = {"title": _clean(m.group(2)), "severity": m.group(3).lower(), "description": desc[:2200],
                           "known_evidence": refs[:8], "frameworks": _clean(fields.get("frameworks", ""))}
    return out


def build(reports_dir: Path, scans: dict[str, Path] | None = None) -> list[dict]:
    from evaluation.benchmark import score
    rows: list[dict] = []
    for bench, rep in REPORTS.items():
        labels = json.loads((HERE / LABELS[bench]).read_text("utf-8"))
        parsed = parse_report((reports_dir / rep).read_text("utf-8", "replace"))
        detected: dict[str, bool] = {}
        if scans and bench in scans:
            doc = json.loads(scans[bench].read_text("utf-8"))
            findings = (doc.get("security") or doc).get("findings", [])
            detected = {o.id: o.status == "exact" for o in score(labels, [f for f in findings if f.get("status") == "reported"])}
        for lab in labels["findings"]:
            p = parsed.get(lab["id"], {})
            files = [loc["file"] for loc in lab["locations"]]
            lines = [loc["lines"] for loc in lab["locations"]]
            rows.append({
                "benchmark": bench, "finding_id": lab["id"], "title": lab["title"], "description": p.get("description") or lab["title"],
                "severity": lab["severity"], "files": files, "lines": lines, "security_category": lab.get("kind", ""),
                "frameworks": p.get("frameworks", ""), "known_evidence": p.get("known_evidence", []),
                "current_detection": detected.get(lab["id"])})
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=Path, required=True)
    ap.add_argument("--scans", nargs="*", default=[], metavar="BENCH=security.json")
    ap.add_argument("--out", type=Path, default=HERE / "sast_ground_truth.json")
    a = ap.parse_args(argv)
    scans = {k: Path(v) for k, v in (s.split("=", 1) for s in a.scans)}
    rows = build(a.reports, scans)
    a.out.write_text(json.dumps({"note": "evaluator-side only: the agent never reads this file", "findings": rows},
                                indent=1, ensure_ascii=False) + "\n", "utf-8")
    from collections import Counter
    print(f"wrote {a.out}: {len(rows)} findings", dict(Counter(r['benchmark'] for r in rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
