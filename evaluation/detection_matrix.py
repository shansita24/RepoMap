"""The detection coverage matrix: for each reference vulnerability, trace the whole path from the vulnerability to the AI pipeline.

    python -m evaluation.detection_matrix --repo <checkout> --benchmark promptme [--run-dir <triage run>] --out <dir>

For every reference finding it answers, in order, WITHOUT assuming:

    could an existing detector see it?          -> which engines (anywhere in RepoMap) report something of that class at that place
    was that detector executed by the pipeline? -> the pipeline's scanner set vs every engine that exists
    was the relevant rule enabled?              -> opt-in modes (git history) and rule packs
    did raw scanner output contain it?          -> the engine's own raw output
    did the adapter normalize it?               -> raw count vs canonical Finding
    did filtering remove it?                    -> findings.json states and drop reasons
    did deduplication remove it?                -> provenance / DUPLICATE

and classifies the result as exactly one of:

    DETECTOR_MISS            no engine anywhere reports this class of issue at this place
    SCANNER_NOT_RUN          an engine that can see it exists, but the pipeline does not run it
    RULE_NOT_ENABLED         an engine the pipeline runs could see it, but only in an opt-in mode or rule pack that was off
    ADAPTER_LOSS             a pipeline engine's raw output contains it but the canonical Finding does not
    FILTER_LOSS              it became a finding and a filter removed it
    DEDUP_LOSS               it became a finding and deduplication removed it without the survivor describing it
    BENCHMARK_MAPPING_ISSUE  the issue is detected, but not at the location the reference names (the reference needs a better location)
    DETECTED_SUCCESSFULLY    a canonical finding of that class reached the AI pipeline

THE PER-REFERENCE DESCRIPTORS BELOW ARE DIAGNOSTIC METADATA. They say what class of defect each reference is and which kind of detector
should see it, so a miss can be explained. They are used only here; no production detector reads them, and no rule matches a reference's
file name, line or code.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from repomap.triage.families import rule_family                                  # noqa: E402

CLASSES = ("DETECTOR_MISS", "SCANNER_NOT_RUN", "RULE_NOT_ENABLED", "ADAPTER_LOSS", "FILTER_LOSS", "DEDUP_LOSS",
           "BENCHMARK_MAPPING_ISSUE", "DETECTED_SUCCESSFULLY")

#: engines the triage pipeline runs today, and the opt-in modes of those engines
#: the pipeline as it ran BEFORE the scanner-coverage work; `--engines` selects the current default (TriageConfig.scanners) instead
PIPELINE_ENGINES = ("semgrep", "bandit", "gitleaks")
OPT_IN = {"gitleaks-history": "gitleaks in git-history mode", "repomap-history": "RepoMap's targeted history scan (`--history`)"}

DESCRIPTORS = {
    "promptme": {
        "SR-01": dict(vclass="secret in git history", rx=r"secret|credential|history|jwt|token|key", detector="history secret scan (RepoMap `--history` / Gitleaks git mode)",
                      recommend="enable a bounded history scan; add detection for credential-bearing JSON config (client secret + encrypted key)"),
        "SR-02": dict(vclass="debug mode enabled", rx=r"debug", detector="flask-debug-enabled (native) / Bandit B201 / Semgrep debug-enabled",
                      recommend="structural rule for a debug flag on the dev server entry point"),
        "SR-03": dict(vclass="binds all interfaces", rx=r"bind|0-0-0-0|all-interfaces|bad-host", detector="flask-bind-all-interfaces (native) / Bandit B104",
                      recommend="structural rule for a bind-all host"),
        "SR-04": dict(vclass="host header reaches a server-side request or redirect", rx=r"ssrf|open-redirect|redirect|host|url", detector="taint rule ssrf/open-redirect (native) / Semgrep tainted-url-host",
                      recommend="taint rule from the request host/headers to a request or redirect sink"),
        "SR-05": dict(vclass="remote script piped to a shell in a container build", rx=r"curl|pipe|shell|bash|remote-script", detector="IaC/Docker rule (native curl-pipe-shell) / Checkov",
                      recommend="Dockerfile rule for a downloaded script executed without verification"),
        "SR-06": dict(vclass="compiled artifacts committed", rx=r"bytecode|pyc|compiled|artifact|__pycache__", detector="repository-hygiene rule (native)",
                      recommend="hygiene rule for committed compiled artifacts"),
        "SR-07": dict(vclass="unescaped template output", rx=r"unsafe-output|safe|autoescape|xss|escape", detector="template rule (native jinja-unsafe-output) / Semgrep",
                      recommend="template rule for output that bypasses escaping"),
        "SR-08": dict(vclass="database file committed", rx=r"database|sqlite|\.db|committed", detector="repository-hygiene rule (native)",
                      recommend="hygiene rule for committed database files"),
        "SR-09": dict(vclass="hardening gaps (unpinned CI action, second unsafe output, permissive CORS)", rx=r"mutable|unpinned|pin|safe|cors|gitignore|permissions", detector="CI rule / template rule / CORS rule",
                      recommend="CI pinning, template and CORS rules"),
    },
}


@dataclass
class RawHit:
    engine: str
    rule_id: str
    file: str
    line_start: int
    line_end: int
    message: str
    category: str = ""
    family: str = ""
    mode: str = ""

    @property
    def text(self) -> str:
        return f"{self.rule_id} {self.family} {self.category} {self.message}".lower().replace("_", "-").replace(".", "-")


def _norm(path: str) -> str:
    return (path or "").replace("\\", "/").lstrip("./") if (path or "").startswith(("./", ".\\")) else (path or "").replace("\\", "/")


def at(hit: RawHit, ref: dict, slack: int = 15) -> bool:
    """Is the hit on a reference location? A reference without a line number, or naming a directory, matches by file/prefix."""
    for i, path in enumerate(ref["files"]):
        p = _norm(path)
        is_dir = not re.search(r"\.\w+$", p.rsplit("/", 1)[-1])
        if not (hit.file == p or (is_dir and hit.file.startswith(p.rstrip("/") + "/"))):
            continue
        spans = ref.get("lines") or []
        span = spans[i] if i < len(spans) else None
        if not span or span[0] is None:
            return True
        if span[0] - slack <= hit.line_end and hit.line_start <= span[1] + slack:
            return True
    return False


def in_file(hit: RawHit, ref: dict) -> bool:
    for path in ref["files"]:
        p = _norm(path)
        is_dir = not re.search(r"\.\w+$", p.rsplit("/", 1)[-1])
        if hit.file == p or (is_dir and hit.file.startswith(p.rstrip("/") + "/")):
            return True
    return False


# ---------------------------------------------------------------------------
# collecting raw hits from every engine that exists
# ---------------------------------------------------------------------------

def _hit(engine, rule, file, a, b, msg, cat="", mode="") -> RawHit:
    return RawHit(engine, rule, _norm(file), int(a or 0), int(b or a or 0), (msg or "")[:300], cat, rule_family(engine, rule, cat), mode)


def collect_pipeline(repo: Path, history: bool, semgrep_config=None, engines=None):
    """The engines the triage pipeline runs, with their raw output and diagnostics."""
    from repomap.triage.scanners import run_scanners
    engines = tuple(engines or PIPELINE_ENGINES)
    rep = run_scanners(repo, engines, semgrep_config=semgrep_config, history=history, timeout=600)
    hits: list[RawHit] = []
    for f in rep.findings:                       # the engines whose raw output is already a canonical finding (native RepoMap, Checkov)
        if f.scanner in ("repomap", "checkov"):
            hits.append(_hit(f.scanner, f.rule_id, f.file, f.line_start, f.line_end, f"{f.title} {f.message}", f.category,
                             "git-history" if f.metadata.get("history") else "working-tree"))
    for r in rep.raw.get("semgrep", {}).get("results", []):
        ex = r.get("extra", {})
        hits.append(_hit("semgrep", r.get("check_id", ""), os.path.relpath(r["path"], repo) if os.path.isabs(r["path"]) else r["path"],
                         (r.get("start") or {}).get("line"), (r.get("end") or {}).get("line"), ex.get("message"), "", "working-tree"))
    for r in rep.raw.get("bandit", {}).get("results", []):
        fn = r.get("filename", "")
        hits.append(_hit("bandit", r.get("test_id", ""), os.path.relpath(fn, repo) if os.path.isabs(fn) else fn, r.get("line_number"), r.get("line_number"),
                         f"{r.get('test_name', '')} {r.get('issue_text', '')}", "", "working-tree"))
    for r in rep.raw.get("gitleaks", []):
        fn = r.get("File", "")
        hits.append(_hit("gitleaks", r.get("RuleID", ""), os.path.relpath(fn, repo) if os.path.isabs(fn) else fn, r.get("StartLine"), r.get("EndLine"),
                         f"secret {r.get('Description', '')}", "secret", r.get("_mode", "working-tree")))
    return rep, hits


def collect_native(repo: Path, history: bool) -> list[RawHit]:
    from repomap.core import analyze_repo
    model = analyze_repo(repo, Path(tempfile.mkdtemp(prefix="repomap-matrix-")), security=True, history=history, use_cache=False)
    out = []
    for f in model["security"]["findings"]:
        out.append(_hit("repomap", f["rule_id"], f["file"], f["line"], f["line"], f"{f.get('title', '')} {f.get('message', '')}",
                        f.get("category") or "", "git-history" if f["rule_id"] == "secret-in-history" else "native"))
    return out


def collect_external_default(repo: Path) -> list[RawHit]:
    """RepoMap's own external-scanner layer as `repomap security --external all` runs it (local Semgrep pack, file-scoped Bandit, Gitleaks
    `--no-git`, Checkov)."""
    from repomap.external.runner import run_external
    findings, diags = run_external(repo, "all", timeout=300)
    return [_hit(f"external-{f.engines[0]}", f.rule_id, f.file, f.line, f.line, f.message, f.category or "", "external-default") for f in findings]


# ---------------------------------------------------------------------------
# the trace
# ---------------------------------------------------------------------------

def load_run(run_dir: Path | None):
    if not run_dir:
        return [], {}
    findings = json.loads((run_dir / "findings.json").read_text("utf-8"))
    analyses = {}
    for p in (run_dir / "analyses").glob("*.json"):
        a = json.loads(p.read_text("utf-8"))
        analyses[a["finding_id"]] = a
    return findings, analyses


def trace(ref: dict, desc: dict, pipeline_hits: list[RawHit], other_hits: list[RawHit], run_findings: list[dict], analyses: dict,
          executed: tuple[str, ...]) -> dict:
    rx = re.compile(desc["rx"], re.I)
    on_class = lambda h: bool(rx.search(h.text))
    loc_hits = [h for h in pipeline_hits if at(h, ref) and on_class(h)]
    other_loc = [h for h in other_hits if at(h, ref) and on_class(h)]
    file_only = [h for h in (pipeline_hits + other_hits) if in_file(h, ref) and on_class(h) and not at(h, ref)]
    # normalised findings of the pipeline engines at the location
    norm = [f for f in run_findings if any(_norm(p) == f["file"] or (not re.search(r"\.\w+$", _norm(p).rsplit("/", 1)[-1])
                                                                     and f["file"].startswith(_norm(p).rstrip("/") + "/")) for p in ref["files"])
            and rx.search(f"{f['rule_id']} {f.get('title', '')} {f.get('message', '')} {f['category']}".lower().replace("_", "-").replace(".", "-"))]
    row = {"reference": ref["finding_id"], "title": ref["title"], "vulnerability_class": desc["vclass"], "files": ref["files"], "lines": ref["lines"],
           "expected_detector": desc["detector"], "recommended": desc["recommend"], "pipeline_engines_executed": list(executed),
           "raw_detection_by_pipeline_engines": [asdict(h) for h in loc_hits][:6],
           "detectable_by_engines_not_in_pipeline": sorted({(h.engine, h.rule_id, h.mode) for h in other_loc}),
           "normalized_findings": [{"id": f["id"], "rule": f["rule_id"].split(".")[-1], "state": f["state"], "drop_reason": f.get("drop_reason", "")}
                                   for f in norm][:8]}
    # dropped / deduplicated?
    states = {f["state"] for f in norm}
    dropped = [f for f in norm if f["state"] == "DROPPED"]
    row["filtered"] = bool(norm) and states == {"DROPPED"}
    row["deduplicated"] = any((analyses.get(f["id"], {}).get("prefilter") or {}).get("duplicate_of") for f in dropped)

    if loc_hits:
        if run_findings and not norm:
            cls, why = "ADAPTER_LOSS", "the engine's raw output contains it but no canonical finding of that class exists at the location"
        elif norm and states == {"DROPPED"}:
            dup = [f for f in dropped if (analyses.get(f["id"], {}).get("prefilter") or {}).get("duplicate_of")]
            survivor_ok = False
            for f in dup:
                prim = (analyses.get(f["id"], {}).get("prefilter") or {}).get("duplicate_of")
                survivor_ok = survivor_ok or any(g["id"] == prim and rx.search(f"{g['rule_id']} {g.get('title', '')} {g.get('message', '')}".lower()) for g in run_findings)
            if dup and survivor_ok:
                cls, why = "DETECTED_SUCCESSFULLY", "reported by several engines and merged into a primary finding that describes it (provenance kept)"
            elif dup:
                cls, why = "DEDUP_LOSS", "deduplication removed it and the surviving finding does not describe it"
            else:
                cls, why = "FILTER_LOSS", "a filter dropped every finding of that class at the location"
        else:
            cls, why = "DETECTED_SUCCESSFULLY", "a finding of that class at the location reached the AI pipeline" if run_findings else \
                "the pipeline's engines report it (no run supplied to check filtering or deduplication)"
    elif other_loc:
        opt = [h for h in other_loc if h.mode in ("git-history",)]
        if opt and len(opt) == len(other_loc):
            cls, why = "RULE_NOT_ENABLED", f"only an opt-in mode sees it ({', '.join(sorted({h.engine + ':' + h.rule_id for h in opt}))}); the pipeline runs working-tree scans only"
        else:
            cls, why = "SCANNER_NOT_RUN", (f"RepoMap has a detector for it ({', '.join(sorted({h.engine + ':' + h.rule_id for h in other_loc}))}) "
                                           f"but the pipeline's scanner stage does not run that engine")
    elif file_only:
        cls, why = "BENCHMARK_MAPPING_ISSUE", "an engine reports this class in the file but outside the lines the reference names"
    else:
        cls, why = "DETECTOR_MISS", "no engine anywhere in RepoMap reports this class of issue at this location"
    row["classification"], row["reason"] = cls, why
    return row


def deterministic_stages(rep, repo: Path):
    """What the pipeline's model-free stages do to the scanner output (deterministic prefilter + dedup, no LLM): (findings as dicts, analyses)."""
    from repomap.triage.prefilter import run_prefilter
    out = run_prefilter(rep.findings, repo, None)
    analyses = {d.finding.id: {"finding_id": d.finding.id, "prefilter": {"duplicate_of": d.duplicate_of, "code": d.code}} for d in out.dropped}
    return [f.as_dict() for f in rep.findings], analyses, out.metrics


def build(repo: Path, benchmark: str, run_dir: Path | None, history: bool = True, semgrep_config=None, engines=None, pipeline_history: bool = False,
          offline_stages: bool = False) -> dict:
    engines = tuple(engines or PIPELINE_ENGINES)
    from repomap.sast.benchmark import load_truth
    refs = [t for t in load_truth() if t["benchmark"] == benchmark]
    t0 = time.time()
    rep, pipeline_hits = collect_pipeline(repo, history=pipeline_history, semgrep_config=semgrep_config, engines=engines)
    gl_hist_rep, gl_hist_hits = (collect_pipeline(repo, history=True, semgrep_config=semgrep_config, engines=("gitleaks",))
                                 if history and not pipeline_history else (None, []))
    gl_hist_only = [h for h in gl_hist_hits if h.engine == "gitleaks" and h.mode == "git-history"]
    native_hits = collect_native(repo, history=False)
    hist_native = [h for h in collect_native(repo, history=True) if h.rule_id == "secret-in-history"] if history else []
    ext_hits = collect_external_default(repo)
    other = native_hits + hist_native + gl_hist_only + ext_hits
    run_findings, analyses = load_run(run_dir)
    stage_metrics = None
    if offline_stages and not run_dir:
        run_findings, analyses, stage_metrics = deterministic_stages(rep, repo)
    rows = [trace(r, DESCRIPTORS[benchmark][r["finding_id"]], pipeline_hits, other, run_findings, analyses, engines) for r in refs]
    counts = {c: sum(1 for r in rows if r["classification"] == c) for c in CLASSES}
    return {"benchmark": benchmark, "repo": str(repo), "seconds": round(time.time() - t0, 1), "classification_counts": counts,
            "deterministic_stage_metrics": stage_metrics,
            "pipeline_scanner_diagnostics": {k: v.as_dict() for k, v in rep.diagnostics.items()},
            "engine_totals": {"pipeline": len(pipeline_hits), "native": len(native_hits), "native_history": len(hist_native),
                              "gitleaks_history": len(gl_hist_only), "external_default": len(ext_hits)},
            "rows": rows}


def format_text(m: dict) -> str:
    lines = [f"Detection coverage matrix: {m['benchmark']}", "=" * 40, f"engine totals: {m['engine_totals']}", ""]
    lines.append("scanner diagnostics (pipeline engines):")
    for k, d in m["pipeline_scanner_diagnostics"].items():
        lines.append(f"  {k:9} {d['status']:14} mode={d['mode']:14} rulesets={d['rulesets']} files_scanned={d['files_scanned']} "
                     f"raw={d['findings_raw']} normalized={d['findings_normalized']} suspicious={d['suspicious']} {('error=' + d['error']) if d['error'] else ''}")
    lines += ["", f"{'ref':<6}{'classification':<26}{'class of defect':<48}reason"]
    for r in m["rows"]:
        lines.append(f"{r['reference']:<6}{r['classification']:<26}{r['vulnerability_class'][:46]:<48}{r['reason']}")
    lines += ["", "counts: " + ", ".join(f"{k}={v}" for k, v in m["classification_counts"].items() if v)]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--benchmark", default="promptme")
    ap.add_argument("--run-dir", type=Path, default=None, help="a finished triage run, to check filtering and deduplication")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--engines", default=None, help="comma list the pipeline runs, or 'default' for TriageConfig.scanners (default: the original three)")
    ap.add_argument("--offline-stages", action="store_true", help="also run the model-free prefilter/dedup stages so filtering and deduplication losses are traced")
    ap.add_argument("--pipeline-history", action="store_true", help="the pipeline runs with --history (Gitleaks git mode and native secret-in-history)")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()
    if a.engines == "default":
        from repomap.triage.config import TriageConfig
        engines = TriageConfig().scanners
    else:
        engines = tuple(a.engines.split(",")) if a.engines else None
    m = build(a.repo.resolve(), a.benchmark, a.run_dir, history=not a.no_history, engines=engines, pipeline_history=a.pipeline_history,
                offline_stages=a.offline_stages)
    text = format_text(m)
    print(text)
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / f"{a.benchmark}-detection-matrix.json").write_text(json.dumps(m, indent=1, default=str), encoding="utf-8")
        (a.out / f"{a.benchmark}-detection-matrix.txt").write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
