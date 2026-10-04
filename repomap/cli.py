"""Command-line interface.

Deterministic:  analyze   security   findings   attack-surface   dependencies  
                trace   status   languages   symbols   graph   clean
Agentic (opt-in LLM, deterministic default):  ask   investigate   investigation
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .core import analyze_repo
from .gitsource import GitSourceError, resolve as resolve_repo_source
from .report_json import write_json
from .report_md import write_markdown
from .report_security import write_security_markdown
from .store import Store


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="repomap",
        description="Language-neutral repository intelligence & security platform.")
    p.add_argument("--version", action="version", version=f"repomap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def repo_arg(sp):
        sp.add_argument("path", help="a local directory, or a git remote URL "
                        "(https://, git://, ssh://, or user@host:path) to clone/update "
                        "automatically — see docs/git-sources.md")
        sp.add_argument("--cache-dir", type=Path, default=None)

    def scan_knobs(sp):
        sp.add_argument("--ignore", action="append", default=[], metavar="DIR")
        sp.add_argument("--jobs", type=int, default=1, metavar="N",
                        help="parse across N processes (0 = one per CPU); "
                             "only engages above ~200 files to parse")
        sp.add_argument("--max-file-kb", type=int, default=1500, metavar="KB",
                        help="skip source files larger than this (default 1500)")
        sp.add_argument("--include-vendored", action="store_true",
                        help="also analyse vendor/ third_party/ etc.")
        sp.add_argument("--rebuild", action="store_true")
        sp.add_argument("-q", "--quiet", action="store_true")

    a = sub.add_parser("analyze", help="deterministic repository intelligence")
    repo_arg(a)
    a.add_argument("-o", "--output", type=Path, default=None)
    a.add_argument("--format", default="md,json")
    a.add_argument("--since", metavar="GIT_REF")
    a.add_argument("--no-cache", action="store_true")
    a.add_argument("--scip", action="store_true",
                   help="also run installed SCIP indexers for a precise "
                        "symbol/call/import overlay (opt-in; no-op if none found)")
    a.add_argument("--memory", action="store_true",
                   help="build/update the semantic memory index (embeds symbols, "
                        "endpoints, findings; hash-gated; needs sqlite-vec + fastembed)")
    a.add_argument("--embed", default=None, metavar="SPEC",
                   help="embedder for --memory: 'fastembed' (default), "
                        "'fastembed:<model>', or 'hash' (offline, no model)")
    scan_knobs(a)

    s = sub.add_parser("security", help="deterministic SAST (taint + rules)")
    repo_arg(s)
    s.add_argument("-o", "--output", type=Path, default=None)
    s.add_argument("--format", default="md,json")
    s.add_argument("--since", metavar="GIT_REF",
                   help="only re-parse files changed since this git ref (cache "
                        "fast-path); the security graph is still built over the "
                        "whole repo so cross-file taint paths aren't missed")
    s.add_argument("--no-cache", action="store_true")
    s.add_argument("--external", nargs="?", const="all", default=None, metavar="ENGINES",
                   help="also run local scanners and fold their findings in "
                        "(deduplicated, engine-attributed): bare flag = all of "
                        "{semgrep,bandit,gitleaks,checkov}, or a comma list e.g. "
                        "--external semgrep,bandit. Each is skipped (not fatal) "
                        "if its binary isn't installed.")
    s.add_argument("--external-timeout", type=int, default=120, metavar="SEC",
                   help="per-engine subprocess timeout (default 120s)")
    s.add_argument("--semgrep-config", default=None, metavar="PATH",
                   help="local Semgrep rule file/dir to use instead of the bundled "
                        "offline pack (never a registry ref — kept local by design)")
    s.add_argument("--osv", action="store_true",
                   help="look up declared dependencies against osv.dev for known "
                        "CVE/GHSA/PYSEC advisories. Sends {ecosystem, name, version} "
                        "per dependency, nothing else (no source, no file contents, "
                        "no findings). Off by default.")
    s.add_argument("--history", action="store_true",
                   help="also scan git history (not just the working tree) for "
                        "credential-shaped files (.env, *.pem, *credential*, ...) added "
                        "in any past commit, even ones later deleted. Local only, no "
                        "network. Off by default — see docs/limitations.md for what "
                        "this does and doesn't cover.")
    s.add_argument("--llm", default=None, metavar="SPEC",
                   help="'ollama:<model>' (local), 'api:<model>' (OpenAI-compatible API), "
                        "or 'portkey:<model>' (Portkey gateway). Omit for a fully "
                        "deterministic report (default). When "
                        "set, the Markdown report gains an Executive-summary narrative "
                        "and an Attack chains section, generated strictly from the "
                        "findings already in the report — never from anything else.")
    ag = s.add_argument_group("agentic SAST (an AI security researcher investigates through RepoMap's tools; "
                              "docs/agentic-sast.md)")
    ag.add_argument("--agentic", action="store_true",
                    help="run the agentic engine instead of the deterministic report. Needs an AI provider "
                         "(Ollama, OpenAI or Anthropic); it never silently degrades to a non-AI scan")
    ag.add_argument("--provider", choices=["ollama", "openai", "anthropic"], default=None,
                    help="default: REPO_MAP_AI_PROVIDER, else Ollama if reachable, else a configured cloud key")
    ag.add_argument("--model", default=None, help="e.g. gpt-5.6-sol, gpt-6-sol, claude-opus, or an Ollama model "
                    "(default: REPO_MAP_AI_MODEL)")
    ag.add_argument("--fast-model", default=None, help="cheaper model for planning/deduplication "
                    "(REPO_MAP_AI_FAST_MODEL); defaults to --model")
    ag.add_argument("--reasoning-model", default=None, help="stronger model for authorization, business logic and "
                    "verification (REPO_MAP_AI_REASONING_MODEL); defaults to --model")
    ag.add_argument("--max-steps", type=int, default=60, metavar="N", help="model turns per investigator (default 60); "
                    "at the limit open questions are reported UNCERTAIN")
    ag.add_argument("--severity", default="low", choices=["low", "medium", "high", "critical"],
                    help="lowest severity to report")
    ag.add_argument("--confidence", default="confirmed", choices=["confirmed", "likely", "uncertain", "all"],
                    help="lowest verdict to report (default: confirmed only; 'all' includes rejected hypotheses)")
    ag.add_argument("--multi-repo", metavar="MANIFEST", type=Path, default=None,
                    help="investigate a workspace (repomap.workspace.json): all members plus the service graph")
    ag.add_argument("--blind", action="store_true",
                    help="evaluation mode: no rule-engine hints reach the agent, only structural facts")
    ag.add_argument("--analysts", default=None, metavar="LIST",
                    help="comma list of investigators (authentication,authorization,injection,error_handling,dataflow,"
                         "business_logic,configuration,llm,supply_chain,multi_repo); default: planned from the repo")
    ag.add_argument("--rounds", type=int, default=2, metavar="N",
                    help="passes over each investigator's work queue (default 2: a later pass takes what is still open)")
    ag.add_argument("--no-coverage", action="store_true",
                    help="skip surface enumeration, the work queue and the coverage ledger (the agent decides what to read)")
    ag.add_argument("--parallel", type=int, default=1, metavar="N", help="run N investigators at once")
    ag.add_argument("--json", dest="agentic_json", action="store_true", help="write agentic findings as JSON")
    ag.add_argument("--sarif", action="store_true", help="write agentic findings as SARIF 2.1.0")
    ag.add_argument("--html", action="store_true", help="write the agentic report as HTML")
    scan_knobs(s)

    pl = sub.add_parser("plan", help="show the read/skip triage decision (reads nothing)")
    repo_arg(pl)
    pl.add_argument("--ignore", action="append", default=[], metavar="DIR")
    pl.add_argument("--max-file-kb", type=int, default=1500, metavar="KB")
    pl.add_argument("--include-vendored", action="store_true")
    pl.add_argument("--json", action="store_true")

    sv = sub.add_parser("serve", help="local web dashboard (browse + run scans in a browser)")
    repo_arg(sv)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8917)
    sv.add_argument("--no-browser", action="store_true")

    f = sub.add_parser("findings", help="list findings from the last security run")
    repo_arg(f)
    f.add_argument("--severity", default=None)
    f.add_argument("--rule", default=None)
    f.add_argument("--min-confidence", type=float, default=0.0)
    f.add_argument("--all", action="store_true", help="include suppressed")
    f.add_argument("--json", action="store_true")

    for name, helptext in (("attack-surface", "endpoints + auth + reachable sinks"),
                           ("dependencies", "declared third-party dependencies")):
        sp = sub.add_parser(name, help=helptext)
        repo_arg(sp)
        sp.add_argument("--json", action="store_true")

    tr = sub.add_parser("trace", help="deterministic source to sink path search")
    repo_arg(tr)
    tr.add_argument("source")
    tr.add_argument("sink")
    tr.add_argument("--json", action="store_true")

    ask = sub.add_parser("ask", help="repository-grounded Q&A (deterministic; --llm optional)")
    repo_arg(ask)
    ask.add_argument("question")
    ask.add_argument("--llm", default=None, metavar="SPEC",
                     help="'ollama:<model>' (local, needs Ollama running), "
                          "'api:<model>' (any OpenAI-compatible API — needs env "
                          "REPOMAP_LLM_BASE_URL + REPOMAP_LLM_API_KEY), or "
                          "'portkey:<model>' (Portkey gateway — needs env "
                          "REPOMAP_LLM_API_KEY). Omit for fully deterministic (default).")
    ask.add_argument("--token-budget", type=int, default=None, metavar="N",
                     help="cap LLM token usage for this call; falls back to the "
                          "deterministic templated answer once crossed")
    ask.add_argument("--json", action="store_true")

    rc = sub.add_parser("recall", help="semantic search over the memory index "
                                       "(needs a prior `analyze --memory`)")
    repo_arg(rc)
    rc.add_argument("query")
    rc.add_argument("--kind", default=None, choices=["symbol", "endpoint", "finding"])
    rc.add_argument("--k", type=int, default=10)
    rc.add_argument("--embed", default=None)
    rc.add_argument("--json", action="store_true")

    inv = sub.add_parser("investigate", help="agentic security investigation")
    repo_arg(inv)
    inv.add_argument("objective")
    inv.add_argument("--budget", type=int, default=40)
    inv.add_argument("--token-budget", type=int, default=None, metavar="N",
                     help="cap cumulative LLM token usage for this run; once "
                          "crossed, remaining steps fall back to deterministic "
                          "output instead of spending more. Distinct from "
                          "--budget (a tool-call step count, not tokens). Usage "
                          "is always reported (--json 'token_usage') even without a cap.")
    inv.add_argument("--llm", default=None, metavar="SPEC",
                     help="'ollama:<model>' (local), 'api:<model>' (OpenAI-"
                          "compatible API, e.g. Groq/Together), or 'portkey:<model>' "
                          "(Portkey gateway). Omit for fully deterministic (default). Try "
                          "objective \"prompt injection attack chain\" to see the "
                          "correlated llm-excessive-agency + injection hypothesis.")
    inv.add_argument("--dynamic", action="store_true",
                     help="dynamic (ReAct) mode: the LLM freely chooses which tool to "
                          "call next instead of following a fixed plan for the "
                          "objective's family. Requires --llm — there is nothing to "
                          "choose without one. A hypothesis is still never 'confirmed' "
                          "on the LLM's say-so: every one is re-verified the same way "
                          "as the fixed-plan path before being marked confirmed/open.")
    inv.add_argument("--json", action="store_true")

    ci = sub.add_parser("ci", help="advisory PR security review, scoped to changed files "
                                   "(GitHub Actions friendly)")
    repo_arg(ci)
    ci.add_argument("--base", required=True, metavar="GIT_REF",
                    help="diff base, e.g. 'origin/main' or "
                         "'origin/${{ github.base_ref }}' in a GitHub Actions PR job")
    ci.add_argument("--fail-on", default=None, choices=["low", "medium", "high", "critical"],
                    help="exit non-zero if a changed-file finding meets/exceeds this "
                         "severity. Omit to stay advisory (exit 0) regardless of findings — "
                         "the recommended default until the tool has proven itself on this repo.")
    ci.add_argument("--step-summary", type=Path, default=None,
                    help="write the Markdown summary here instead of $GITHUB_STEP_SUMMARY")
    ci.add_argument("--external", nargs="?", const="all", default=None, metavar="ENGINES")
    ci.add_argument("--external-timeout", type=int, default=120, metavar="SEC")
    ci.add_argument("--semgrep-config", default=None, metavar="PATH")
    ci.add_argument("--post-comment", action="store_true",
                    help="also post the step summary as a PR comment via the GitHub API. "
                         "Off by default -- without this flag repomap ci makes no network "
                         "call. Needs GITHUB_TOKEN in the environment (never stored, never "
                         "logged, never required otherwise) and a resolvable PR number "
                         "(from GITHUB_REF in a GitHub Actions PR job, or --pr-number).")
    ci.add_argument("--pr-number", type=int, default=None,
                    help="override the PR number --post-comment posts to, instead of "
                         "parsing it from GITHUB_REF (refs/pull/<N>/merge)")
    ci.add_argument("--repo-slug", default=None, metavar="OWNER/NAME",
                    help="override the 'owner/name' --post-comment posts to, instead of "
                         "reading GITHUB_REPOSITORY")
    scan_knobs(ci)

    wsp = sub.add_parser("workspace", help="analyse several repositories / monorepo packages "
                         "together and link their HTTP calls (docs/multi-repo.md)")
    wsub = wsp.add_subparsers(dest="ws_cmd", required=True)
    wi = wsub.add_parser("init", help="draft a repomap.workspace.json from a monorepo or a "
                         "folder of cloned repositories")
    wi.add_argument("root", type=Path)
    wi.add_argument("--depth", type=int, default=1, help="how many directory levels to look for "
                    "services (default 1: root/*)")
    wi.add_argument("--experimental", action="append", default=[], metavar="GLOB",
                    help="member names matching this glob get tier=experimental (repeatable)")
    wi.add_argument("--name", default=None)
    wi.add_argument("--out", type=Path, default=None, help="default: <root>/repomap.workspace.json")
    wi.add_argument("--force", action="store_true", help="overwrite an existing manifest")
    wl = wsub.add_parser("link", help="analyse the members and link calls to endpoints")
    wl.add_argument("manifest", type=Path, help="repomap.workspace.json (or the directory holding it)")
    wl.add_argument("--out", type=Path, default=None, help="output directory (default: <manifest dir>/.repomap-workspace)")
    wl.add_argument("--tier", action="append", default=None, metavar="TIER",
                    help="tiers to analyse (repeatable; default: prod). `--tier all` analyses everything")
    wl.add_argument("--security", action="store_true",
                    help="also run the security scan per member and report findings other repos can reach")
    wl.add_argument("--no-cache", action="store_true")
    wl.add_argument("--jobs", type=int, default=1, metavar="N")
    wl.add_argument("-q", "--quiet", action="store_true")

    bm = sub.add_parser("benchmark", help="evaluate the agentic SAST engine against the reviewed benchmark findings")
    bsub = bm.add_subparsers(dest="bench_cmd", required=True)
    bs = bsub.add_parser("sast", help="DonkAI 9 + PromptMe 9 + anything-llm 42 findings, scored semantically")
    bs.add_argument("--blind", action="store_true", help="evaluation mode: the agent gets only the repository")
    bs.add_argument("--repos", default="donkai,promptme,anything-llm")
    bs.add_argument("--path", action="append", default=[], metavar="NAME=DIR", help="checkout location override")
    bs.add_argument("--checkouts", type=Path, default=None, help="folder holding the checkouts (default ~/.repomap/repos)")
    bs.add_argument("--provider", choices=["ollama", "openai", "anthropic"], default=None)
    bs.add_argument("--model", default=None)
    bs.add_argument("--fast-model", default=None)
    bs.add_argument("--reasoning-model", default=None)
    bs.add_argument("--max-steps", type=int, default=60)
    bs.add_argument("--rounds", type=int, default=2)
    bs.add_argument("--no-coverage", action="store_true", help="no surface queue / ledger")
    bs.add_argument("--blind-findings", action="append", default=[], metavar="NAME=FILE",
                    help="findings-<repo>.json from an earlier --blind run, to fill the 'Blind AI' column of the comparison")
    bs.add_argument("--parallel", type=int, default=1)
    bs.add_argument("--out", type=Path, default=None, help="write results (JSON) and per-repo reports here")

    ir = sub.add_parser("investigation", help="show a stored investigation record")
    ir.add_argument("id")
    ir.add_argument("--cache-dir", type=Path, default=None)
    ir.add_argument("--repo", default=".", help="local directory or git remote URL, "
                    "same as the main `path` argument")

    for name, helptext in (("status", "cache / last-run info"),
                           ("languages", "language + analyzer coverage"),
                           ("symbols", "list extracted symbols"),
                           ("graph", "import graph as mermaid"),
                           ("clean", "delete the knowledge store")):
        sp = sub.add_parser(name, help=helptext)
        repo_arg(sp)
        if name == "symbols":
            sp.add_argument("--kind", default=None)
            sp.add_argument("--language", default=None)

    args = p.parse_args(argv)

    if args.cmd == "investigation":
        return _cmd_investigation(args)
    if args.cmd == "workspace":
        return _cmd_workspace(args)
    if args.cmd == "benchmark":
        return _cmd_benchmark(args)

    try:
        repo = resolve_repo_source(args.path)
    except GitSourceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    cache_dir = (args.cache_dir or (repo / ".repomap")).resolve()

    if args.cmd == "clean":
        db = cache_dir / "repomap.db"
        for x in (db, db.with_suffix(".db-wal"), db.with_suffix(".db-shm")):
            if x.exists():
                x.unlink()
        print("removed" if not db.exists() else "kept (in use)")
        return 0

    if args.cmd == "plan":
        return _cmd_plan(args, repo)
    if args.cmd == "serve":
        from .server import serve
        return serve(repo, cache_dir, host=args.host, port=args.port,
                     open_browser=not args.no_browser)
    if args.cmd == "security" and getattr(args, "agentic", False):
        return _cmd_agentic(args, repo, cache_dir)
    if args.cmd in ("analyze", "security"):
        return _cmd_scan(args, repo, cache_dir)
    if args.cmd == "findings":
        return _cmd_findings(args, repo, cache_dir)
    if args.cmd == "attack-surface":
        return _cmd_attack_surface(args, repo, cache_dir)
    if args.cmd == "dependencies":
        return _cmd_dependencies(args, repo, cache_dir)
    if args.cmd == "trace":
        return _cmd_trace(args, repo, cache_dir)
    if args.cmd == "ask":
        return _cmd_ask(args, repo, cache_dir)
    if args.cmd == "recall":
        return _cmd_recall(args, repo, cache_dir)
    if args.cmd == "investigate":
        return _cmd_investigate(args, repo, cache_dir)
    if args.cmd == "ci":
        return _cmd_ci(args, repo, cache_dir)
    return _readonly(args, repo, cache_dir)


# ===========================================================================

def _build_router(args):
    from .sast.providers import ProviderUnavailable, build_router
    try:
        return build_router(provider=args.provider, model=args.model, fast_model=getattr(args, "fast_model", None),
                            reasoning_model=getattr(args, "reasoning_model", None))
    except ProviderUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return None


def _cmd_agentic(args, repo: Path, cache_dir: Path) -> int:
    from .sast.agent import Budget
    from .sast.lead import LeadAgent, build_contexts
    from .sast.report import render_text, to_html, to_json, to_sarif
    from .sast.schema import CONFIRMED, LIKELY, REJECTED, UNCERTAIN
    built = _build_router(args)
    if built is None:
        return 2
    router, notes = built
    say = (lambda m: None) if getattr(args, "quiet", False) else (lambda m: print(f"[agentic] {m}", file=sys.stderr))
    for n in notes:
        say(n)
    say(f"models: {router.describe()}")
    contexts, workspace = build_contexts(repo, cache_dir, blind=args.blind, use_cache=not args.no_cache,
                                         manifest=args.multi_repo, progress=say)
    only = [x.strip() for x in args.analysts.split(",")] if args.analysts else None
    try:
        result = LeadAgent(router, contexts, workspace=workspace,
                           budget=Budget(max_steps=args.max_steps, coverage_rounds=args.rounds),
                           analysts=only, parallel=args.parallel, progress=say, coverage=not args.no_coverage).run()
    except Exception as e:                                         # ProviderUnavailable mid-run, etc.
        print(f"error: agentic scan failed: {e}", file=sys.stderr)
        return 2
    floor = {"confirmed": (CONFIRMED,), "likely": (CONFIRMED, LIKELY), "uncertain": (CONFIRMED, LIKELY, UNCERTAIN),
             "all": (CONFIRMED, LIKELY, UNCERTAIN, REJECTED)}[args.confidence]
    shown = result.reportable(include=floor, min_severity=args.severity)
    out = (args.output or (repo / ".repomap")).resolve()
    out = out.parent if out.suffix else out
    out.mkdir(parents=True, exist_ok=True)
    (out / "agentic-sast.txt").write_text(render_text(result, shown), encoding="utf-8")
    written = ["agentic-sast.txt"]
    if args.agentic_json or "json" in args.format:
        (out / "agentic-sast.json").write_text(to_json(result, shown), encoding="utf-8")
        written.append("agentic-sast.json")
    if args.sarif:
        (out / "agentic-sast.sarif").write_text(to_sarif(result, shown), encoding="utf-8")
        written.append("agentic-sast.sarif")
    if args.html:
        (out / "agentic-sast.html").write_text(to_html(result, shown), encoding="utf-8")
        written.append("agentic-sast.html")
    m = result.metrics
    print(f"agentic SAST: {len(shown)} reported ({m['confirmed']} confirmed, {m['likely']} likely, {m['uncertain']} "
          f"uncertain, {m['rejected']} rejected), {m['steps']} model turns, {m['tokens_in'] + m['tokens_out']} tokens, "
          f"{m['seconds']}s -> {', '.join(str(out / w) for w in written)}")
    if "native_candidates" in m:
        print(f"native candidates {m['native_candidates']} (agent-confirmed {m['native_confirmed']}, dismissed "
              f"{m['native_dismissed']}, not settled {m['native_unreviewed']}); agent-discovered {m['ai_discovered']}; "
              f"surfaces {m['surfaces']} ({m['items_investigated']} investigated, {m['items_unresolved']} unresolved)")
    return 0


def _cmd_benchmark(args) -> int:
    import json as _json
    from .sast.agent import Budget
    from .sast.benchmark import BENCHMARKS, run_benchmark
    built = _build_router(args)
    if built is None:
        return 2
    router, notes = built
    paths = {k: Path(v) for k, v in (x.split("=", 1) for x in args.path)}
    which = tuple(x.strip() for x in args.repos.split(",") if x.strip())
    bad = [w for w in which if w not in BENCHMARKS]
    if bad:
        print(f"error: unknown benchmark(s) {bad}; choose from {', '.join(BENCHMARKS)}", file=sys.stderr)
        return 2
    runs, text = run_benchmark(router, which=which, blind=args.blind,
                               budget=Budget(max_steps=args.max_steps, coverage_rounds=args.rounds),
                               parallel=args.parallel, paths=paths, checkout_root=args.checkouts,
                               progress=lambda m: print(f"[benchmark] {m}", file=sys.stderr),
                               coverage=not args.no_coverage)
    from .sast.benchmark import evaluate, format_comparison, load_findings, load_truth
    from .sast.schema import CONFIRMED as _C
    blind_files = {k: Path(v) for k, v in (x.split("=", 1) for x in args.blind_findings)}
    truth = load_truth()
    comparisons = []
    for r in runs:
        if r.error:
            continue
        bm = None
        if r.name in blind_files:
            bm = evaluate([t for t in truth if t["benchmark"] == r.name], load_findings(blind_files[r.name]), router, counted=(_C,))
        comparisons.append(format_comparison(r, bm))
    if comparisons:
        text += "\n" + "\n\n".join(comparisons) + "\n"
    print(text)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "benchmark.txt").write_text(text, encoding="utf-8")
        for r, c in zip([r for r in runs if not r.error], comparisons):
            (args.out / f"comparison-{r.name}.txt").write_text(c + "\n", encoding="utf-8")
        from .sast.report import to_json as _agent_json
        for r in runs:                                   # what the agent actually reported, for gap analysis
            (args.out / f"findings-{r.name}.json").write_text(_agent_json(r.result), encoding="utf-8")
            (args.out / f"transcripts-{r.name}.json").write_text(_json.dumps(r.result.analysts, indent=1), encoding="utf-8")
        (args.out / "benchmark.json").write_text(_json.dumps({
            "blind": args.blind, "models": router.describe(),
            "repos": {r.name: {"total": r.total, "confirmed": r.detected("confirmed"),
                               "likely_or_better": r.detected("likely_or_better"), "metrics": r.result.metrics,
                               "matches": {k: [m.__dict__ for m in v] for k, v in r.matches.items()},
                               "native_matches": [m.__dict__ for m in r.native_matches], "mode": r.mode,
                               "ledger": r.result.ledger, "native_candidates": r.result.candidates,
                               "error": r.error} for r in runs}}, indent=1), encoding="utf-8")
    return 0


def _cmd_workspace(args) -> int:
    from . import workspace as W
    from .report_workspace import write_workspace_json, write_workspace_markdown

    if args.ws_cmd == "init":
        root = args.root.resolve()
        if not root.is_dir():
            print(f"error: {root} is not a directory", file=sys.stderr)
            return 2
        out = args.out or (root / "repomap.workspace.json")
        if out.exists() and not args.force:
            print(f"error: {out} exists (use --force to overwrite)", file=sys.stderr)
            return 2
        data = W.init_manifest(root, depth=args.depth, experimental=tuple(args.experimental),
                               name=args.name)
        if not data["members"]:
            print(f"error: no service directories found under {root} (try --depth 2)", file=sys.stderr)
            return 2
        out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        tiers: dict[str, int] = {}
        for m in data["members"]:
            tiers[m["tier"]] = tiers.get(m["tier"], 0) + 1
        print(f"wrote {out}: {len(data['members'])} members "
              f"({', '.join(f'{n} {t}' for t, n in tiers.items())}), "
              f"{len(data['manifests'])} deployment files bound")
        print("review it: member names double as service names, so rename or add `aliases` where a "
              "deployment file calls a service something else.")
        return 0

    try:
        ws = W.load_workspace(args.manifest)
    except W.WorkspaceError as e:
        for problem in e.args[0]:
            print(f"error: {problem}", file=sys.stderr)
        return 2
    out_dir = (args.out or (ws.root / ".repomap-workspace")).resolve()
    tiers = None if args.tier and "all" in args.tier else tuple(args.tier or (W.DEFAULT_TIER,))
    model = W.analyze_workspace(
        ws, out_dir, tiers=tiers, security=args.security, use_cache=not args.no_cache, jobs=args.jobs,
        progress=(lambda *_: None) if args.quiet else (lambda a, b: print(f"[{a}] {b}", file=sys.stderr)))
    write_workspace_json(model, out_dir / "workspace.json")
    write_workspace_markdown(model, out_dir / "workspace.md")
    st = model["stats"]
    print(f"{st['analyzed']}/{st['services']} members analysed, {st['http_calls']} http calls: "
          f"{st['linked']} linked, {st['intra_repo']} intra-repo, {st['unlinked']} unlinked; "
          f"{st['service_edges']} service edges")
    print(f"wrote {out_dir / 'workspace.md'} and {out_dir / 'workspace.json'}")
    return 0


def _cmd_scan(args, repo: Path, cache_dir: Path) -> int:
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2
    want_security = args.cmd == "security"

    def progress(kind: str, path: str) -> None:
        if not args.quiet:
            print(f"  {'cache' if kind == 'cache' else 'parse'}  {path}", file=sys.stderr)

    model = analyze_repo(
        repo, cache_dir,
        use_cache=not getattr(args, "no_cache", False),
        rebuild=getattr(args, "rebuild", False),
        since=getattr(args, "since", None),
        extra_ignores=tuple(getattr(args, "ignore", [])),
        security=want_security,
        external=getattr(args, "external", None),
        external_timeout=getattr(args, "external_timeout", 120),
        semgrep_config=getattr(args, "semgrep_config", None),
        osv=getattr(args, "osv", False),
        history=getattr(args, "history", False),
        scip=getattr(args, "scip", False),
        memory=getattr(args, "memory", False),
        embed_spec=getattr(args, "embed", None),
        jobs=getattr(args, "jobs", 1),
        max_file_kb=getattr(args, "max_file_kb", 1500),
        include_vendored=getattr(args, "include_vendored", False),
        progress=progress,
    )

    formats = {x.strip() for x in args.format.split(",") if x.strip()}
    out = args.output
    targets: list[tuple[str, Path]] = []
    if out and out.suffix in (".md", ".json"):
        targets.append((out.suffix.lstrip("."), out))
    else:
        d = (out or (repo / ".repomap")).resolve()
        d.mkdir(parents=True, exist_ok=True)
        base = "security" if want_security else "report"
        if "json" in formats:
            targets.append(("json", d / f"{base}.json"))
        if "md" in formats:
            targets.append(("md", d / f"{base}.md"))

    for fmt, path in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            write_json(model, path)
        elif want_security:
            from .agent.llm import get_llm
            write_security_markdown(model, path, narrate=get_llm(getattr(args, "llm", None)))
        else:
            write_markdown(model, path)

    st = model["statistics"]
    c = model["analysis"]["cache"]
    jobs = model["analysis"].get("parallel_jobs", 1)
    print(f"\n{repo.name}: {c['files_total']} files, {st['files_analyzed']} analyzed "
          f"({c['parsed']} parsed / {c['cached']} cached / {c['pruned']} pruned / "
          f"{st.get('files_skipped', 0)} skipped) in {model['analysis']['duration_sec']}s"
          + (f" [jobs={jobs}]" if jobs != 1 else ""))
    if want_security:
        s = model["security"]["summary"]
        sv = " ".join(f"{k}:{v}" for k, v in s["by_severity"].items()) or "none"
        print(f"  {s['findings_reported']} findings ({sv}) | "
              f"{s['data_flow_paths']} flows ({s['unsanitized_paths']} unsanitised) | "
              f"{s['endpoints']} endpoints ({s['endpoints_without_authz']} unguarded) | "
              f"{s['secrets']} secrets | {s['dependencies']} deps")
        ext = model["security"].get("external", {})
        for d in ext.get("diagnostics", []):
            if d["ran"]:
                print(f"  external [{d['engine']}]: {d['findings']} finding(s) in "
                      f"{d['duration_sec']}s")
                if d.get("suspicious"):
                    # plain ASCII, not a unicode warning glyph -- confirmed live that
                    # Python's default stdout/stderr encoding on a native Windows
                    # console (cp1252) raises UnicodeEncodeError on e.g. U+26A0.
                    print(f"  ! external [{d['engine']}]: suspicious — reported 0 findings "
                          "AND 0 resources scanned, likely a silent failure, not a clean scan",
                          file=sys.stderr)
            else:
                print(f"  external [{d['engine']}]: skipped — {d.get('error', '?')}",
                      file=sys.stderr)
        if s.get("corroborated_findings"):
            print(f"  {s['corroborated_findings']} finding(s) corroborated by "
                  f"{'>1 engine' if s['corroborated_findings'] != 1 else 'a second engine'}")
        osv = model["security"].get("osv", {})
        if osv.get("requested"):
            if osv.get("error"):
                print(f"  osv: skipped — {osv['error']}", file=sys.stderr)
            else:
                print(f"  osv: {osv.get('vulnerable', 0)} vulnerable dependenc"
                      f"{'y' if osv.get('vulnerable') == 1 else 'ies'} "
                      f"(queried {osv.get('queried', 0)} against osv.dev)")
        hist = model["security"].get("history", {})
        if hist.get("requested"):
            if hist.get("error"):
                print(f"  history: skipped — {hist['error']}", file=sys.stderr)
            else:
                print(f"  history: {hist.get('findings', 0)} credential(s) found in git "
                      f"history ({hist.get('candidates_scanned', 0)} candidate file(s) "
                      f"checked across {hist.get('commits_with_added_sensitive_paths', 0)} "
                      "commit(s))")
        hyg = model["security"].get("hygiene", {})
        if hyg.get("ran") and hyg.get("findings"):
            print(f"  hygiene: {hyg['findings']} tracked file(s) flagged "
                  f"(compiled bytecode / database / OS metadata committed to git)")
    else:
        print(f"  {st['symbols']} symbols | {st['endpoints']} endpoints | "
              f"{st['call_edges']} call edges | {st['security_locations']} security-relevant")
    sc = model.get("scip")
    if sc is not None:
        ss = sc["summary"]
        if ss["indexers"]:
            print(f"  scip [{', '.join(ss['indexers'])}]: {ss['symbols']} precise "
                  f"symbols | {ss['resolved_calls']} resolved calls | "
                  f"{ss['resolved_imports']} resolved imports")
        for e in ss.get("errors", []):
            print(f"  scip: {e}", file=sys.stderr)
    mm = model.get("memory")
    if mm is not None:
        if mm.get("available"):
            print(f"  memory [{mm['embedder']}]: {mm['total']} items "
                  f"({mm['embedded']} embedded / {mm['unchanged']} unchanged / "
                  f"{mm['pruned']} pruned)")
        else:
            print(f"  memory: unavailable — {mm.get('reason', '')}", file=sys.stderr)
    for _f, path in targets:
        print(f"wrote {path}")
    return 0


_FAIL_SEV_ORDER = ["low", "medium", "high", "critical"]


def _cmd_ci(args, repo: Path, cache_dir: Path) -> int:
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2
    from .ci import filter_findings_to_changed, format_annotations, render_step_summary, \
        write_step_summary

    def progress(kind: str, path: str) -> None:
        if not args.quiet:
            print(f"  {'cache' if kind == 'cache' else 'parse'}  {path}", file=sys.stderr)

    model = analyze_repo(
        repo, cache_dir,
        rebuild=args.rebuild,
        since=args.base,
        extra_ignores=tuple(args.ignore),
        security=True,
        external=args.external,
        external_timeout=args.external_timeout,
        semgrep_config=args.semgrep_config,
        jobs=args.jobs,
        max_file_kb=args.max_file_kb,
        include_vendored=args.include_vendored,
        progress=progress,
    )

    security_model = model["security"]
    changed = set(model["analysis"].get("changed_files") or [])
    changed_findings = filter_findings_to_changed(security_model, changed)

    cache_dir.mkdir(parents=True, exist_ok=True)
    write_json(model, cache_dir / "ci.json")

    summary_md = render_step_summary(security_model, changed_findings, args.base,
                                     sorted(changed))
    summary_path = args.step_summary or (Path(os.environ["GITHUB_STEP_SUMMARY"])
                                         if os.environ.get("GITHUB_STEP_SUMMARY") else None)
    if summary_path:
        write_step_summary(summary_md, summary_path)

    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in format_annotations(changed_findings):
            print(line)

    sv = " ".join(f"{k}:{v}" for k, v in security_model["summary"]["by_severity"].items()) \
        or "none"
    print(f"\n{repo.name}: {len(changed)} file(s) changed since {args.base} | "
          f"{security_model['summary']['findings_reported']} finding(s) total ({sv}) | "
          f"{len(changed_findings)} in changed files")
    print(f"wrote {cache_dir / 'ci.json'}")

    if args.post_comment:
        _post_ci_comment(args, summary_md)

    if args.fail_on:
        threshold = _FAIL_SEV_ORDER.index(args.fail_on)
        if any(f["severity"] in _FAIL_SEV_ORDER
               and _FAIL_SEV_ORDER.index(f["severity"]) >= threshold
               for f in changed_findings):
            print(f"failing: a changed-file finding meets --fail-on {args.fail_on}",
                  file=sys.stderr)
            return 1
    return 0


def _post_ci_comment(args, summary_md: str) -> None:
    """`--post-comment`'s whole job: resolve who/where to post to, post, and
    report the outcome -- never raises, never changes `ci`'s own exit code.
    A comment-posting failure is visible (stderr) but stays advisory, same
    as everything else `repomap ci` does by default."""
    from .github import post_pr_comment, pr_number_from_ref

    token = os.environ.get("GITHUB_TOKEN")
    repo_slug = args.repo_slug or os.environ.get("GITHUB_REPOSITORY")
    pr_number = args.pr_number or pr_number_from_ref(os.environ.get("GITHUB_REF"))

    missing = [name for name, val in (
        ("GITHUB_TOKEN", token), ("--repo-slug/GITHUB_REPOSITORY", repo_slug),
        ("--pr-number/GITHUB_REF", pr_number)) if not val]
    if missing:
        print(f"--post-comment: skipped, missing {', '.join(missing)} "
             "(advisory -- the rest of this run's output is unaffected)", file=sys.stderr)
        return

    ok, msg = post_pr_comment(repo_slug, pr_number, summary_md, token)
    print(f"--post-comment: {'posted' if ok else 'failed'} — {msg}",
         file=sys.stderr if not ok else sys.stdout)


def _cmd_plan(args, repo: Path) -> int:
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2
    from .core import plan_repo
    p = plan_repo(repo, extra_ignores=tuple(args.ignore),
                  max_file_kb=args.max_file_kb,
                  include_vendored=args.include_vendored)
    if args.json:
        print(json.dumps(p, indent=2))
        return 0
    s = p["summary"]
    print(f"{repo.name}: {s['files_discovered']} discovered -> "
          f"{s['to_analyze']} to analyse, {s['stubbed']} not read "
          f"({s['skipped']} skipped / {s['unsupported']} unsupported / "
          f"{s['ignored']} ignored)\n")
    print("skip / ignore reasons:")
    for reason, n in s["reasons"].items():
        print(f"  {n:6}  {reason}")
    by_lang: dict[str, int] = {}
    for f in p["analyze"]:
        by_lang[f["language"]] = by_lang.get(f["language"], 0) + 1
    print("\nto analyse, by language:")
    for lang, n in sorted(by_lang.items(), key=lambda kv: -kv[1]):
        print(f"  {n:6}  {lang}")
    return 0


def _need_security(repo: Path, cache_dir: Path):
    """Ensure a security run exists; run one if the store has no findings table rows."""
    from .query import Query
    db = cache_dir / "repomap.db"
    if db.exists():
        try:
            q = Query(cache_dir, repo)
            has = q.store.conn.execute(
                "SELECT 1 FROM analysis_runs WHERE repo_id=? LIMIT 1", (q.rid,)).fetchone()
            q.close()
            if has:
                return
        except Exception:
            pass
    analyze_repo(repo, cache_dir, security=True, progress=lambda *_: None)


def _cmd_findings(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        rows = q.get_findings(args.severity, args.rule, args.min_confidence, args.all)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("no findings")
            return 0
        for f in rows:
            engines = f.get("engines") or ["repomap"]
            tag = "" if engines == ["repomap"] else f" [{'+'.join(engines)}]"
            print(f"[{f['severity']:8} {f['confidence']:.2f} {f['status']:10}] "
                  f"{f['rule_id']:26} {(f['cwe'] or '-'):8} {f['file']}:{f['line']}{tag}")
            print(f"    {f['message'][:110]}")
    return 0


def _cmd_attack_surface(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        eps = q.get_endpoints()
        az = q.get_authorization_points()
        guarded = {a.get("endpoint") for a in az} | {a.get("symbol") for a in az}
        data = []
        for e in eps:
            key = f"{e['method']} {e['path']}"
            data.append({**e, "authorized": key in guarded or e["handler"] in guarded})
        if args.json:
            print(json.dumps({"endpoints": data,
                              "authentication_points": q.get_authentication_points(),
                              "authorization_points": az,
                              "database_operations": q.get_database_operations(),
                              "external_services": q.get_external_services()}, indent=2))
            return 0
        print(f"{len(eps)} endpoint(s); {sum(not d['authorized'] for d in data)} without "
              f"detected authorization\n")
        for d in sorted(data, key=lambda d: d["path"]):
            print(f"  {'[authz]' if d['authorized'] else '[  !  ]'} "
                  f"{d['method']:6} {d['path']:34} -> {d['handler']}  "
                  f"({d['file']}:{d['line']})")
    return 0


def _cmd_dependencies(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        deps = q.get_dependencies()
        if args.json:
            print(json.dumps(deps, indent=2))
            return 0
        if not deps:
            print("no dependency manifests found")
            return 0
        from collections import Counter
        for eco, n in Counter(d["ecosystem"] for d in deps).most_common():
            print(f"{eco}: {n}")
        print()
        for d in sorted(deps, key=lambda d: (d["ecosystem"], d["name"])):
            print(f"  {d['ecosystem']:9} {d['name']:40} {d['version'] or '*':16} "
                  f"{d['scope'] or 'runtime'}")
    return 0


def _cmd_trace(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        paths = q.trace_dataflow(args.source, args.sink)
        if args.json:
            print(json.dumps(paths, indent=2))
            return 0
        if not paths:
            print(f"no data-flow path from '{args.source}' to '{args.sink}'")
            return 0
        for pth in paths:
            print(f"\n{pth['source_category']} -> {pth['sink_category']}  "
                  f"certainty={pth['certainty']} sanitized={pth['sanitized']} "
                  f"hops={pth['hops']}")
            for stp in pth["steps"]:
                print(f"    [{stp['kind']:9}] {stp['expr'][:80]}   "
                      f"({stp['file']}:{stp['line']})")
    return 0


def _cmd_ask(args, repo, cache_dir) -> int:
    _need_security(repo, cache_dir)
    from .ask import answer
    res = answer(cache_dir, repo, args.question, llm=args.llm, token_budget=args.token_budget)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(res["answer"])
    if res.get("token_usage"):
        print(f"\n[{res['token_usage']} tokens]")
    if res.get("evidence"):
        print("\nevidence:")
        for e in res["evidence"]:
            print(f"  - {e}")
    return 0


def _cmd_recall(args, repo, cache_dir) -> int:
    from .memory import Memory, get_embedder
    if not (cache_dir / "repomap.db").exists():
        print("no knowledge store yet - run `repomap analyze --memory` first")
        return 1
    # no explicit --embed: let Memory.open reconstruct whatever built the index
    mem = Memory.open(cache_dir, get_embedder(args.embed) if args.embed else None)
    if mem is None:
        print("memory unavailable: install `sqlite-vec` and `fastembed` "
              "(or use `--embed hash`)", file=sys.stderr)
        return 1
    try:
        hits = mem.search(repo, args.query, kind=args.kind, k=args.k)
    finally:
        mem.close()
    if args.json:
        print(json.dumps(hits, indent=2))
        return 0
    if not hits:
        print("no matches (is the memory index built? `analyze --memory`)")
        return 0
    for h in hits:
        loc = f"  ({h['file']}:{h['line']})" if h.get("file") else ""
        print(f"[{h['score']:.3f} {h['kind']:8}] {h['text'][:100]}{loc}")
    return 0


def _cmd_investigate(args, repo, cache_dir) -> int:
    _need_security(repo, cache_dir)
    if args.dynamic:
        if not args.llm:
            print("error: --dynamic requires --llm (e.g. 'ollama:<model>', 'api:<model>', "
                  "or 'portkey:<model>') "
                  "— there is nothing to choose without one", file=sys.stderr)
            return 2
        from .agent.react import ReActInvestigation
        try:
            rec = ReActInvestigation(repo, cache_dir, args.objective, llm=args.llm,
                                     budget=args.budget, token_budget=args.token_budget).run()
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        from .agent.investigator import Investigation
        rec = Investigation(repo, cache_dir, args.objective, budget=args.budget,
                            llm=args.llm, token_budget=args.token_budget).run()
    if args.json:
        print(json.dumps(rec, indent=2))
        return 0
    print(f"investigation {rec['id']}  ({rec['family']}, {rec['duration_sec']}s, "
          f"{rec['counts']['hypotheses']} hypotheses, budget {rec['budget_used']}/{rec['budget']})"
          + (f"  [{rec['token_usage']} tokens]" if rec['token_usage'] else ""))
    print(f"\n{rec['summary']}\n")
    for h in rec["hypotheses"]:
        icon = {"confirmed": "[+]", "rejected": "[-]",
                "insufficient": "[?]", "open": "[ ]"}[h["status"]]
        print(f"  {icon} [{h['status']:12} {h['confidence']:.2f}] {h['kind']:22} {h['target']}")
        print(f"      {h['statement'][:110]}")
        for e in h["evidence"][:4]:
            print(f"        - {e[:120]}")
    print(f"\nreplay: repomap investigation {rec['id']} --repo {repo}")
    return 0


def _cmd_investigation(args) -> int:
    try:
        repo = resolve_repo_source(args.repo)
    except GitSourceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    cache_dir = (args.cache_dir or (repo / ".repomap")).resolve()
    st = Store(cache_dir / "repomap.db")
    r = st.conn.execute("SELECT * FROM investigations WHERE id=?", (args.id,)).fetchone()
    if not r:
        print("not found")
        return 1
    print(f"objective: {r['objective']}\nllm: {r['llm']}  duration: {r['duration_sec']}s"
          + (f"  tokens: {r['token_usage']}" if r['token_usage'] else ""))
    print(f"\nsummary: {r['summary']}\n")
    print("actions:")
    for a in st.conn.execute(
            "SELECT * FROM agent_actions WHERE investigation_id=? ORDER BY ord", (args.id,)):
        print(f"  {a['ord']:2}. {a['tool']:26} {a['args_json'][:50]:50} -> {a['result_summary']}")
    print("\nhypotheses:")
    for h in st.conn.execute("SELECT * FROM hypotheses WHERE investigation_id=?", (args.id,)):
        print(f"  [{h['status']:12} {h['confidence']:.2f}] {h['statement']}")
        for e in json.loads(h["evidence_json"] or "[]"):
            print(f"      - {e[:120]}")
    st.close()
    return 0


# ===========================================================================

def _readonly(args, repo: Path, cache_dir: Path) -> int:
    db = cache_dir / "repomap.db"
    if not db.exists():
        print("no knowledge store yet - run `repomap analyze` first")
        return 0
    store = Store(db)
    rid = store.repo_id(str(repo))

    if args.cmd == "status":
        run = store.last_run(rid)
        print(f"store:  {db}")
        print("counts: " + ", ".join(f"{k}={v}" for k, v in store.counts(rid).items()))
        if run:
            print(f"last run: {run['files_total']} files, {run['files_parsed']} parsed / "
                  f"{run['files_cached']} cached, {run['duration_sec']}s")
        try:
            nf = store.conn.execute("SELECT COUNT(*) c FROM findings WHERE repo_id=?",
                                    (rid,)).fetchone()["c"]
            print(f"findings: {nf}")
        except Exception:
            pass
        try:
            sr = store.conn.execute(
                "SELECT indexers, symbols, resolved_calls, resolved_imports "
                "FROM scip_runs WHERE repo_id=? ORDER BY id DESC LIMIT 1",
                (rid,)).fetchone()
            if sr:
                print(f"scip: {sr['symbols']} symbols, {sr['resolved_calls']} calls, "
                      f"{sr['resolved_imports']} imports "
                      f"({', '.join(json.loads(sr['indexers'])) or 'none'})")
        except Exception:
            pass
        try:
            mrow = store.conn.execute(
                "SELECT kind, COUNT(*) n FROM memory_items WHERE repo_key=? "
                "GROUP BY kind", (str(repo),)).fetchall()
            if mrow:
                total = sum(r["n"] for r in mrow)
                em = store.conn.execute(
                    "SELECT value FROM memory_meta WHERE key='embedder'").fetchone()
                bits = ", ".join("{}={}".format(r["kind"], r["n"]) for r in mrow)
                print(f"memory: {total} items ({bits}) "
                      f"[{em['value'] if em else '?'}]")
        except Exception:
            pass
        store.close()
        return 0

    if args.cmd == "languages":
        for r in store.conn.execute(
            "SELECT language, COUNT(*) n, SUM(status='analyzed') ok, MAX(analyzer) analyzer "
            "FROM files WHERE repo_id=? GROUP BY language ORDER BY n DESC", (rid,)):
            print(f"{(r['language'] or '(unknown)'):14} {r['n']:>5} files  "
                  f"{r['ok'] or 0:>5} analyzed  {r['analyzer'] or '-'}")
        store.close()
        return 0

    if args.cmd == "symbols":
        q = "SELECT kind,qualified_name,language,file,line FROM symbols WHERE repo_id=?"
        pr: list = [rid]
        if args.kind:
            q += " AND kind=?"; pr.append(args.kind)
        if args.language:
            q += " AND language=?"; pr.append(args.language)
        for r in store.conn.execute(q + " ORDER BY file,line", pr):
            print(f"{r['kind']:11} {r['qualified_name']:48} {r['file']}:{r['line']}")
        store.close()
        return 0

    if args.cmd == "graph":
        print("graph LR")
        for e in store.conn.execute(
            "SELECT file,resolved_file FROM imports WHERE repo_id=? "
            "AND resolved_file IS NOT NULL", (rid,)):
            print(f'    "{e["file"]}" --> "{e["resolved_file"]}"')
        store.close()
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
