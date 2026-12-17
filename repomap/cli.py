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
import time
from pathlib import Path

from . import __version__
from .core import analyze_repo
from .gitsource import GitSourceError, resolve as resolve_repo_source
from .report_json import write_json
from .report_md import write_markdown
from .report_security import write_security_markdown
from .store import Store


def main(argv: list[str] | None = None) -> int:
    from .localenv import load as _load_local_env
    _load_local_env()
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
    s.add_argument("--no-external", action="store_true",
                   help="disable the external scanners (on by default for the complete scan). "
                        "Same as --external none.")
    s.add_argument("--external", nargs="?", const="all", default=None, metavar="ENGINES",
                   help="external scanners to fold in (deduplicated, engine-attributed). "
                        "ON BY DEFAULT (all of {semgrep,bandit,gitleaks,checkov}); pass a "
                        "comma list e.g. --external semgrep,bandit to narrow, or 'none' / "
                        "--no-external to disable. Each is skipped (not fatal) "
                        "if its binary isn't installed.")
    s.add_argument("--external-timeout", type=int, default=120, metavar="SEC",
                   help="per-engine subprocess timeout (default 120s)")
    s.add_argument("--semgrep-config", default=None, metavar="CONFIG",
                   help="Semgrep rules: 'registry' (default: registry packs for the repo's languages, "
                        "downloaded and cached in ~/.repomap/semgrep-cache), 'local' (the bundled pack, "
                        "no network) or a rule file/dir. Always run with --metrics=off")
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
    ag = s.add_argument_group("agentic SAST: scanner findings are triaged, investigated by a tool-using agent and adversarially "
                              "verified (docs/triage.md); --research selects the older autonomous engine (docs/agentic-sast.md)")
    ag.add_argument("--agentic", action="store_true",
                    help="run the finding-driven pipeline: Semgrep/Bandit/Gitleaks -> local pre-filter -> Clef confidence -> "
                         "hypothesis agent <-> verifier -> report. Needs the configured models; it never silently degrades")
    ag.add_argument("--research", action="store_true",
                    help="with --agentic: run the research engine (an agent explores the whole repository; supports --blind) "
                         "instead of the finding-driven pipeline. Its scores are never comparable to the pipeline's")
    ag.add_argument("--triage-config", type=Path, default=None, metavar="FILE",
                    help="models/thresholds YAML for the pipeline (default: ./repomap.triage.yaml, ~/.repomap/triage.yaml, "
                         "built-in defaults); environment variables override it")
    ag.add_argument("--run-id", default=None, help="name of this pipeline run (state is saved under .repomap/triage/<run-id>)")
    ag.add_argument("--max-investigations", type=int, default=None, metavar="N",
                    help="cost guard: investigate at most N findings (highest severity first); the rest are reported as "
                         "inconclusive with the reason, never dropped")
    ag.add_argument("--pr-scope", default="new", choices=["new", "slice"],
                    help="with --changed-since: 'new' (default) compares with a whole-repository scan of the merge base; 'slice' scans and "
                         "investigates only the code the change can affect (its impact slice), at the head and the merge base: no "
                         "whole-repository scan, for repositories whose backlog a scheduled full scan owns")
    ag.add_argument("--changed-since", default=None, metavar="REF|auto",
                    help="CI mode: review only findings in files changed since REF (a ref, or 'auto': the PR base, or the default branch for a "
                         "feature branch; the whole repository on the default branch). Cuts model cost to the size of the change")
    ag.add_argument("--fail-on", default=None, choices=["low", "medium", "high", "critical"],
                    help="exit 1 if a CONFIRMED or directly reported finding meets this severity (inconclusive and by-design findings never fail a build)")
    ag.add_argument("--only", default=None, metavar="SELECTORS",
                    help="investigate only findings matching these selectors (comma separated): family:<name>, rule:<text>, file:<text>, scanner:<name>, id:<id>. "
                         "Everything else is recorded as NOT_SELECTED and costs nothing")
    ag.add_argument("--rerun", default=None, metavar="SELECTORS",
                    help="on a resumed run: explicitly invalidate the model verdicts of the selected, already-decided findings (family:, rule:, file:, id:, "
                         "state:REFUTED, ...) and investigate them again with the current logic. The old verdicts are kept under 'superseded', never reused")
    ag.add_argument("--no-ai", action="store_true",
                    help="opt out of the default AI pipeline: run the deterministic native scan (taint + rules) plus external scanners, no "
                         "model and no API key needed. Same effect as --no-agentic.")
    ag.add_argument("--no-agentic", action="store_true",
                    help="alias of --no-ai: skip the AI pipeline and produce the deterministic report. AI is on by default now, so this is how "
                         "you ask for a fast, model-free scan.")
    ag.add_argument("--no-history", action="store_true",
                    help="agentic mode scans git history for committed secrets by default; skip it (faster, but a deleted credential is then invisible)")
    ag.add_argument("--profile", choices=("standard", "lean"), default=None,
                    help="cost profile. lean: findings that are their own evidence or a local code issue are assessed in small batches by ONE model call "
                         "without a tool loop (not adversarially verified, and the report says so); only what that cannot settle goes to the full pipeline, "
                         "and the run budget defaults to 110,000 tokens. Settings you give explicitly still win")
    ag.add_argument("--token-budget", type=int, default=None, metavar="N",
                    help="hard cap on hosted-model tokens (hypothesis + verifier) for this run (default 2,000,000; 0 = unlimited). "
                         "When it cannot cover another investigation the run stops starting new ones, saves state and reports "
                         "budget_exhausted; raise it and re-run with the same --run-id --retry-failed to continue")
    ag.add_argument("--time-limit", type=int, default=None, metavar="S",
                    help="wall-clock limit for the pipeline: after S seconds no new investigation starts; unfinished findings are reported unverified with the reason")
    ag.add_argument("--retry-failed", action="store_true",
                    help="when resuming a run: re-queue findings that ended INCONCLUSIVE because of an infrastructure failure "
                         "(no verdict obtained, an outage); genuine verdicts and cost-capped findings are left as they are")
    ag.add_argument("--no-resume", action="store_true", help="start the named run over instead of resuming its saved state")
    ag.add_argument("--scanners", default=None, metavar="LIST", help="pipeline scanners, comma list of semgrep,bandit,gitleaks; 'none' runs no scanner (AI discovery alone)")
    ag.add_argument("--ruleset", action="append", default=[], metavar="RULESET",
                    help="Semgrep rules (repeatable): 'registry' (default: p/default, p/secrets, p/security-audit and the packs for the "
                         "repo's languages, cached in ~/.repomap/semgrep-cache), 'local' (bundled pack, no network), a registry id such as "
                         "p/flask, or a rule file/dir. Semgrep always runs with --metrics=off")
    ag.add_argument("--max-usage", default=None, metavar="SHARE",
                    help="on a Claude subscription (provider claude-code): stop starting model calls once the 5-hour or 7-day usage window "
                         "reaches this share (0.8 or 80, the default; 0 or 100 = off). Resume with --run-id and --retry-failed after the reset "
                         "(env REPOMAP_MAX_USAGE)")
    ag.add_argument("--discovery", action="store_true",
                    help="AI discovery: the hypothesis model also audits the riskiest functions (entry points, agent tools, consumers, trust "
                         "boundaries, paths to SQL/process/file/network calls) against OWASP Top 10, OWASP LLM Top 10 and CWE Top 25, with no "
                         "scanner pointing at them; every cited claim goes to the verifier. With --changed-since: the changed functions and their callers")
    ag.add_argument("--discovery-max-units", type=int, default=None, metavar="N",
                    help="AI discovery audits at most N units, riskiest first (default 60); a resumed run continues where it stopped")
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
    ag.add_argument("--max-tool-calls", type=int, default=None, metavar="N", help="tool calls per investigator (a turn may batch up to 4)")
    ag.add_argument("--max-seconds", type=float, default=None, metavar="S", help="wall-clock seconds per investigator")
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
    ci.add_argument("--base", default="auto", metavar="GIT_REF",
                    help="diff base: a ref such as 'origin/main', or 'auto' (the default): in a GitHub Actions pull-request job the PR's base "
                         "branch, on a push to a feature branch the repository's default branch (so the run reviews what the branch changed), "
                         "and on the default branch, or where no base is fetched, the whole repository")
    ci.add_argument("--slice-max-files", type=int, default=200, metavar="N",
                    help="--scope slice: at most this many files in the impact slice (beyond it: reported as inconclusive)")
    ci.add_argument("--slice-max-depth", type=int, default=12, metavar="N",
                    help="--scope slice: follow callers and callees at most this many calls away from the change")
    ci.add_argument("--scope", default="new", choices=["new", "files", "slice"],
                    help="'new' (the default): also scan the merge base and report only findings this change introduced, "
                         "wherever they are, plus an FYI list of pre-existing ones in code it edits; annotations, --fail-on and "
                         "--post-comment use the new ones only. 'files': every finding in a changed file (the older behaviour). "
                         "'slice': like 'new', but only the code the change can affect is analysed, at the head and at the merge base "
                         "(callers up to entry points, callees down to sinks, what a changed decorator protects); for pull requests "
                         "on a repository with a scheduled full scan. "
                         "Without a diff base both scan the whole repository.")
    ci.add_argument("--sarif", type=Path, default=None, metavar="PATH",
                    help="also write the in-scope findings (with --scope new: the new ones) as SARIF 2.1.0 (for "
                         "github/codeql-action/upload-sarif). A run on the default branch has no diff base and writes every "
                         "finding, which is how code scanning keeps tracking the pre-existing ones")
    ci.add_argument("--fail-on", default=None, choices=["low", "medium", "high", "critical"],
                    help="exit non-zero if an in-scope finding (with --scope new: a new one) meets/exceeds this "
                         "severity. Omit to stay advisory (exit 0) regardless of findings — "
                         "the recommended default until the tool has proven itself on this repo.")
    ci.add_argument("--step-summary", type=Path, default=None,
                    help="write the Markdown summary here instead of $GITHUB_STEP_SUMMARY")
    ci.add_argument("--no-external", action="store_true",
                    help="disable the external scanners (on by default). Same as --external none.")
    ci.add_argument("--external", nargs="?", const="all", default=None, metavar="ENGINES",
                    help="external scanners to fold in; ON BY DEFAULT (all). Narrow with a comma "
                         "list, or disable with 'none' / --no-external.")
    ci.add_argument("--external-timeout", type=int, default=120, metavar="SEC")
    ci.add_argument("--semgrep-config", default=None, metavar="CONFIG", help="registry (default), local, or a rule file/dir")
    ci.add_argument("--post-comment", action="store_true",
                    help="also post the step summary as a PR comment via the GitHub API, updating the comment an earlier run left "
                         "instead of adding another. "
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

    pc = sub.add_parser("pr-check", help="advisory pull-request review: only the changed files, a hard token and time budget, comment text out, "
                                         "always exit 0 (docs/pr-check.md)")
    pc.add_argument("path", nargs="?", default=".", help="the checked-out repository (default: the current directory)")
    pc.add_argument("--base", default="auto", metavar="GIT_REF", help="diff base (default auto: the pull request's base branch)")
    pc.add_argument("--token-budget", type=int, default=150000, metavar="N",
                    help="hard cap on hosted-model tokens for the whole check (default 150,000); the check stops starting new work at the cap")
    pc.add_argument("--max-seconds", type=int, default=900, metavar="S", help="wall-clock limit after which no new investigation starts (default 900)")
    pc.add_argument("-o", "--output", default=".repomap-pr", metavar="DIR", help="where the reports and pr-comment.md are written")
    pc.add_argument("--comment-file", default=None, metavar="FILE", help="also write the comment text here (default <output>/pr-comment.md)")
    pc.add_argument("--run-id", default="pr-check")
    pc.add_argument("--scope", default="new", choices=["new", "slice"], dest="pr_scope",
                    help="'new': compare with a whole-repository scan of the merge base; 'slice': scan only the change's impact slice "
                         "(callers up to entry points, callees down to sinks), at the head and the merge base")
    pc.add_argument("--triage-config", type=Path, default=None, metavar="FILE")
    pc.add_argument("--scanners", default=None, metavar="LIST")
    pc.add_argument("--semgrep-config", default=None, metavar="CONFIG",
                    help="Semgrep rules: registry (default, cached in ~/.repomap/semgrep-cache), local (bundled pack), or a rule file/dir")
    pc.add_argument("--max-usage", default=None, metavar="SHARE",
                    help="on a Claude subscription: stop at this share of the 5-hour or 7-day usage window (default 0.8)")
    pc.add_argument("--discovery", action="store_true",
                    help="also let the model audit the changed functions and their callers directly (AI discovery), not only scanner findings")
    pc.add_argument("--dashboard-dir", default=None, metavar="DIR",
                    help="also record this review (stage, tokens, findings, report) in a dashboard registry on this machine (env REPOMAP_DASHBOARD_DIR)")
    pc.add_argument("--dashboard-url", default=None, metavar="URL",
                    help="also post this review's events to a running `repomap dashboard` (env REPOMAP_DASHBOARD_URL; the ingest token is read from "
                         "REPOMAP_DASHBOARD_TOKEN)")
    pc.add_argument("--pr-number", type=int, default=None, help="pull request number shown in the dashboard (taken from the GitHub event when there is one)")
    pc.add_argument("--pr-title", default="", help="pull request title shown in the dashboard")

    pf = sub.add_parser("preflight", help="check that each scanner (semgrep, bandit, gitleaks, checkov) actually runs here, on a probe file with a known finding; exit 1 if a required one does not")
    pf.add_argument("--scanners", default=",".join(("semgrep", "bandit", "gitleaks", "checkov")), help="comma list to check")
    pf.add_argument("--json", action="store_true", help="print the result as JSON")
    pf.add_argument("--timeout", type=int, default=90, help="seconds allowed per scanner")
    pf.add_argument("--semgrep-config", default=None, metavar="CONFIG",
                    help="also check the Semgrep rule packs this config needs: registry (default), local, or a rule file/dir")
    pf.add_argument("--path", default=None, metavar="REPO", help="pick the registry packs by this repository's languages (default: the base packs only)")
    pf.add_argument("--no-registry", action="store_true", help="skip the Semgrep registry check (no network)")
    pf.add_argument("--grammars", action="store_true", help="also load every tree-sitter grammar (downloading any missing one); exit 1 "
                    "if one cannot load. Run in CI setup so a scan never silently skips a language")

    db = sub.add_parser("dashboard", help="admin dashboard: every pull-request review from PR raised to result (docs/dashboard.md)")
    db.add_argument("--dir", default=".repomap-dashboard", metavar="DIR", help="registry directory the reviews are recorded in")
    db.add_argument("--host", default="127.0.0.1", help="address to bind (default 127.0.0.1; any other address requires both tokens)")
    db.add_argument("--port", type=int, default=8765)
    db.add_argument("--admin-token", default=None, help="token needed to view the dashboard (env REPOMAP_DASHBOARD_ADMIN_TOKEN); sign in at /login?token=")
    db.add_argument("--ingest-token", default=None, help="token a workflow must send to post events (env REPOMAP_DASHBOARD_INGEST_TOKEN)")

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

    ev = sub.add_parser("eval", help="measure detection coverage on labelled fixtures")
    esub = ev.add_subparsers(dest="eval_cmd", required=True)
    ec = esub.add_parser("coverage", help="recall of the detection layer over tests/fixtures/coverage (offline, deterministic)")
    ec.add_argument("--fixtures", type=Path, default=Path("tests/fixtures/coverage"))
    ec.add_argument("--no-external", action="store_true", help="native engine only (skip Semgrep/Bandit/Gitleaks/Checkov)")
    ec.add_argument("--only", default=None, help="comma list of case ids")
    ec.add_argument("--json", dest="json_out", type=Path, default=None)
    tr = sub.add_parser("triage", help="the finding-driven SAST pipeline: setup check, scanner run, and the Clef / tool-calling experiments")
    tsub = tr.add_subparsers(dest="triage_cmd", required=True)
    td = tsub.add_parser("doctor", help="which scanners, models and credentials are available, and what is missing")
    td.add_argument("--triage-config", type=Path, default=None)
    ts = tsub.add_parser("scan", help="run Semgrep/Bandit/Gitleaks and write the normalized findings (no AI)")
    ts.add_argument("path", type=Path)
    ts.add_argument("-o", "--output", type=Path, default=None)
    ts.add_argument("--scanners", default=None)
    ts.add_argument("--ruleset", action="append", default=[])
    ts.add_argument("--history", action="store_true", help="also scan git history for secrets (slower)")
    tc = tsub.add_parser("eval-clef", help="score a labelled corpus with Clef-flash: precision, recall, calibration; suggests, never sets, thresholds")
    tc.add_argument("--corpus", type=Path, required=True)
    tc.add_argument("--out", type=Path, default=None)
    tc.add_argument("--no-context", action="store_true", help="send only the scanner's own snippet (the first experiment's setup)")
    tc.add_argument("--triage-config", type=Path, default=None)
    tt = tsub.add_parser("eval-tools", help="measure whether a model can drive read_file/grep_repo/find_definition/find_callers")
    tt.add_argument("--corpus", type=Path, required=True)
    tt.add_argument("--candidate", required=True, metavar="PROVIDER:MODEL", help="e.g. ollama:qwen2.5:7b or openai:gpt-5.6-luna")
    tt.add_argument("--out", type=Path, default=None)

    bm = sub.add_parser("benchmark", help="evaluate the agentic SAST engine against the reviewed benchmark findings")
    bsub = bm.add_subparsers(dest="bench_cmd", required=True)
    bs = bsub.add_parser("sast", help="score the agentic SAST engine against a ground-truth file you supply, semantically")
    bs.add_argument("--truth", type=Path, required=True, metavar="FILE",
                    help='ground truth: {"findings": [{"benchmark": NAME, ...}], "checkouts": {NAME: GLOB}} (docs/evaluation.md)')
    bs.add_argument("--blind", action="store_true", help="evaluation mode: the agent gets only the repository")
    bs.add_argument("--repos", default=None, help="comma-separated benchmark names (default: every benchmark in --truth)")
    bs.add_argument("--path", action="append", default=[], metavar="NAME=DIR", help="checkout location override")
    bs.add_argument("--checkouts", type=Path, default=None, help="folder holding the checkouts (default ~/.repomap/repos)")
    bs.add_argument("--provider", choices=["ollama", "openai", "anthropic"], default=None)
    bs.add_argument("--model", default=None)
    bs.add_argument("--fast-model", default=None)
    bs.add_argument("--reasoning-model", default=None)
    bs.add_argument("--max-steps", type=int, default=60)
    bs.add_argument("--rounds", type=int, default=2)
    bs.add_argument("--max-tool-calls", type=int, default=None)
    bs.add_argument("--max-seconds", type=float, default=None)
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
    if args.cmd == "triage":
        return _cmd_triage_tools(args)
    if args.cmd == "eval":
        from . import coverage_eval as CE
        m = CE.run(args.fixtures, external=not args.no_external, only=set(args.only.split(",")) if args.only else None,
                   progress=lambda c: print(f"[coverage] {c}", file=sys.stderr))
        print(CE.format_report(m))
        if args.json_out:
            args.json_out.write_text(json.dumps(m, indent=1), encoding="utf-8")
        return 0

    if args.cmd == "preflight":
        from . import preflight as _pf
        langs = ()
        if args.path:
            from .external.semgrep_packs import repo_languages
            langs = tuple(sorted(repo_languages(Path(args.path))))
        res = _pf.run_preflight(tuple(x.strip() for x in args.scanners.split(",") if x.strip()), timeout=args.timeout,
                                semgrep_config=args.semgrep_config, languages=langs, registry=not args.no_registry)
        bad_grammars: dict = {}
        if args.grammars:
            from .analyzers.treesitter import check_grammars
            gram = check_grammars()
            bad_grammars = {k: v for k, v in gram.items() if v != "ok"}
        if args.json:
            import json as _json
            body = _json.loads(_pf.to_json(res))
            print(_json.dumps({"scanners": body, "grammars": gram} if args.grammars else body, indent=2))
        else:
            if res:
                print(_pf.format_report(res))
            if args.grammars:
                print(f"grammars: {len(gram) - len(bad_grammars)}/{len(gram)} load"
                      + "".join(f"\n  FAIL {k}: {v}" for k, v in sorted(bad_grammars.items())))
        return 1 if _pf.failing(res) or bad_grammars else 0
    if args.cmd == "dashboard":
        from .dashboard import serve as _serve_dashboard
        return _serve_dashboard(args.dir, host=args.host, port=args.port,
                                admin_token=args.admin_token or os.environ.get("REPOMAP_DASHBOARD_ADMIN_TOKEN"),
                                ingest_token=args.ingest_token or os.environ.get("REPOMAP_DASHBOARD_INGEST_TOKEN"))
    if args.cmd == "pr-check":
        from .pr_check import run as _pr_check
        return _pr_check(args, main)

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
    if args.cmd == "security":
        # Flipped default: the bare command is the *complete* scan — the AI
        # pipeline (which already runs the external scanners) by default.
        # --research picks the older autonomous engine; --no-ai / --no-agentic
        # opt out to the deterministic native report. When AI is on but no
        # model is configured, _cmd_triage degrades to the deterministic scan
        # with a warning rather than failing.
        if getattr(args, "research", False):
            return _cmd_agentic(args, repo, cache_dir)
        opt_out = getattr(args, "no_ai", False) or getattr(args, "no_agentic", False)
        # Default (no opt-out) -> AI pipeline. An explicit --agentic still reaches
        # the pipeline even with --no-ai (its scanner-only mode), preserving the
        # old `security --agentic --no-ai` behaviour.
        if getattr(args, "agentic", False) or not opt_out:
            return _cmd_triage(args, repo, cache_dir)
        return _cmd_scan(args, repo, cache_dir)
    if args.cmd == "analyze":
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


def _cmd_triage(args, repo: Path, cache_dir: Path) -> int:
    """`security --agentic`: the production, finding-driven pipeline."""
    from .triage.config import ConfigError, load_config
    from .triage.pipeline import Pipeline, build_clients
    from .triage.report import write_reports
    from .triage.schema import State
    say = (lambda m: None) if getattr(args, "quiet", False) else (lambda m: print(f"[triage] {m}", file=sys.stderr))
    for flag, why in (("blind", "--blind applies to --research (the pipeline always starts from scanner findings)"),
                      ("multi_repo", "--multi-repo applies to --research"), ("analysts", "--analysts applies to --research")):
        if getattr(args, flag, None):
            print(f"error: {why}", file=sys.stderr)
            return 2
    try:
        cfg = load_config(args.triage_config)
    except ConfigError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.scanners:
        # 'none': no scanner at all (AI discovery alone), e.g. to measure what discovery finds by itself
        cfg.scanners = () if args.scanners.strip().lower() == "none" else tuple(x.strip() for x in args.scanners.split(",") if x.strip())
        cfg.scanners_explicit = True
    if getattr(args, "osv", False) and "osv" not in cfg.scanners:
        cfg.scanners = (*cfg.scanners, "osv")                 # opt-in, as everywhere else: it is the one scanner that calls the network
    if args.ruleset or getattr(args, "semgrep_config", None):          # --semgrep-config means the same in the agentic pipeline
        cfg.semgrep_config = tuple(args.ruleset or [args.semgrep_config])
    if args.max_investigations is not None:
        cfg.thresholds.max_investigations = args.max_investigations
    if getattr(args, "discovery", False):
        cfg.discovery.enabled = True
    if getattr(args, "max_usage", None) is not None:
        os.environ["REPOMAP_MAX_USAGE"] = str(args.max_usage)            # read by the claude-code provider's usage guard
    if getattr(args, "discovery_max_units", None) is not None:
        cfg.discovery.max_units = max(0, args.discovery_max_units)
    if getattr(args, "history", False):
        cfg.history = True
    if getattr(args, "no_history", False):
        cfg.history = False
    if getattr(args, "profile", None):
        from .triage.config import apply_profile
        apply_profile(cfg, args.profile)
    if getattr(args, "token_budget", None) is not None:
        cfg.thresholds.max_run_tokens = args.token_budget or None
    if getattr(args, "time_limit", None):
        cfg.thresholds.max_run_seconds = args.time_limit
    th = cfg.thresholds
    if cfg.lean.enabled:
        say(f"profile: lean (batches of {cfg.lean.batch_size}, assessor: {cfg.lean.assessor} model)")
    say(f"hosted-token budget: {th.max_run_tokens if th.max_run_tokens else 'unlimited'}; per finding {th.max_tokens_per_finding} tokens / "
        f"{th.max_model_calls_per_finding} model calls; attack-surface hypotheses {'ON' if cfg.attack_surface.enabled else 'off'}")
    clients, notes = build_clients(cfg)
    for n in notes:
        say(n)
    investigate_ok = (clients.hypothesis.available or (clients.hypothesis_fallback and clients.hypothesis_fallback.available))
    no_ai = bool(getattr(args, "no_ai", False))
    if not no_ai and not (investigate_ok and clients.verifier.available):
        # AI is the default now, so a CI runner with no model key must not be a
        # hard failure: say so plainly and fall back to the deterministic scan
        # (which still runs the external scanners). Explicit --no-ai skips this.
        reason = "; ".join(n for n in notes if n.startswith(("hypothesis", "verifier"))) \
            or "no model provider or API key configured"
        print(f"warning: AI enabled but no usable model provider/key ({reason}). "
              "Running the deterministic scan with external scanners instead; "
              "configure the models (docs/triage.md) to get AI verification.", file=sys.stderr)
        return _cmd_scan(args, repo, cache_dir)
    from .triage.pipeline import preflight
    bad = [] if no_ai else preflight(clients)
    if bad:
        # A configured model that will not answer (usage cap, transient outage,
        # bad key) is the same situation for a CI run: degrade to the
        # deterministic scan with a warning rather than failing the build.
        print("warning: AI enabled but a hosted model did not answer a pre-run check "
              "(nothing was spent):\n  - " + "\n  - ".join(bad)
              + "\nRunning the deterministic scan with external scanners instead; "
                "resume with the same --run-id once the model is reachable.", file=sys.stderr)
        return _cmd_scan(args, repo, cache_dir)
    scope = None
    pr_base = None
    if getattr(args, "changed_since", None):
        from .ci import resolve_base
        from .core import changed_since
        base, why = resolve_base(repo, args.changed_since)
        say(f"base: {base or 'none (whole repository)'} - {why}")
        scope = changed_since(repo, base) if base else None
        if base:
            from . import prscope
            pr_base = prscope.merge_base(repo, base)
            if not pr_base:
                say(f"no merge base between {base} and HEAD: reviewing every finding in the changed files")
    out = (args.output or (repo / ".repomap")).resolve()
    out = out.parent if out.suffix else out
    run_repo, base_tree, pr_diff = repo, None, None
    if pr_base:
        from . import prscope as _ps
        pr_diff = _ps.read_diff(repo, pr_base, ignore=_ps.own_dirs(repo, out, cache_dir))
    if pr_base and getattr(args, "pr_scope", "new") == "slice":
        # impact slice: the pipeline scans and investigates only the code the change can affect, written to a small tree;
        # the merge base's version of the same files is the baseline (prslice.py). No whole-repository scan.
        from . import prscope, prslice
        from .core import analyze_repo as _ar
        index = _ar(repo, out / "slice-cache", security=False)
        pr_diff = prscope.read_diff(repo, pr_base, ignore=prscope.own_dirs(repo, out, cache_dir))
        sl = prslice.compute_slice(index, pr_diff)
        slice_root = out / "slice" / (args.run_id or "run")
        import shutil as _sh
        _sh.rmtree(slice_root, ignore_errors=True)
        run_repo, base_tree, _ = prslice.materialise(repo, sl.files, pr_diff, pr_base, slice_root)
        scope = set(sl.files)
        say(f"impact slice: {len(sl.files)} file(s), {sl.functions} function(s) reached from the change"
            + (" (capped)" if sl.capped else ""))
        notes.append(f"IMPACT SLICE: only {len(sl.files)} file(s) the change can affect were scanned and reviewed, at the head and at the "
                     f"merge base {pr_base[:12]}; the rest of the repository is left to the scheduled full scan")
        for g in sl.gaps:
            notes.append(f"INCONCLUSIVE: {g['kind']} at {g['where']}: {g['detail']}")
    pipe = Pipeline(cfg, clients, out / "triage", parallel=max(cfg.parallel, getattr(args, "parallel", 1) or 1), progress=say, use_models=not no_ai)
    try:
        res = pipe.run(run_repo, run_id=args.run_id, resume=not args.no_resume, retry_failed=args.retry_failed, scope_files=scope, pr_base=pr_base,
                       pr_base_tree=base_tree, pr_diff=pr_diff,
                       rerun=[x.strip() for x in args.rerun.split(",") if x.strip()] if getattr(args, "rerun", None) else None,
                       only=[x.strip() for x in args.only.split(",") if x.strip()] if getattr(args, "only", None) else None)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    meta = {"models": res.metrics.get("models", {}), "run_id": res.run_id, "repository": str(repo)}
    reports = write_reports(res.run_dir, res.verified, res.metrics, meta, notes=notes + res.notes)
    import json as _json
    (res.run_dir / "triage-metrics.json").write_text(_json.dumps(res.metrics, indent=1, default=str), encoding="utf-8")
    fin = res.metrics["final"]
    served = {k: v["models"] for k, v in res.metrics["cost"]["tokens"].items()}
    print(f"triage: {fin['confirmed_vulnerabilities']} confirmed, {fin['direct_reports']} direct, {fin['inconclusive']} inconclusive, "
          f"{fin['false_positives_refuted']} refuted, {fin['low_priority_logged']} low priority, {fin['dropped_by_prefilter']} dropped "
          f"(of {res.metrics['scanner']['raw']} scanner findings) -> {res.run_dir}")
    print(f"models actually used: {served}")
    from .triage.pipeline import format_usage
    print(format_usage(res.metrics))
    for n in res.notes:
        if n.startswith("BUDGET EXHAUSTED"):
            print("warning: " + n, file=sys.stderr)
    down = [k for k in res.notes if k.startswith("scanner ") and ("DID NOT RUN" in k or "treat its silence as unverified" in k)]
    if down:
        print("warning: some scanners did not run or reported nothing: " + "; ".join(down), file=sys.stderr)
    if getattr(args, "fail_on", None):
        order = ["info", "low", "medium", "high", "critical"]
        bar = order.index(args.fail_on)
        gate = [r for r in res.verified if r["status"] in ("CONFIRMED", "DIRECT_REPORT") and not r.get("by_design") and order.index(r["severity"]) >= bar]
        if gate:
            print(f"failing: {len(gate)} confirmed finding(s) at or above --fail-on {args.fail_on}", file=sys.stderr)
            return 1
    return 0


def _cmd_triage_tools(args) -> int:
    import json as _json
    from .triage import scanners as S
    from .triage.config import ConfigError, ModelSpec, load_config
    if args.triage_cmd == "doctor":
        from .sast.providers import OllamaProvider
        from .triage.pipeline import build_clients
        try:
            cfg = load_config(args.triage_config)
        except ConfigError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print("scanners:")
        for name, ok in S.available().items():
            print(f"  {name:<9} {'installed' if ok else 'NOT INSTALLED'}")
        have = [m.get("name") for m in OllamaProvider.installed_models()]
        print(f"ollama models installed: {have or 'none (is Ollama running?)'}")
        clients, notes = build_clients(cfg)
        print("stages:")
        rows = [("prefilter", cfg.prefilter.label, clients.prefilter.available), ("confidence", cfg.confidence.label, clients.clef is not None),
                ("hypothesis", cfg.hypothesis.label, clients.hypothesis.available),
                ("hypothesis fallback", cfg.hypothesis_fallback.label if cfg.hypothesis_fallback else "none",
                 bool(clients.hypothesis_fallback and clients.hypothesis_fallback.available)),
                ("verification", cfg.verification.label, clients.verifier.available)]
        for stage, label, ok in rows:
            print(f"  {stage:<20} {label:<40} {'ready' if ok else 'UNAVAILABLE'}")
        for n in notes:
            print(f"  - {n}")
        led = getattr(clients.clef, "ledger", None)
        if led is not None:
            st = led.status()
            print(f"cloudflare Neurons today (UTC): {st['neurons']:.1f} of {st['budget']:.0f} budgeted "
                  f"(free allowance {st['free_allowance']}/day, resets 00:00 UTC); {st['requests']} requests, {st['refused']} refused")
        th = cfg.thresholds
        print(f"thresholds: clef_low={th.clef_low} clef_high={th.clef_high}"
              + ("  (uncalibrated: every finding is investigated)" if th.clef_low is None or th.clef_high is None else ""))
        return 0
    if args.triage_cmd == "scan":
        cfg = load_config(None)
        which = tuple(x.strip() for x in args.scanners.split(",")) if args.scanners else cfg.scanners
        rep = S.run_scanners(args.path, which, semgrep_config=tuple(args.ruleset) or cfg.semgrep_config or None, history=args.history)
        out = (args.output or (args.path / ".repomap" / "triage-scan.json")).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_json.dumps({"report": rep.as_dict(), "findings": [f.as_dict() for f in rep.findings]}, indent=1), encoding="utf-8")
        print(f"scanners: {rep.raw_counts} -> {len(rep.findings)} findings ({rep.duplicates_removed} exact duplicates removed) -> {out}")
        for k, v in rep.errors.items():
            print(f"  {k}: {v}", file=sys.stderr)
        return 0 if rep.findings or not rep.errors else 1
    from .triage import evaluation as EV
    try:
        repo, items = EV.load_corpus(args.corpus)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: cannot read corpus: {e}", file=sys.stderr)
        return 2
    if args.triage_cmd == "eval-clef":
        from .triage import clef as K
        cfg = load_config(args.triage_config)
        try:
            backend = K.build_backend(cfg.confidence.provider, cfg.confidence.model)
        except K.ClefUnavailable as e:
            print(f"error: Clef-flash is not available: {e}", file=sys.stderr)
            return 2
        led = getattr(backend, "ledger", None)
        if led is not None:
            need = EV.estimate_clef_cost(items, backend, repo)
            st = led.status()
            print(f"estimated Cloudflare cost: about {need:.1f} Neurons for {len(items)} findings; "
                  f"{st['remaining']:.1f} remaining today of a {st['budget']:.0f} budget (free allowance {st['free_allowance']})")
            if need > st["remaining"]:
                print("error: the corpus would exceed today's Neuron budget. Run a smaller corpus, wait for 00:00 UTC, or raise "
                      "CLEF_DAILY_NEURON_BUDGET if you are on a paid plan.", file=sys.stderr)
                return 2
        r = EV.clef_experiment(items, backend, repo=repo, with_context=not args.no_context)
        print(EV.format_clef_report(r))
        if args.out:
            args.out.write_text(_json.dumps(r, indent=1), encoding="utf-8")
        return 0
    if args.triage_cmd == "eval-tools":
        from .sast.context import SecurityContext
        from .sast.tools import ToolBox
        from .triage.llm import StageClient
        from .core import analyze_repo
        provider, _, model = args.candidate.partition(":")
        client = StageClient(ModelSpec(provider, model))
        if not client.available:
            print(f"error: candidate model unavailable: {client.error}", file=sys.stderr)
            return 2
        import tempfile
        ctx = SecurityContext(repo, analyze_repo(repo, Path(tempfile.mkdtemp(prefix="repomap-evaltools-")), security=True))
        r = EV.toolcall_experiment(items, client, ctx, ToolBox(ctx))
        print(EV.format_toolcall_report(r))
        if args.out:
            args.out.write_text(_json.dumps(r, indent=1, default=str), encoding="utf-8")
        return 0
    return 2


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
                           budget=Budget(max_steps=args.max_steps, coverage_rounds=args.rounds,
                                         max_tool_calls=args.max_tool_calls, max_seconds=args.max_seconds),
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
    from .sast.benchmark import benchmark_names, load_truth, run_benchmark
    if not args.truth.is_file():
        print(f"error: no ground-truth file at {args.truth}", file=sys.stderr)
        return 2
    known = benchmark_names(load_truth(args.truth))
    built = _build_router(args)
    if built is None:
        return 2
    router, notes = built
    paths = {k: Path(v) for k, v in (x.split("=", 1) for x in args.path)}
    which = tuple(x.strip() for x in (args.repos or ",".join(known)).split(",") if x.strip())
    bad = [w for w in which if w not in known]
    if bad:
        print(f"error: unknown benchmark(s) {bad}; {args.truth} defines {', '.join(known) or 'none'}", file=sys.stderr)
        return 2
    runs, text = run_benchmark(router, truth_path=args.truth, which=which, blind=args.blind,
                               budget=Budget(max_steps=args.max_steps, coverage_rounds=args.rounds,
                                             max_tool_calls=args.max_tool_calls, max_seconds=args.max_seconds),
                               parallel=args.parallel, paths=paths, checkout_root=args.checkouts,
                               progress=lambda m: print(f"[benchmark] {m}", file=sys.stderr),
                               coverage=not args.no_coverage, checkpoint_dir=args.out)
    from .sast.benchmark import evaluate, format_comparison, load_findings
    from .sast.schema import CONFIRMED as _C
    blind_files = {k: Path(v) for k, v in (x.split("=", 1) for x in args.blind_findings)}
    truth = load_truth(args.truth)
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
    from .sast.benchmark import format_final
    from .sast.diagnose import format_diagnosis
    diagnoses = {r.name: format_diagnosis(r.diagnosis, r) for r in runs if r.diagnosis}
    finals = {r.name: format_final(r, router.describe()) for r in runs if not r.error}
    text += "\n" + "\n\n".join(diagnoses.values()) + ("\n\n" if diagnoses else "") + "\n\n".join(finals.values()) + "\n"
    print(text)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "benchmark.txt").write_text(text, encoding="utf-8")
        for r, c in zip([r for r in runs if not r.error], comparisons):
            (args.out / f"comparison-{r.name}.txt").write_text(c + "\n", encoding="utf-8")
        for r in runs:
            if r.diagnosis:
                (args.out / f"diagnosis-{r.name}.json").write_text(_json.dumps(r.diagnosis, indent=1), encoding="utf-8")
                (args.out / f"diagnosis-{r.name}.txt").write_text(diagnoses[r.name] + "\n", encoding="utf-8")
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
                               "diagnosis": r.diagnosis, "merge_decisions": r.result.merge_decisions,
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


def _resolve_external(args) -> str | None:
    """Which external scanners to run. Flipped default: on (`all`) for the
    `security` and `ci` commands, so the complete scan needs no flag. Disabled
    by `--no-external` or `--external none`; `analyze` stays off unless asked."""
    if getattr(args, "no_external", False):
        return None
    val = getattr(args, "external", None)
    if val is not None:
        return None if str(val).strip().lower() == "none" else val
    return "all" if getattr(args, "cmd", None) in ("security", "ci") else None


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
        external=_resolve_external(args),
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
        inv = model["security"].get("dependency_inventory") or {}
        if inv.get("packages"):
            print(f"  dependencies: {inv['packages']} packages ({inv['direct']} direct, {inv['transitive']} transitive); "
                  f"{inv['resolved_exactly']} at an exact version, {inv['unresolved']} unresolved"
                  + (f"; no lockfile for {', '.join(inv['manifests_without_lockfile'][:3])}" if inv.get("manifests_without_lockfile") else ""))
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

    from .ci import render_pr_summary, resolve_base, to_sarif
    base, base_note = resolve_base(repo, args.base)
    print(f"base: {base or 'none (whole repository)'} - {base_note}", file=sys.stderr)
    scan_opts = dict(
        extra_ignores=tuple(args.ignore),
        security=True,
        external=_resolve_external(args),
        external_timeout=args.external_timeout,
        semgrep_config=args.semgrep_config,
        jobs=args.jobs,
        max_file_kb=args.max_file_kb,
        include_vendored=args.include_vendored,
    )
    whole = base is None
    if not whole and args.scope == "slice":
        from . import prscope, prslice
        from .ci import render_pr_summary as _render
        mb = prscope.merge_base(repo, base)
        if not mb:
            print(f"slice: no merge base between {base} and HEAD; use --scope new or files", file=sys.stderr)
            return 2
        print(f"slice: analysing only the code this change can affect, at the head and at the merge base {mb[:12]}", file=sys.stderr)

        def _an(tree, security):
            return analyze_repo(tree, cache_dir, rebuild=False, progress=progress, **{**scan_opts, "security": security})

        res = prslice.run(repo, mb, _an, max_files=args.slice_max_files, max_depth=args.slice_max_depth,
                          ignore=prscope.own_dirs(repo, cache_dir),
                          forget=lambda tree: Store(cache_dir / "repomap.db").forget_repo(str(tree.resolve())))
        model = res["head_model"]
        security_model = model["security"]
        changed = res["diff"].changed_paths()
        model.setdefault("analysis", {})["changed_files"] = sorted(changed)
        tiers = res
        sl = res["slice"]
        scope_note = (f"impact slice: {sl['files']} file(s), {sl['functions']} function(s) analysed at head and merge base "
                      f"{mb[:12]}" + (", capped" if sl["capped"] else ""))
        changed_findings = tiers["new"] + tiers["worsened"]
        summary_md = _render(security_model, tiers, base, sorted(changed))
        summary_md += (chr(10) + f"_Impact slice: {sl['files']} file(s) and {sl['functions']} function(s) analysed; the rest of the repository "
                       "was not, and rules about the service or repository as a whole are left to the scheduled full scan._" + chr(10))
        model["ci"] = {"scope": "slice", "base": base, "merge_base": mb,
                       "new": [f["id"] for f in tiers["new"]],
                       "worsened": [{"id": f["id"], "reason": f["worsened_reason"]} for f in tiers["worsened"]],
                       "inconclusive": tiers["inconclusive"],
                       "touched": [{"id": f["id"], "reason": f["touch_reason"]} for f in tiers["touched"]],
                       "backlog": len(tiers["backlog"]),
                       "fixed": [{k: f.get(k) for k in ("rule_id", "file", "line", "title")} for f in tiers["fixed"]],
                       "superseded": [{k: f.get(k) for k in ("rule_id", "file", "line", "superseded_by")} for f in tiers.get("superseded", [])],
                       "slice": sl}
    else:
        model = analyze_repo(repo, cache_dir, rebuild=args.rebuild, since=base, progress=progress, **scan_opts)

        security_model = model["security"]
        changed = set(model["analysis"].get("changed_files") or [])
        whole = base is None
        reported = [f for f in security_model.get("findings", []) if f.get("status", "reported") == "reported"]

        tiers = None
        scope_note = "whole repository (no diff base)" if whole else "changed files"
        if not whole and args.scope == "new":
            from . import prscope
            mb = prscope.merge_base(repo, base)
            try:
                if not mb:
                    raise RuntimeError(f"no merge base between {base} and HEAD")
                print(f"baseline: scanning the merge base {mb[:12]} to tell new findings from pre-existing ones",
                      file=sys.stderr)
                t_base = time.time()
                base_model = prscope.scan_base(
                    repo, mb, lambda tree, _scratch: analyze_repo(tree, cache_dir, **scan_opts),
                    forget=lambda tree: Store(cache_dir / "repomap.db").forget_repo(str(tree.resolve())))
                base_seconds = time.time() - t_base
                tiers = prscope.classify(model, repo, base_model, prscope.read_diff(repo, mb, ignore=prscope.own_dirs(repo, cache_dir)))
                scope_note = f"introduced since the merge base {mb[:12]}"
            except Exception as e:  # noqa: BLE001 -- a failed baseline must never fail the job; fall back visibly
                print(f"baseline: {e}; falling back to --scope files (every finding in a changed file)", file=sys.stderr)
                scope_note = f"changed files (baseline unavailable: {e})"

        if tiers is not None:
            changed_findings = tiers["new"] + tiers["worsened"]
            summary_md = render_pr_summary(security_model, tiers, base, sorted(changed))
            model["ci"] = {"scope": "new", "base": base, "merge_base": mb,
                           "new": [f["id"] for f in tiers["new"]],
                           "worsened": [{"id": f["id"], "reason": f["worsened_reason"]} for f in tiers["worsened"]],
                           "inconclusive": tiers["inconclusive"],
                           "touched": [{"id": f["id"], "reason": f["touch_reason"]} for f in tiers["touched"]],
                           "backlog": len(tiers["backlog"]),
                           "fixed": [{k: f.get(k) for k in ("rule_id", "file", "line", "title")} for f in tiers["fixed"]],
                       "superseded": [{k: f.get(k) for k in ("rule_id", "file", "line", "superseded_by")} for f in tiers.get("superseded", [])],
                           "baseline": {"seconds": round(base_seconds, 1), "cache": base_model["analysis"].get("cache", {})}}
        else:
            changed_findings = reported if whole else filter_findings_to_changed(security_model, changed)
            summary_md = render_step_summary(security_model, changed_findings, base or "(whole repository)",
                                             sorted(changed))
            if not whole and args.scope == "new":                  # the baseline was asked for and failed: say so where reviewers read
                summary_md = (f"> **Baseline comparison unavailable** ({scope_note.split('baseline unavailable: ', 1)[-1].rstrip(')')}): "
                              "this lists every finding in the changed files, including ones that predate this pull request.\n\n" + summary_md)
            model["ci"] = {"scope": "files" if not whole else "whole-repository", "base": base, "note": scope_note}

    cache_dir.mkdir(parents=True, exist_ok=True)
    write_json(model, cache_dir / "ci.json")

    if args.sarif:
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(to_sarif(changed_findings), encoding="utf-8")
        print(f"wrote {args.sarif}")
    summary_path = args.step_summary or (Path(os.environ["GITHUB_STEP_SUMMARY"])
                                         if os.environ.get("GITHUB_STEP_SUMMARY") else None)
    if summary_path:
        write_step_summary(summary_md, summary_path)

    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in format_annotations(changed_findings):
            print(line)

    sv = " ".join(f"{k}:{v}" for k, v in security_model["summary"]["by_severity"].items()) \
        or "none"
    print(f"\n{repo.name}: {('whole repository' if whole else str(len(changed)) + ' file(s) changed since ' + str(base))} | "
          f"{security_model['summary']['findings_reported']} finding(s) total ({sv}) | "
          f"{len(changed_findings)} {'new or worsened' if tiers is not None else 'in scope'} ({scope_note})"
          + (f" | {len(tiers['inconclusive'])} inconclusive" if tiers is not None and tiers["inconclusive"] else ""))
    print(f"wrote {cache_dir / 'ci.json'}")

    if args.post_comment:
        _post_ci_comment(args, summary_md)

    if args.fail_on:
        threshold = _FAIL_SEV_ORDER.index(args.fail_on)
        if any(f["severity"] in _FAIL_SEV_ORDER
               and _FAIL_SEV_ORDER.index(f["severity"]) >= threshold
               for f in changed_findings):
            print(f"failing: {'a new or worsened' if tiers is not None else 'an in-scope'} finding meets --fail-on {args.fail_on}",
                  file=sys.stderr)
            return 1
    return 0


def _post_ci_comment(args, summary_md: str) -> None:
    """`--post-comment`'s whole job: resolve who/where to post to, post, and
    report the outcome -- never raises, never changes `ci`'s own exit code.
    A comment-posting failure is visible (stderr) but stays advisory, same
    as everything else `repomap ci` does by default."""
    from .github import pr_number_from_ref, upsert_pr_comment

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

    ok, msg = upsert_pr_comment(repo_slug, pr_number, summary_md, token)
    print(f"--post-comment: {msg if ok else 'failed — ' + msg}",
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
