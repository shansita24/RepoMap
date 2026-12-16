"""The finding-driven SAST pipeline, end to end.

    scanners -> normalized findings -> pre-filter (local) -> Clef confidence -> hypothesis agent <-> verifier -> verified JSON

Orchestration is deterministic and the AI decisions are evidence-based: every finding walks the same explicit lifecycle
(`State`), the order of stages is fixed here, and nothing becomes a finding without surviving the verifier. State is
persisted after every stage and after every hypothesis and verification round, so a crashed run resumes where it stopped.

The inconclusive loop: when the verifier cannot decide it must say what is missing; that question goes back to the
hypothesis agent, which gathers exactly that evidence, and the verifier looks again. At most `max_verification_rounds`
rounds; after that `inconclusive` is a reportable status, not an error.
"""
from __future__ import annotations

import json
import time
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..sast.context import SecurityContext
from ..sast.tools import ToolBox
from . import clef as K
from .config import TriageConfig
from .hypothesis import HypothesisStage
from .llm import StageClient
from .families import rule_family
from .precision import apply_precision, by_design_allowed, detect_repo_context, group_repeatable
from .prefilter import run_prefilter
from .scanners import SCANNERS, ScanReport, enrich_with_repomap, run_scanners
from .stack import detect_stack, plan_scanners
from .schema import ORIGIN_DISCOVERY, ORIGIN_SCANNER, ORIGIN_SURFACE, REPORTABLE, TERMINAL, Finding, FindingAnalysis, State
from .store import RunStore
from .surface import surface_findings
from .tiers import classify, tier_budget
from .tools import ToolCache, TriageTools
from .usage import (CallLog, FindingBudget, RunBudget, accounting_summary, add_cost, call_context, finding_model_calls, finding_tokens, total_tokens)
from .facts import facts_for
from .standards import confidence as report_confidence, remediation_for, standards as finding_standards
from .cache import VerdictCache
from .lean import BatchAssessor, Settlement, settle
from .verifier import VERIFICATION_LOGIC_VERSION, VerificationAgent

REMEDIATION = {
    "secret": "Revoke and rotate the credential, remove it from source control history, and load it from a secret store or the environment.",
}


@dataclass
class Clients:
    prefilter: StageClient | None = None
    clef: object | None = None                       # a ClefBackend, or None
    hypothesis: StageClient | None = None
    hypothesis_fallback: StageClient | None = None
    verifier: StageClient | None = None
    hypothesis_simple: StageClient | None = None        # optional cheaper hosted model for tier 0/1 findings


def build_clients(cfg: TriageConfig, env=None) -> tuple[Clients, list[str]]:
    """Exactly the configured models. A stage whose model cannot be built is left unavailable (and says why); nothing is
    substituted."""
    notes: list[str] = []
    c = Clients(prefilter=StageClient(cfg.prefilter, env=env), hypothesis=StageClient(cfg.hypothesis, env=env),
                hypothesis_fallback=StageClient(cfg.hypothesis_fallback, env=env) if cfg.hypothesis_fallback else None,
                verifier=StageClient(cfg.verification, env=env))
    if cfg.hypothesis_simple:
        c.hypothesis_simple = StageClient(cfg.hypothesis_simple, env=env)
    if c.hypothesis_fallback is not None and not c.hypothesis_fallback.available and c.hypothesis.available:
        c.hypothesis_fallback = None                     # the primary works; a fallback that cannot run is simply not used
    off = []
    for name in ("prefilter", "hypothesis", "hypothesis_fallback", "verifier", "hypothesis_simple"):
        cl = getattr(c, name)
        if cl is None or cl.available:
            continue
        if cl.spec.provider == "none":
            off.append(name)
        else:
            notes.append(f"{name} model {cl.spec.label} unavailable: {cl.error}")
    if cfg.confidence.provider == "none":
        off.append("confidence")
    else:
        try:
            c.clef = K.build_backend(cfg.confidence.provider, cfg.confidence.model, env)
        except K.ClefUnavailable as e:
            notes.append(f"confidence model {cfg.confidence.label} unavailable: {e}")
    if off:
        notes.append("turned off in the configuration: " + ", ".join(off))
    return c, notes


def preflight(clients: Clients) -> list[str]:
    """Problems that would make an expensive run pointless, found with one tiny call per hosted model (tens of tokens): a rejected key, an
    unknown model, an unreachable gateway. Without this a bad key is discovered per finding, after the local models have already spent
    minutes on every one. Returns human-readable problems; empty means the hosted stages answered."""
    problems = []
    for label, cl in (("hypothesis", clients.hypothesis), ("verifier", clients.verifier), ("hypothesis (simple)", clients.hypothesis_simple)):
        if cl is None or not cl.available or cl.local:
            continue
        r = cl.chat_json([{"role": "user", "content": 'Reply with exactly this JSON: {"ok": true}'}],
                         lambda d: None if "ok" in d else "missing ok", max_tokens=200, retries=0)
        if r.unavailable or (not r.ok and "provider error" in r.error):
            problems.append(f"{label} model {cl.spec.label}: {r.error[:200]}")
    return problems


@dataclass
class PipelineResult:
    run_id: str
    run_dir: Path
    findings: list[Finding] = field(default_factory=list)
    analyses: dict = field(default_factory=dict)
    verified: list = field(default_factory=list)          # the JSON the report layer renders: finding + analysis, reportable only
    metrics: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    resumed: bool = False


class Pipeline:
    def __init__(self, cfg: TriageConfig, clients: Clients, store_root: Path, *, parallel: int = 1,
                 progress: Callable[[str], None] | None = None, use_models: bool = True):
        self.use_models = use_models              # False (--no-ai): scanners and every deterministic stage only; no hypothesis, no verification
        self.cfg, self.clients, self.store_root = cfg, clients, Path(store_root)
        self.parallel = max(1, parallel)
        self.say = progress or (lambda _m: None)
        self._lock = threading.Lock()
        self.cache = ToolCache()                                  # repository answers shared by every investigation in the run
        self.budget = RunBudget(cfg.thresholds.max_run_tokens, cfg.thresholds.run_token_reserve)
        self.surface_budget = RunBudget(cfg.attack_surface.token_budget, cfg.thresholds.run_token_reserve)
        self._started = 0                                         # investigations begun in this process (for the cost estimate)
        self.calls = CallLog(None)                                # replaced by a file-backed log when a run starts
        self.vcache: VerdictCache | None = None
        self._touched: dict[str, set] = {}                        # finding id -> files an investigation opened (a cached verdict depends on them)
        self._t_run = time.time()
        self._repo: Path | None = None
        self._ctx: SecurityContext | None = None
        self._fingerprint = ""
        self._no_cache: set[str] = set()
        self.vstats = {"rounds": {}, "tool_calls": 0, "turns": 0, "invalid_tool_args": 0, "schema_failures": 0,
                       "tokens_in": 0, "tokens_out": 0, "verifier_unavailable": 0, "downgraded": 0, "attempt_retries": 0,
                       "budget_exhaustions": 0, "provider_retries": 0, "model_calls": 0, "cache_hits": 0, "duplicate_calls": 0,
                       "stopped_by_budget": 0}

    # -- the run ---------------------------------------------------------------------------------------------------
    def run(self, repo: Path, *, run_id: str | None = None, resume: bool = True, scan_report: ScanReport | None = None,
            runner=None, ctx: SecurityContext | None = None, retry_failed: bool = False,
            scope_files: set[str] | None = None, rerun: list[str] | None = None, only: list[str] | None = None,
            pr_base: str | None = None, pr_base_tree: Path | None = None, pr_diff=None) -> PipelineResult:
        """`pr_base`: with `scope_files`, the merge base of a pull-request run. Findings are then compared with a scan of it (`baseline.py`)
        and only new or worsened ones go on to the models; without it, or if that scan fails, the run keeps the changed-file scope."""
        repo = Path(repo).resolve()
        self._runner = runner
        self._pr_base_tree, self._pr_diff = pr_base_tree, pr_diff
        run_id = run_id or f"{repo.name}-{time.strftime('%Y%m%d-%H%M%S')}"
        store = RunStore(self.store_root, run_id)
        notes: list[str] = []
        resumed = False
        if store.exists and resume:
            ok, why = store.compatible(self.cfg)
            if not ok:
                raise RuntimeError(f"cannot resume run {run_id}: {why}. Start a new run id, or restore the original configuration.")
            findings, analyses = store.load()
            resumed = True
            if retry_failed:
                n = requeue_failed(findings, analyses, store)
                self.say(f"re-queued {n} finding(s) that failed for infrastructure reasons")
                if store.stage_done("discovery") and _discovery_failures(store.dir / "discovery.json"):
                    store.unmark_stage("discovery")              # AI discovery asks its failed units again
            self.say(f"resuming {run_id}: stages done {store.meta.get('stages_done')}, {len(findings)} findings")
        else:
            store.init(repo, self.cfg)
            findings, analyses = [], {}
        res = PipelineResult(run_id, store.dir, resumed=resumed, notes=notes)
        self._retry_failed = retry_failed
        self._t_run, self._repo = time.time(), repo
        self.calls = CallLog(store.dir / "usage_calls.jsonl")
        for cl in (self.clients.prefilter, self.clients.hypothesis, self.clients.hypothesis_fallback, self.clients.hypothesis_simple, self.clients.verifier):
            if cl is not None:
                cl.sink = self.calls.emit
                cl.gate = self.budget if not cl.local else None             # a hosted request reserves its tokens against the run budget before it is sent
        from .store import config_fingerprint
        self._fingerprint = config_fingerprint(self.cfg)
        if self.cfg.verdict_cache_enabled:
            self.vcache = VerdictCache(Path(self.cfg.cache.dir) if self.cfg.cache.dir else self.store_root / "_cache", True)
        if scope_files is not None and self.cfg.thresholds.max_pr_tokens:
            self.budget.limit = min(self.budget.limit, self.cfg.thresholds.max_pr_tokens) if self.budget.limit is not None else self.cfg.thresholds.max_pr_tokens
        if resumed:
            stale = [f for f in findings if f.state in MODEL_VERDICT_STATES and (analyses.get(f.id) and analyses[f.id].logic_version != VERIFICATION_LOGIC_VERSION)]
            if rerun:
                done = invalidate(findings, analyses, store, rerun, f"explicit --rerun ({', '.join(rerun)}); verification logic {VERIFICATION_LOGIC_VERSION}")
                self._no_cache |= set(done)                                          # an explicit re-run never takes its answer from the cache
                notes.append(f"RERUN: {len(done)} finding(s) invalidated and queued again; their earlier verdicts are kept under 'superseded', not reused: " + ", ".join(done[:6]))
                self.say(notes[-1])
            elif stale:
                notes.append(f"STALE VERDICTS: {len(stale)} finding(s) carry a model verdict from verification logic other than the current version "
                             f"({VERIFICATION_LOGIC_VERSION}). They are kept as they are and flagged; re-run chosen ones with --rerun (for example --rerun state:REFUTED).")
        elif rerun:
            notes.append("--rerun ignored: this is a new run, so there are no earlier verdicts to invalidate.")
        if self.cfg.hypothesis.label == self.cfg.verification.label:
            # The verifier is meant to be a different mind attacking the investigator's claim. The same model shares its blind spots and its
            # habits, so a confirmation is weaker evidence than one from an independent verifier: the deterministic checks still apply, the
            # report says so, and the fix is a configuration change (models.verification).
            notes.append(f"INDEPENDENCE LIMITATION: the same model ({self.cfg.hypothesis.label}) generated and verified every hypothesis, so the "
                         "verification is not independent. Treat confirmations as weaker evidence, or configure a different models.verification.")
        elif self.cfg.hypothesis.provider == self.cfg.verification.provider:
            notes.append(f"INDEPENDENCE (partial): hypothesis ({self.cfg.hypothesis.label}) and verification ({self.cfg.verification.label}) are different models "
                         "from the same provider: more independent than one model, less than two vendors. Treat confirmations accordingly.")

        # 1. scanners ---------------------------------------------------------------------------------------------
        # RepoMap's own analysis is built first: the pipeline needs it as context, and the native detectors read the same model.
        model = None if ctx is not None else self._analyze(repo, store)
        if not store.stage_done("scan"):
            t0 = time.time()
            if scan_report is None and model is None:
                model = self._analyze(repo, store)
            which = tuple(self.cfg.scanners)
            if scan_report is None:
                # Look first, then choose the tools: only the scanners that can find something in this stack are run, and every skip is recorded.
                stack = detect_stack(ctx or SecurityContext(repo, model))
                plan = plan_scanners(stack, which, explicit=self.cfg.scanners_explicit, auto=self.cfg.scanner_selection == "auto")
                store.update_meta(stack=stack.as_dict(), scanner_plan=plan.as_dict(), stack_notes=[stack.line(), plan.line()])
                self.say(stack.line())
                self.say(plan.line())
                which = plan.run
            rep = scan_report or run_scanners(repo, which, semgrep_config=self.cfg.semgrep_config or None,
                                              history=self.cfg.history, native_model=model, **({"runner": runner} if runner else {}))
            findings = list(rep.findings)
            store.update_meta(scanner_report=rep.as_dict())
            store.save_raw(rep.raw)
            store.save_findings(findings)
            store.mark_stage("scan", time.time() - t0)
            self.say(f"scanners: {len(findings)} findings (raw {sum(rep.raw_counts.values())}, errors {list(rep.errors) or 'none'})")
        notes.extend(store.meta.get("stack_notes") or [])
        scan_meta = store.meta.get("scanner_report", {})
        for name, why in (scan_meta.get("errors") or {}).items():
            notes.append(f"scanner {name} DID NOT RUN: {why}")
        for name, d in (scan_meta.get("diagnostics") or {}).items():
            if d.get("suspicious"):
                notes.append(f"scanner {name} ran, reported nothing and says it looked at no files: treat its silence as unverified")
            for n in d.get("notes") or []:
                notes.append(f"scanner {name}: {n}")
        _stamp_scanner_versions(findings, scan_meta.get("diagnostics") or {})     # G6: carry each scanner's version into the verdict-cache key
        ctx = ctx or SecurityContext(repo, model if model is not None else self._analyze(repo, store))
        enrich_with_repomap(findings, ctx)
        by_id = {f.id: f for f in findings}

        # what kind of project this is (an intentionally vulnerable lab reads differently from a product): decided from the repository itself
        ctx.repo_context = detect_repo_context(repo, ctx)
        if ctx.repo_context["kind"] != "normal":
            self.say("repository purpose: " + ctx.repo_context["kind"].replace("_", " ") + " (" + "; ".join(ctx.repo_context["signals"][:2]) + ")")
        store.update_meta(repo_context=ctx.repo_context)
        inv = (ctx.sec or {}).get("dependency_inventory")
        if inv:
            store.update_meta(dependency_inventory=inv)
            if inv["unresolved"]:
                notes.append(f"dependencies: {inv['unresolved']} of {inv['packages']} package(s) have no exact version (a range or none declared), so "
                             "they cannot be checked against vulnerability advisories; commit a lockfile to fix that")
            for c in inv.get("version_conflicts") or []:
                notes.append("dependencies: version conflict, " + c)
            if inv["manifests_without_lockfile"]:
                notes.append("dependencies: no lockfile found for " + ", ".join(inv["manifests_without_lockfile"][:5]))

        # 1a. attack-surface candidates (additive: the scanner findings above are untouched) ------------------------
        if self.cfg.attack_surface.enabled and not store.stage_done("surface"):
            t0 = time.time()
            cands, smet = surface_findings(ctx, self.cfg.attack_surface)
            have = {f.id for f in findings}
            findings = findings + [c for c in cands if c.id not in have]
            store.save_findings(findings)
            store.update_meta(surface_metrics=smet)
            store.mark_stage("surface", time.time() - t0)
            self.say(f"attack surface: {smet['selected']} candidate(s) nominated from {smet['surfaces_total']} surfaces")
        by_id = {f.id: f for f in findings}

        # 1b. pre-filter ------------------------------------------------------------------------------------------
        if not store.stage_done("prefilter"):
            t0 = time.time()
            if only:
                n_only = 0
                for f in findings:
                    if f.state != State.DROPPED.value and not any(match_selector(f, analyses.get(f.id), s) for s in only):
                        f.state, f.drop_reason = State.DROPPED.value, "NOT_SELECTED"
                        a = analyses.setdefault(f.id, FindingAnalysis(f.id))
                        a.prefilter = {"keep": False, "reason": "not selected by --only " + ", ".join(only), "decided_by": "deterministic", "classification": "not_selected"}
                        a.state = State.DROPPED.value
                        n_only += 1
                store.update_meta(only={"selectors": list(only), "left_out": n_only})
                self.say(f"--only {', '.join(only)}: {n_only} finding(s) left out")
            tiers = None
            if scope_files is not None and pr_base:
                try:
                    tiers = self._baseline(repo, pr_base, findings, ctx, store)
                except Exception as e:  # noqa: BLE001 - a failed baseline falls back to the changed-file scope, visibly
                    notes.append(f"PR BASELINE UNAVAILABLE: the merge base {pr_base[:12]} could not be scanned ({type(e).__name__}: {str(e)[:160]}); "
                                 "reviewed every finding in the changed files instead")
                    self.say(notes[-1])
            if tiers is not None:
                self._apply_baseline(tiers, findings, analyses, scope_files, pr_base, store, notes)
            elif scope_files is not None:
                # A branch or pull-request run reviews the files it changed. Findings elsewhere are recorded with their reason, not discarded
                # silently, and they cost no model call.
                n_scope = n_flow = 0
                for f in findings:
                    if f.file not in scope_files and f.state != State.DROPPED.value and (touched := flow_files(f) & scope_files):
                        f.metadata["scope_reason"] = "its source-to-sink path runs through changed file(s): " + ", ".join(sorted(touched)[:3])
                        n_flow += 1                     # the sink is in unchanged code, but a changed file feeds it: a vulnerability a change introduces
                        continue
                    if f.file not in scope_files and f.state != State.DROPPED.value:
                        f.state, f.drop_reason = State.DROPPED.value, "OUT_OF_SCOPE"
                        a = analyses.setdefault(f.id, FindingAnalysis(f.id))
                        a.prefilter = {"keep": False, "reason": "the file is not among the files this run was asked to review", "decided_by": "deterministic",
                                       "classification": "out_of_scope"}
                        a.state = State.DROPPED.value
                        n_scope += 1
                store.update_meta(scope={"files": len(scope_files), "findings_out_of_scope": n_scope,
                                         **({"kept_because_their_flow_crosses_a_changed_file": n_flow} if n_flow else {})})
                self.say(f"scope: {len(scope_files)} changed file(s); {n_scope} finding(s) elsewhere left out"
                         + (f"; {n_flow} kept because their source-to-sink path crosses a changed file" if n_flow else ""))
            with call_context("prefilter"):
                out = run_prefilter([f for f in findings if f.state != State.DROPPED.value], repo, self.clients.prefilter, thresholds=self.cfg.thresholds, progress=self.say,
                                    summary_filter=lambda f: classify(f, ctx)[0] >= self.cfg.thresholds.summary_min_tier)
            dropped_ids = {d.finding.id for d in out.dropped}
            analyses.update(out.analyses)
            for d in out.dropped:
                a = analyses.setdefault(d.finding.id, FindingAnalysis(d.finding.id))
                a.prefilter = {"keep": False, "reason": d.reason, "decided_by": d.by, "classification": d.classification,
                               "duplicate_of": d.duplicate_of}
                a.state = State.DROPPED.value
            for f in findings:
                if f.id in dropped_ids:
                    f.state = State.DROPPED.value
            kept = {f.id: f for f in out.kept}
            findings = [kept.get(f.id, f) for f in findings]
            pcounts = apply_precision(findings, analyses, repo, ctx)
            n_grouped = group_repeatable(findings, analyses)
            if n_grouped:
                pcounts["GROUPED"] = n_grouped
            if pcounts:
                self.say("removed before any model: " + ", ".join(f"{n} {k}" for k, n in pcounts.items()))
            self._attach_facts(findings, analyses, repo)
            n_hist = self._report_history_secrets(findings, analyses)
            if n_hist:
                self.say(f"credentials found in git history reported without any model (no tool can read git objects): {n_hist}")
            n_osv = self._report_known_advisories(findings, analyses)
            if n_osv:
                self.say(f"known-vulnerable dependencies reported without any model: {n_osv}")
            n_low = apply_low_value_policy(findings, analyses, self.cfg.thresholds)
            if n_low:
                self.say(f"low-value notices logged without investigation: {n_low}")
            store.save_findings(findings)
            for a in analyses.values():
                store.save_analysis(a)
            pst = self.clients.prefilter.stats if self.clients.prefilter is not None else None
            store.update_meta(precision_drops=pcounts, prefilter_metrics=out.metrics, clusters=out.clusters,
                              usage_prefilter={"calls": pst.calls, "tokens_in": pst.tokens_in, "tokens_out": pst.tokens_out} if pst else {})
            store.mark_stage("prefilter", time.time() - t0)
        for n in store.meta.get("pr_baseline_notes") or []:      # restored on a resumed run, which skips the stage that wrote them
            if n not in notes:
                notes.append(n)
        by_id = {f.id: f for f in findings}

        # 2. Clef confidence --------------------------------------------------------------------------------------
        if not store.stage_done("confidence"):
            t0 = time.time()
            live = [f for f in findings if f.state == State.PREFILTERED.value]
            cout = K.run_confidence(live, analyses, self.clients.clef, self.cfg.thresholds, log_path=store.decisions_log, progress=self.say,
                                    repo=repo)
            for f in live:
                if f.state == State.DIRECT_REPORT.value:
                    self._finalize_direct(f, analyses[f.id])
            store.save_findings(findings)
            for f in live:
                store.save_analysis(analyses[f.id])
            store.update_meta(confidence_metrics=cout.metrics)
            store.mark_stage("confidence", time.time() - t0)

        # 2b. AI discovery: the hypothesis model audits the riskiest functions with no scanner pointing at them ---------------
        if self.cfg.discovery.enabled and self.use_models and not store.stage_done("discovery"):
            t0 = time.time()
            findings = self._discover(repo, ctx, findings, analyses, store, scope_files, notes)
            if store.stage_done("investigation"):
                store.unmark_stage("investigation", "report")                 # a resumed discovery added findings: investigate them
        for n in store.meta.get("discovery_notes") or []:
            if n not in notes:
                notes.append(n)

        # 3 + 4. hypothesis <-> verification ---------------------------------------------------------------------
        if not store.stage_done("investigation"):
            t0 = time.time()
            th = self.cfg.thresholds
            self.budget.used = (sum(total_tokens(x) for x in analyses.values())            # a resumed run starts from what it already spent
                                + int((store.meta.get("discovery_metrics") or {}).get("tokens_total_in_run", 0)))
            self.surface_budget.used = sum(finding_tokens(analyses[f.id]) for f in findings if f.id in analyses and _surface_only(f))
            stage = HypothesisStage(self.clients.hypothesis, self.clients.hypothesis_fallback, th, self.clients.hypothesis_simple,
                                    run_budget=self.budget)
            verifier = VerificationAgent(self.clients.verifier, th) if self.clients.verifier else None
            todo = [f for f in findings if f.state in (State.HYPOTHESIS_PENDING.value, State.HYPOTHESIS_CREATED.value,
                                                       State.VERIFICATION_PENDING.value)]
            for f in todo:                                                  # complexity tier: deterministic, costs no tokens
                if analyses[f.id].tier < 0:
                    analyses[f.id].tier, analyses[f.id].tier_reason = classify(f, ctx)
            ranked = rank_for_cap(todo, analyses)                           # the best use of a limited budget comes first
            cap = th.max_investigations
            over: list[Finding] = []
            if cap is not None and len(todo) > cap:
                over = [f for f in ranked if f.state == State.HYPOTHESIS_PENDING.value][cap:]
                for f in over:                           # never silently dropped: reported as inconclusive with the reason
                    analyses[f.id].failure = f"not investigated: the investigation cap ({cap}) was reached; raise thresholds.max_investigations"
                    self._finish(f, analyses[f.id], State.INCONCLUSIVE, store, findings)
            surf_over = self._surface_caps([f for f in ranked if f not in over], analyses)
            for f in surf_over:
                self._finish(f, analyses[f.id], State.INCONCLUSIVE, store, findings)
            skip = {f.id for f in over} | {f.id for f in surf_over}
            todo = [f for f in ranked if f.id not in skip]
            if not self.use_models:
                # No hypothesis and no verification: every finding that reached this point stays a scanner LEAD, recorded as unverified with the
                # reason. Nothing is called confirmed or refuted. Running again with models and --retry-failed continues from here.
                for f in todo:
                    analyses[f.id].failure = ("no_model: this run used no hypothesis or verification model (--no-ai); the finding is a scanner lead "
                                              "that has not been investigated")
                    analyses[f.id].verification_status = "unverified_lead"
                    self._finish(f, analyses[f.id], State.INCONCLUSIVE, store, findings)
                notes.append(f"RUNNING WITHOUT MODELS (--no-ai): {len(todo)} finding(s) are scanner leads, not verified. Deterministic checks "
                             "(framework mismatch, guards, duplicates, no-consequence notices, scope) were applied.")
                todo = []
            self._ctx = ctx
            if self.vcache is not None and self.use_models and todo:
                todo = self._cache_pass(todo, analyses, ctx, store, findings, notes)
            if self.cfg.lean.enabled and self.use_models and todo:
                todo = self._lean_pass(todo, analyses, ctx, store, findings, notes)
            self.say(f"investigating {len(todo)} finding(s); hosted-token budget "
                     f"{self.budget.limit if self.budget.limit is not None else 'unlimited'} (used so far {self.budget.used})")

            def work(f: Finding) -> None:
                a = analyses[f.id]
                try:
                    if not a.hypothesis and f.state == State.HYPOTHESIS_PENDING.value and not self._admit(f, a, store, findings):
                        return
                    self._started += 1
                    before = finding_tokens(a)
                    try:
                        self._investigate(f, a, ctx, stage, verifier, store, findings)
                    finally:
                        if _surface_only(f):
                            self.surface_budget.add(finding_tokens(a) - before)
                except Exception as e:                       # one bad finding must not lose the rest of an expensive run
                    a.failure = f"internal error: {type(e).__name__}: {str(e)[:200]}"
                    self._finish(f, a, State.INCONCLUSIVE, store, findings)
            if self.parallel > 1 and len(todo) > 1:
                with ThreadPoolExecutor(max_workers=self.parallel) as ex:
                    list(ex.map(work, todo))
            else:
                for f in todo:
                    work(f)
            if th.per_location_verification and self.use_models:
                self._validate_locations(findings, analyses, ctx, verifier, store, notes)
            store.update_meta(hypothesis_metrics=stage.metrics, verification_metrics=self.vstats, run_budget=self.budget.as_dict(),
                              surface_budget=self.surface_budget.as_dict(), tool_cache=self.cache.as_dict())
            if self.budget.exhausted:
                notes.append(f"BUDGET EXHAUSTED: {self.budget.reason}. Findings not yet investigated are INCONCLUSIVE with that reason; raise "
                             "thresholds.max_run_tokens (or --token-budget) and re-run with the same --run-id and --retry-failed to continue.")
            store.mark_stage("investigation", time.time() - t0)

        # 5. verified JSON ---------------------------------------------------------------------------------------
        res.findings, res.analyses = findings, analyses
        res.verified = verified_json(findings, analyses)
        res.metrics = collect_metrics(store.meta, findings, analyses, self.clients)
        res.metrics["accounting"] = accounting_summary(self.calls.events, {f.id: f.state for f in findings})
        res.metrics["verdict_cache"] = ({**self.vcache.stats(), "reused_in_this_report": sum(1 for a in analyses.values() if a.cache_hit),
                                         "tokens_not_re_spent_in_this_report": sum(a.cache_saved_tokens for a in analyses.values() if a.cache_hit)}
                                        if self.vcache is not None else {"enabled": False})
        res.metrics["funnel"] = candidate_funnel(findings, analyses, store.meta)
        res.metrics["accounting"]["budget"] = self.budget.as_dict()
        res.metrics["accounting"]["unresolved"] = unresolved_reasons(findings, analyses)
        from . import run_summary as RS
        try:
            res.metrics["run_summary"] = RS.build(repo, getattr(ctx, "model", None), RS.load_events(store.dir / "usage_calls.jsonl") or self.calls.events,
                                                  store.meta, time.time() - self._t_run, scope_files)
        except Exception as e:  # noqa: BLE001 - a summary must never cost the run its report
            res.metrics["run_summary"] = {"error": f"{type(e).__name__}: {str(e)[:160]}"}
        from ..usage_guard import get_guard
        g = get_guard()
        if g.observations or g.stopped:
            res.metrics["usage_guard"] = g.as_dict()                          # the subscription windows seen during this run
            if g.stopped and g.stopped not in notes:
                notes.append("STOPPED AT THE USAGE SHARE: " + g.stopped)
        store.update_meta(final_metrics=res.metrics)
        store.mark_stage("report", 0.0)
        return res

    # -- helpers ---------------------------------------------------------------------------------------------------
    def _analyze(self, repo: Path, store: RunStore) -> dict:
        from ..core import analyze_repo
        return analyze_repo(repo, store.dir / "cache", security=True, history=self.cfg.history)

    def _baseline(self, repo: Path, pr_base: str, findings: list[Finding], ctx, store: RunStore) -> dict:
        """Scan the merge base with the same analysis and the same scanners as this run, and classify this run's scanner findings against it
        (`baseline.classify`). Deterministic: no model is called."""
        from ..core import analyze_repo
        from .baseline import classify as classify_against_base
        scan_meta = store.meta.get("scanner_report") or {}
        failed_head = set(scan_meta.get("errors") or {})
        # A scanner that failed on the head is not run on the base: it has no head findings to compare.
        which = tuple(n for n in ((store.meta.get("scanner_plan") or {}).get("run") or self.cfg.scanners) if n not in failed_head)
        cache = store.dir / "cache"
        # The base is scanned with exactly the rule files the head used (already downloaded or cached), never a fresh registry lookup.
        sg_configs = tuple(((scan_meta.get("diagnostics") or {}).get("semgrep") or {}).get("packs", {}).get("configs") or ()) \
            or (self.cfg.semgrep_config or None)
        failed_base: dict[str, str] = {}

        def scan_tree(tree: Path):
            model = analyze_repo(tree, cache, security=True, history=self.cfg.history)
            rep = run_scanners(tree, which, semgrep_config=sg_configs, history=self.cfg.history, native_model=model,
                               **({"runner": self._runner} if self._runner else {}))
            failed_base.update(rep.errors)
            if rep.errors and len(rep.errors) == len(which):
                raise RuntimeError("every scanner failed on the merge base: " + ", ".join(sorted(rep.errors)))
            return model, [f for f in rep.findings if f.scanner not in rep.errors]

        head = [f for f in findings if f.state != State.DROPPED.value and ORIGIN_SCANNER in f.origins and f.scanner not in failed_head]
        self.say(f"pr baseline: scanning the merge base {pr_base[:12]} with {', '.join(which) or 'no scanners'} to tell new findings from pre-existing ones")
        tiers = classify_against_base(repo, pr_base, head, ctx.model, scan_tree, cache_root=cache,
                                      base_tree=self._pr_base_tree, diff=self._pr_diff)
        # A scanner that failed on the base cannot tell its new findings from old ones. Its head findings are taken out of every tier and
        # left out of the review, so an old finding is never sent to the models as if this change introduced it.
        if failed_base:
            gone = {f.id for f in head if f.scanner in failed_base}
            for k in ("new", "worsened", "touched", "backlog"):
                if isinstance(tiers.get(k), list):
                    tiers[k] = [t for t in tiers[k] if t.get("id") not in gone]
            tiers["scanner_failed_on_base"] = {name: {"why": why, "ids": sorted(f.id for f in head if f.scanner == name)}
                                               for name, why in failed_base.items()}
        return tiers

    def _apply_baseline(self, tiers: dict, findings: list[Finding], analyses: dict, scope_files: set[str], pr_base: str, store: RunStore,
                        notes: list[str]) -> None:
        """New and worsened scanner findings go on to the models, tagged with why they are attributed to this change; pre-existing ones are
        recorded with their reason and cost no model call. Attack-surface candidates have no base counterpart to compare with, so they keep the
        changed-file rule. Where the analysis of the change was incomplete, the run says so (a note per gap), so no comment reads it as clean."""
        verdict: dict[str, tuple[str, str]] = {}
        unavailable = tiers.get("scanner_failed_on_base") or {}
        for name, info in unavailable.items():
            ids = set(info.get("ids") or ())
            for f in findings:
                if f.id in ids and f.state != State.DROPPED.value:
                    f.state, f.drop_reason = State.DROPPED.value, "SCANNER_FAILED_ON_BASE"
                    a = analyses.setdefault(f.id, FindingAnalysis(f.id))
                    a.prefilter = {"keep": False, "reason": f"{name} did not run on the merge base {pr_base[:12]}, so a new finding could not be told "
                                   "from a pre-existing one; left out rather than sent to the models", "decided_by": "deterministic",
                                   "classification": "scanner_failed_on_base"}
                    a.state = State.DROPPED.value
            notes.append(f"scanner {name} DID NOT RUN: it failed on the merge base {pr_base[:12]} ({str(info.get('why') or '')[:120]}), so its "
                         f"{len(ids)} finding(s) on this change were left out: new ones could not be told from pre-existing ones")
            self.say(notes[-1])
        for f in tiers["new"]:
            verdict[f["id"]] = ("new", f"not present at the merge base {pr_base[:12]}")
        for f in tiers["worsened"]:
            verdict[f["id"]] = ("worsened", f["worsened_reason"])
        for f in tiers["touched"]:
            verdict[f["id"]] = ("pre_existing_touched", f["touch_reason"])
        for f in tiers["backlog"]:
            verdict[f["id"]] = ("pre_existing", "this change does not touch it")
        counts = {"new": 0, "worsened": 0, "pre_existing_touched": 0, "pre_existing": 0, "surface_out_of_scope": 0}
        for f in findings:
            if f.state == State.DROPPED.value:
                continue
            if f.id not in verdict:
                if ORIGIN_SCANNER not in f.origins and f.file not in scope_files:
                    f.state, f.drop_reason = State.DROPPED.value, "OUT_OF_SCOPE"
                    a = analyses.setdefault(f.id, FindingAnalysis(f.id))
                    a.prefilter = {"keep": False, "reason": "an attack-surface candidate outside the files this pull request changed",
                                   "decided_by": "deterministic", "classification": "out_of_scope"}
                    a.state = State.DROPPED.value
                    counts["surface_out_of_scope"] += 1
                continue
            tier, why = verdict[f.id]
            counts[tier] += 1
            if tier in ("new", "worsened"):
                f.metadata["pr_tier"], f.metadata["pr_reason"] = tier, why
                continue
            f.state, f.drop_reason = State.DROPPED.value, "PRE_EXISTING"
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            a.prefilter = {"keep": False, "reason": f"present at the merge base {pr_base[:12]} and not made worse: {why}", "decided_by": "deterministic",
                           "classification": tier}
            a.state = State.DROPPED.value
        gaps = tiers.get("inconclusive") or []
        have = {f.id for f in findings}
        removed = [w for w in tiers["worsened"] if w.get("rule_id") == "security-control-removed" and w["id"] not in have]
        counts["controls_removed"] = len(removed)
        # The counts above are scanner DETECTIONS (one issue found by three scanners counts three times). The report needs unique issues, so
        # pre-existing ones are also counted per logical issue (same rule family, file and line), and the lists the comment shows are kept.
        issue_key = pr_issue_key

        def unique(items: list[dict]) -> list[dict]:
            # one row per issue, in first-seen order; of two tools' copies the native finding (its title names the defect) is shown,
            # else the more descriptive title
            best: dict = {}
            for d in items:
                k = issue_key(d)
                rank = ("repomap" in str(d.get("id", "")).lower() or str(d.get("id", "")).startswith("native:"), len(str(d.get("title") or "")))
                if k not in best or rank > best[k][0]:
                    best[k] = (rank, d)
            return [d for _, d in best.values()]

        touched_u, backlog_u = unique(tiers.get("touched") or []), unique(tiers.get("backlog") or [])
        store.update_meta(pr_baseline={
            "merge_base": pr_base, **counts, "fixed": len(tiers.get("fixed") or []),
            "inconclusive": gaps, "base_seconds": round(tiers.get("base_seconds") or 0, 1),
            "unique": {"pre_existing_touched": len(touched_u), "pre_existing": len(backlog_u)},
            "touched_list": [{"title": d.get("title"), "rule": str(d.get("rule_id")).split("|")[0], "file": d.get("file"), "line": d.get("line"),
                              "severity": d.get("severity"), "reason": d.get("touch_reason")} for d in touched_u[:50]],
            "fixed_list": [{"title": d.get("title"), "rule": str(d.get("rule_id")).split("|")[0], "file": d.get("file"), "line": d.get("line")}
                           for d in unique(tiers.get("fixed") or [])[:50]],
            "superseded_list": [{"title": d.get("title"), "rule": str(d.get("rule_id")).split("|")[0], "file": d.get("file"), "line": d.get("line"),
                                 "by": str(d.get("superseded_by")).split("|")[0]} for d in (tiers.get("superseded") or [])[:50]],
            "removed_controls": [{"endpoint": r.get("endpoint"), "file": r.get("file"), "line": r.get("line"), "title": r.get("title"),
                                  "severity": r.get("severity"), "cwe": r.get("cwe"), "owasp": r.get("owasp"), "evidence": r.get("evidence") or [],
                                  "reason": r.get("worsened_reason"), "impact": r.get("impact"), "remediation": r.get("remediation")}
                                 for r in removed]})
        mine: list[str] = []
        mine.append(f"PR BASELINE: compared with the merge base {pr_base[:12]}: {counts['new']} new, {counts['worsened']} worsened; "
                     f"{counts['pre_existing_touched'] + counts['pre_existing']} pre-existing left out before any model call "
                     f"({counts['pre_existing_touched']} in code this change edits); {len(tiers.get('fixed') or [])} fixed by this change")
        for r in removed[:20]:                  # a fact comparison, not a scanner finding: no model is asked, it is reported as it is
            mine.append(f"CONTROL REMOVED: {r['file']}:{r['line']}: {r['worsened_reason']}")
        for g in gaps[:20]:
            mine.append(f"INCONCLUSIVE: {g['kind']} at {g['where']}: {g['detail']}")
        if len(gaps) > 20:
            mine.append(f"INCONCLUSIVE: {len(gaps) - 20} more place(s) where this change was not fully analysed (see the run metadata)")
        store.update_meta(pr_baseline_notes=mine)
        notes.extend(mine)
        if gaps:
            self.say(f"pr baseline: {len(gaps)} place(s) where this change was not fully analysed")
        self.say(f"pr baseline: {counts['new']} new, {counts['worsened']} worsened, "
                 f"{counts['pre_existing_touched'] + counts['pre_existing']} pre-existing left out")

    def _attach_facts(self, findings: list[Finding], analyses: dict, repo: Path) -> None:
        """Deterministic checks read from the repository (facts.py): exposed debug console, bind-all listener, remote script run at build, credential in
        git history. They are objective evidence the agents are shown and a refutation must answer. They confirm nothing by themselves."""
        for f in findings:
            if f.state != State.PREFILTERED.value or ORIGIN_SCANNER not in f.origins:
                continue
            got = facts_for(f, repo)
            if got:
                analyses.setdefault(f.id, FindingAnalysis(f.id)).facts = [x.as_dict() for x in got]

    def _report_history_secrets(self, findings: list[Finding], analyses: dict) -> int:
        """A credential in a past commit is a fact about git history. The agents' tools read the working tree, so they cannot see the commit (one refuted
        exactly this finding because "the file does not exist"). Git itself was asked (`git log --diff-filter`, `git cat-file`, see facts.py):

          * git confirms the path was committed  -> reported directly, with the commits, and the statement that liveness was NOT assessed;
          * git cannot find the path             -> NEEDS_REVIEW: the scanner's claim is not confirmed, and it is not dismissed either.

        A value that looks like a placeholder is left to the models, which are told they cannot see history."""
        n = 0
        for f in findings:
            hist = f.metadata.get("history") or f.rule_id.endswith("secret-in-history")
            if not hist or f.category != "secret" or f.state != State.PREFILTERED.value or ORIGIN_SCANNER not in f.origins:
                continue
            if (f.metadata.get("secret_shape") or {}).get("placeholder_like"):
                continue
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            fact = next((x for x in a.facts if x.get("kind") == "history-secret"), None)
            if fact is None:
                continue
            if not fact["established"]:
                a.needs_review_reason = a.verifier_reasoning = ("The scanner reports a credential in git history, but git could not confirm that this path was ever committed. "
                                                                "It is not dismissed: a person should check the scanner's claim.")
                a.verification_status = "needs_review"
                f.state = a.state = State.NEEDS_REVIEW.value
                n += 1
                continue
            a.reasoning = a.verifier_reasoning = ("Git itself confirms this: " + fact["summary"] + ". " + "; ".join(e["reason"] for e in fact["evidence"][:3]) + ". "
                                                  "Deterministic finding, no model used (no investigation tool can read past commits). "
                                                  "Whether the credential is still live has NOT been assessed.")
            a.verification_status, a.direct_report = "direct_report", True
            a.remediation = ("Treat the credential as disclosed: rotate or revoke it first (removing it from history does not un-disclose it), audit its use since the "
                             "commit date, then decide whether to rewrite history.")
            f.state = a.state = State.DIRECT_REPORT.value
            n += 1
        return n

    def _report_known_advisories(self, findings: list[Finding], analyses: dict) -> int:
        """A package at an exact version that osv.dev lists as vulnerable is a database fact, not a hypothesis: it is reported directly, with no
        model call. Reachability of the vulnerable code is NOT assessed, and the finding says so."""
        n = 0
        for f in findings:
            if f.scanner != "osv" or f.state != State.PREFILTERED.value:
                continue
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            a.reasoning = a.verifier_reasoning = ("Known advisory matched by osv.dev at an exact version (deterministic; no model used). "
                                                  "Whether the vulnerable code is reachable from this project has not been assessed.")
            a.verification_status, a.direct_report = "direct_report", True
            a.remediation = f.metadata.get("remediation") or "Upgrade to a version outside the affected range(s)."
            f.state = a.state = State.DIRECT_REPORT.value
            n += 1
        return n

    def _finalize_direct(self, f: Finding, a: FindingAnalysis) -> None:
        a.verification_status = "direct_report"
        a.verifier_reasoning = ("Reported without investigation: " + a.reasoning + " The secret's shape passed a deterministic "
                                "sanity check; no value was sent to any model.")
        a.remediation = REMEDIATION.get(f.category, "")
        f.state = a.state = State.DIRECT_REPORT.value

    def _finish(self, f: Finding, a: FindingAnalysis, state: State, store: RunStore, findings: list[Finding]) -> None:
        if state == State.INCONCLUSIVE and a.failure:
            state = State.UNVERIFIED                  # no verdict was obtained (no model, an outage, a quota, a budget, a cap): not investigated, not clean
        if state in (State.INCONCLUSIVE, State.UNVERIFIED, State.NEEDS_REVIEW):
            a.inconclusive_reason = inconclusive_reason(a, state)
        f.state = a.state = state.value
        if self.vcache is not None and self._repo is not None and finding_tokens(a) and f.id not in self._no_cache:
            self.vcache.store(f, a, state.value, self._repo, self.cfg, self._fingerprint, getattr(self._ctx, "repo_context", None), self._touched.get(f.id, set()),
                              finding_tokens(a))
        with self._lock:
            store.save_analysis(a)
            store.save_findings(findings)
            store.update_meta(run_budget=self.budget.as_dict())

    def _expected_cost(self) -> int | None:
        """What one more investigation is likely to cost, from what the ones already run in this process cost. None until there is data."""
        if self._started < 3:
            return None
        return int(self.budget.used / self._started)

    def _admit(self, f: Finding, a: FindingAnalysis, store: RunStore, findings: list[Finding]) -> bool:
        """May a NEW investigation begin? The run budget and, for attack-surface nominations, their own budget decide. A refusal is recorded on
        the finding (never silently dropped) and the run goes on to the next one."""
        for name, cl in (("hypothesis", self.clients.hypothesis), ("verification", self.clients.verifier)):
            if cl is not None and getattr(cl, "exhausted", ""):
                a.failure = f"budget_exhausted: the {name} model has no quota left ({cl.exhausted[:160]}); no new investigation is started so the other stage's quota is not spent on work that cannot finish"
                self._finish(f, a, State.INCONCLUSIVE, store, findings)
                return False
        over = self._time_over()
        if over:
            a.failure = f"budget_exhausted: {over}"
            self._finish(f, a, State.INCONCLUSIVE, store, findings)
            return False
        ok, why = self.budget.can_start(self._expected_cost())
        if ok and _surface_only(f):
            ok, why = self.surface_budget.can_start(None)
            why = ("attack-surface " + why) if not ok else ""
        if ok:
            return True
        a.failure = f"budget_exhausted: {why}"
        self._finish(f, a, State.INCONCLUSIVE, store, findings)
        return False

    def _time_over(self) -> str:
        """Why no NEW investigation may start on time grounds, or ''."""
        limit = self.cfg.thresholds.max_run_seconds
        if limit and time.time() - self._t_run >= limit:
            return f"the run's wall-clock budget ({limit} s) is spent; unfinished findings are reported unverified, not dropped"
        return ""

    def _cache_pass(self, todo: list[Finding], analyses: dict, ctx: SecurityContext, store: RunStore, findings: list[Finding], notes: list[str]) -> list[Finding]:
        """Reuse a finished verdict whose every basis is unchanged (see cache.py). What is not found goes on to be investigated."""
        rest, n, saved = [], 0, 0
        for f in todo:
            a = analyses[f.id]
            if f.id in self._no_cache or f.state != State.HYPOTHESIS_PENDING.value or a.hypothesis or a.cost or _surface_only(f):
                rest.append(f)
                continue
            rec = self.vcache.lookup(f, a, self._repo, self.cfg, self._fingerprint, getattr(ctx, "repo_context", None))
            if rec is None:
                rest.append(f)
                continue
            state = State(self.vcache.apply(a, rec))
            self._finish(f, a, state, store, findings)
            n, saved = n + 1, saved + a.cache_saved_tokens
        if n:
            notes.append(f"VERDICT CACHE: {n} finding(s) took their verdict from an earlier run on identical code, models, prompts and rules (about {saved:,} tokens not re-spent); "
                         "each is marked as reused in the report.")
            self.say(notes[-1])
        return rest

    def _surface_caps(self, ranked: list[Finding], analyses: dict) -> list[Finding]:
        """Attack-surface nominations that exceed the hypothesis caps (total, per category). Scanner findings are never touched here."""
        sc = self.cfg.attack_surface
        over, kept, per_cat = [], 0, {}
        for f in ranked:
            if not _surface_only(f) or f.state != State.HYPOTHESIS_PENDING.value:
                continue
            cat = (f.metadata.get("surface") or {}).get("category") or f.category
            if kept >= sc.max_hypotheses or per_cat.get(cat, 0) >= sc.max_per_category:
                analyses[f.id].failure = (f"not investigated: attack-surface cap reached ({sc.max_hypotheses} hypotheses, {sc.max_per_category} per "
                                          "category); raise attack_surface.max_hypotheses / max_per_category")
                over.append(f)
                continue
            kept += 1
            per_cat[cat] = per_cat.get(cat, 0) + 1
        return over

    def _persist(self, f: Finding, a: FindingAnalysis, store: RunStore, findings: list[Finding]) -> None:
        with self._lock:
            store.save_analysis(a)
            store.save_findings(findings)

    def _meter(self, client, tokens: int) -> None:
        """Book tokens against the run budget unless the client already did (a gated client settles the provider's own count at every call)."""
        if client is None or getattr(client, "gate", None) is not self.budget:
            self.budget.add(tokens)

    def _record_verifier_cost(self, a: FindingAnalysis, v) -> None:
        add_cost(a, "verifier", model_calls=v.model_calls, tool_calls=v.tool_calls, cache_hits=v.cache_hits, duplicate_calls=v.duplicate_calls,
                 tokens_in=v.tokens_in, tokens_out=v.tokens_out, retries=v.provider_retries + max(v.model_calls - v.turns, 0), omitted_chars=v.omitted_chars)
        self._meter(self.clients.verifier, v.tokens_in + v.tokens_out)
        with self._lock:
            self.vstats["model_calls"] += v.model_calls
            self.vstats["cache_hits"] += v.cache_hits
            self.vstats["duplicate_calls"] += v.duplicate_calls

    def _over_budget(self, f: Finding, a: FindingAnalysis, store: RunStore, findings: list[Finding], why: str) -> None:
        a.failure = f"budget_exhausted: {why}"
        with self._lock:
            self.vstats["stopped_by_budget"] += 1
        self._finish(f, a, State.INCONCLUSIVE, store, findings)

    def _validate_locations(self, findings: list[Finding], analyses: dict, ctx: SecurityContext,
                            verifier: VerificationAgent | None, store: RunStore, notes: list[str]) -> None:
        """Gap G1: for every grouped representative that reached a report, record each affected location's own evidence and
        verification status. A structurally identical sibling inherits the representative's verdict; a materially different one
        gets at most `max_location_model_calls` bounded verifier calls, within the run budget. Default-off (gated by the caller)."""
        from .per_location import affected_locations, location_status_counts
        th = self.cfg.thresholds
        by_id = {f.id: f for f in findings}
        reps = [f for f in findings if f.metadata.get("group_size", 1) > 1 and State(f.state) in REPORTABLE and f.id in analyses]
        if not reps:
            return
        groups = extra = ident = diff = unver = 0

        def build_check(rep: Finding, a: FindingAnalysis):
            def model_check(sib: Finding) -> dict | None:
                ok, _why = self.budget.can_start(self._expected_cost())
                if not ok or verifier is None or not verifier.client.available:
                    return None
                sa = FindingAnalysis(sib.id, hypothesis=dict(a.hypothesis or {}), evidence=list(a.evidence or []),
                                     reasoning=a.reasoning, tier=a.tier)
                tools = TriageTools(ctx, ToolBox(ctx), shared=self.cache, max_read_lines=th.max_read_lines,
                                    max_result_chars=th.max_tool_result_chars)
                vtools = tier_budget(a.tier, th)[1] if a.tier >= 0 else 2
                with call_context("verifier", rep.id, location=sib.normalized_location):
                    v = verifier.verify(sib, sa, ctx, tools, round_no=1, tool_budget=vtools,
                                        max_tokens=max(th.run_token_reserve, 1), max_model_calls=1)
                add_cost(a, "verifier", model_calls=v.model_calls, tool_calls=v.tool_calls, tokens_in=v.tokens_in, tokens_out=v.tokens_out)
                self._meter(self.clients.verifier, v.tokens_in + v.tokens_out)
                with self._lock:
                    self.vstats["model_calls"] += v.model_calls
                if not v.ok:
                    return None
                ev = [{"file": e.get("file"), "start_line": e.get("start_line"), "end_line": e.get("end_line"),
                       "quote": e.get("quote"), "reason": e.get("reason")} for e in (v.evidence or [])[:3] if isinstance(e, dict)]
                return {"status": v.status, "reason": v.reasoning, "evidence": ev}
            return model_check

        for rep in reps:
            a = analyses[rep.id]
            cap = max(0, int(th.max_location_model_calls)) if verifier is not None else 0
            a.affected_locations = affected_locations(rep, a, self._repo, by_id,
                                                      model_check=build_check(rep, a) if cap else None, max_model_checks=cap)
            counts = location_status_counts(a.affected_locations)
            groups += 1
            extra += counts.get("verified_individually", 0)
            ident += counts.get("validated_by_pattern", 0)
            diff += counts.get("verified_individually", 0) + counts.get("unverified", 0)
            unver += counts.get("unverified", 0)
            self._persist(rep, a, store, findings)
        notes.append(f"PER-LOCATION VERIFICATION: {groups} grouped finding(s); {ident} location(s) inherited the representative's verdict "
                     f"(structurally identical), {extra} checked individually, {unver} left unverified. Each location carries its own evidence and status.")
        self.say(notes[-1])

    def _investigate(self, f: Finding, a: FindingAnalysis, ctx: SecurityContext, stage: HypothesisStage,
                     verifier: VerificationAgent | None, store: RunStore, findings: list[Finding]) -> None:
        from .clef import ClefDecision
        th = self.cfg.thresholds
        made: list[TriageTools] = []

        def factory() -> TriageTools:
            t = TriageTools(ctx, ToolBox(ctx), shared=self.cache, max_read_lines=th.max_read_lines, max_result_chars=th.max_tool_result_chars)
            made.append(t)
            return t
        remaining = self.budget.remaining()
        severe = f.severity in ("critical", "high")              # a severe finding is worth deciding: more rounds and a larger cap
        mult = th.high_budget_multiplier if severe else 1.0
        per = int(th.max_tokens_per_finding * mult)
        cap = per if remaining is None else min(per, max(remaining // max(self.parallel, 1), th.run_token_reserve))
        stage.token_caps[f.id] = cap                              # one investigation cannot spend what the run no longer has
        fbudget = FindingBudget(cap, int(th.max_model_calls_per_finding * mult), th.max_tool_calls_per_finding)
        d = a.clef
        decision = ClefDecision(f.id, "hypothesis", a.reasoning, d.get("p_exploitable"), d.get("p_needs_context")) if d else None
        if a.tier < 0:
            a.tier, a.tier_reason = classify(f, ctx)
        while True:
            # --- hypothesis (skipped when a resumed run already holds one awaiting verification) ----------------------
            if f.state == State.HYPOTHESIS_PENDING.value or not a.hypothesis:
                why = fbudget.exceeded(a)
                if why:
                    return self._over_budget(f, a, store, findings, why)
                request = prior = None
                if a.history and a.history[-1].get("status") == "inconclusive":
                    request = "; ".join(a.history[-1].get("missing_information") or []) or None
                    prior = a.history[-1].get("hypothesis")
                rec = (self.vcache.lookup_hypothesis(f, a, self._repo, self.cfg, getattr(ctx, "repo_context", None))
                       if self.vcache is not None and request is None and prior is None and f.id not in self._no_cache else None)
                outcome = None
                if rec is not None:                                    # an earlier run already investigated this code with this model and these prompts
                    self.vcache.apply_hypothesis(a, rec)
                else:
                    with call_context("hypothesis", f.id, round=a.rounds + 1):
                        outcome = stage.run(f, a, ctx, factory, decision, request=request, prior=prior)
                    self._touched.setdefault(f.id, set()).update(x for t in made for x in t.touched)
                    if outcome.result.ok and self.vcache is not None and request is None and prior is None:
                        spent = a.cost.get("hypothesis") or {}
                        self.vcache.store_hypothesis(f, a, self._repo, self.cfg, getattr(ctx, "repo_context", None), self._touched.get(f.id, set()),
                                                     spent.get("tokens_in", 0) + spent.get("tokens_out", 0))
                if outcome is not None and not outcome.result.ok:
                    if outcome.result.stopped:
                        return self._over_budget(f, a, store, findings, outcome.result.error)
                    a.failure = f"hypothesis stage failed: {outcome.result.error}"
                    return self._finish(f, a, State.INCONCLUSIVE, store, findings)
                h = a.hypothesis or {}
                if _surface_only(f) and h.get("verdict") == "refuted_by_agent":
                    # Nobody claimed a vulnerability here: the surface was nominated, the agent examined it and found none. There is nothing
                    # for a verifier to refute, so this is not a verification bypass; the examined evidence is kept on the record.
                    a.exploitable, a.verification_status = False, "no_hypothesis"
                    a.verifier_reasoning = "The hypothesis agent examined the nominated attack surface and found no vulnerability: " + str(h.get("root_cause", ""))[:500]
                    return self._finish(f, a, State.REFUTED, store, findings)
                f.state = a.state = State.VERIFICATION_PENDING.value
                self._persist(f, a, store, findings)
            # --- verification ----------------------------------------------------------------------------------------
            if verifier is None or not verifier.client.available:
                a.failure = f"verifier unavailable: {verifier.client.error if verifier else 'not configured'}"
                self.vstats["verifier_unavailable"] += 1
                return self._finish(f, a, State.INCONCLUSIVE, store, findings)
            round_no = a.rounds + 1
            real = [h for h in a.history if h.get("ok", True)]                  # attempts that failed to produce a verdict are not rounds
            vtools = tier_budget(a.tier, th)[1]
            tries = 0
            while True:
                why = fbudget.exceeded(a)
                if why:
                    return self._over_budget(f, a, store, findings, why)
                tries += 1
                with call_context("verifier", f.id, round=round_no):
                    v = verifier.verify(f, a, ctx, factory(), round_no=round_no, tool_budget=vtools,
                                        max_tokens=max(fbudget.max_tokens - finding_tokens(a), 0),
                                        max_model_calls=max(fbudget.max_model_calls - finding_model_calls(a), 0),
                                        history=[{k: h.get(k) for k in ("round", "status", "reasoning", "missing_information")} for h in real])
                self._touched.setdefault(f.id, set()).update(x for t in made for x in t.touched)
                self._record_verifier_cost(a, v)
                with self._lock:
                    for k, attr in (("budget_exhaustions", "budget_exhaustions"), ("provider_retries", "provider_retries"),
                                    ("tool_calls", "tool_calls"), ("turns", "turns"), ("invalid_tool_args", "invalid_tool_args"),
                                    ("schema_failures", "schema_failures"), ("tokens_in", "tokens_in"), ("tokens_out", "tokens_out")):
                        self.vstats[k] += getattr(v, attr)
                if v.ok:
                    break
                if v.stopped:                                   # a budget ended it: retrying would spend the budget again
                    return self._over_budget(f, a, store, findings, v.error)
                # No verdict is an infrastructure failure, not an analytical result: record it apart from the rounds and try again.
                a.verifier_failures += 1
                a.history.append({"round": round_no, "status": "verifier_error", "ok": False, "attempt": tries, "error": v.error[:300],
                                  "model": v.model, "tool_calls": v.tool_calls})
                self._persist(f, a, store, findings)
                if tries >= th.max_verifier_attempts:
                    break
                with self._lock:
                    self.vstats["attempt_retries"] += 1
            if not v.ok:
                a.failure = f"the verifier failed {tries} time(s) to produce a verdict: {v.error}"
                a.verification_status, a.verifier_reasoning = "inconclusive", f"No verdict could be obtained: {v.error}"
                a.routing.verification_model = v.model or a.routing.verification_model
                return self._finish(f, a, State.INCONCLUSIVE, store, findings)
            a.rounds = round_no
            a.routing.verification_model = v.model or a.routing.verification_model
            a.history.append({"round": round_no, "status": v.status, "ok": v.ok, "confidence": v.confidence,
                              "reasoning": v.reasoning[:600], "missing_information": v.missing_information, "model": v.model,
                              "downgraded": v.downgraded, "tool_calls": v.tool_calls, "error": v.error,
                              "hypothesis": {k: a.hypothesis.get(k) for k in ("vulnerability_type", "root_cause", "attack_path", "confidence")}})
            with self._lock:
                self.vstats["rounds"][round_no] = self.vstats["rounds"].get(round_no, 0) + 1
                self.vstats["downgraded"] += 1 if v.downgraded else 0
            if v.status == "confirmed":
                self._apply_verdict(f, a, v, confirmed=True)
                self._apply_by_design(f, a, v, ctx)
                if v.severity:                          # the severity is the verified impact's, not the scanner's guess
                    a.scanner_severity = a.scanner_severity or f.severity
                    a.verified_severity = v.severity
                    if v.impact:
                        a.hypothesis = {**(a.hypothesis or {}), "verified_impact": v.impact}
                    f.severity = v.severity
                if not v.action_needed:
                    a.no_action_reason = v.no_action_reason
                    a.verification_status = "confirmed_no_action"
                    return self._finish(f, a, State.CONFIRMED_NO_ACTION, store, findings)
                return self._finish(f, a, State.CONFIRMED, store, findings)
            if v.status == "refuted":
                self._apply_verdict(f, a, v, confirmed=False)
                return self._finish(f, a, State.REFUTED, store, findings)
            # inconclusive ------------------------------------------------------------------------------------------
            a.verification_status, a.verifier_reasoning, a.missing_information = "inconclusive", v.reasoning, v.missing_information
            a.logic_version = VERIFICATION_LOGIC_VERSION
            if round_no >= th.max_verification_rounds + (th.high_extra_rounds if severe else 0):
                if v.downgraded_from == "refuted":
                    # The verifier tried to dismiss the finding and could not support it. That is not a clean result and not a confirmation: a person looks.
                    a.needs_review_reason = v.downgraded
                    a.verification_status = "needs_review"
                    return self._finish(f, a, State.NEEDS_REVIEW, store, findings)
                return self._finish(f, a, State.INCONCLUSIVE, store, findings)
            f.state = a.state = State.HYPOTHESIS_PENDING.value              # back to the investigator with the specific question
            self._persist(f, a, store, findings)

    def _discover(self, repo: Path, ctx: SecurityContext, findings: list[Finding], analyses: dict, store: RunStore,
                  scope_files: set[str] | None, notes: list[str]) -> list[Finding]:
        from . import discovery as D
        dc = self.cfg.discovery
        t0 = time.time()
        units = D.build_units(repo, ctx.model or {})
        if scope_files is not None:
            diff = self._pr_diff
            lines = None
            if diff is not None:
                lines = {p: {n for a, b in rs for n in range(a, b + 1)} for p, rs in diff.hunks.items() if p not in diff.added}
            units = D.scope_units(units, set(scope_files), lines)
        cap = int(self.budget.limit * dc.max_share) if self.budget.limit else None
        stop = getattr(self, "stop_check", None)
        with call_context("discovery"):
            out = D.run_discovery(repo, units, self.clients.hypothesis, findings, progress_path=store.dir / "discovery.json",
                                  cache=D.DiscoveryCache(enabled=dc.cache), max_units=dc.max_units, token_cap=cap, say=self.say,
                                  should_stop=(lambda: (self.budget.reason if self.budget.exhausted else "")
                                               or (f"the discovery model has no quota left: {self.clients.hypothesis.exhausted}"
                                                   if self.clients.hypothesis is not None and getattr(self.clients.hypothesis, "exhausted", "") else "")
                                               or (stop() if stop else "")),
                                  retry_failed=getattr(self, "_retry_failed", False))
        findings = findings + out.findings
        analyses.update(out.analyses)
        store.save_findings(findings)
        for a in out.analyses.values():
            store.save_analysis(a)
        m = {**out.metrics, "scope": "pull request (changed functions and their callers)" if scope_files is not None else "full",
             "complete": out.complete, "stop_reason": out.stop_reason, "seconds": round(time.time() - t0, 1)}
        dnotes = []
        if not out.complete:
            dnotes.append(f"AI DISCOVERY STOPPED EARLY: {out.stop_reason}. {m['not_audited']} unit(s) were not audited; re-run with the same "
                          "--run-id to continue (finished units are not paid for again).")
        if m["units_over_cap"]:
            dnotes.append(f"AI discovery audited the {m['units_selected']} riskiest of {m['units_total']} units (discovery.max_units); the rest were not audited.")
        store.update_meta(discovery_metrics=m, discovery_notes=dnotes)
        notes.extend(dnotes)
        self.say(f"AI discovery: {m['units_selected']} unit(s), {m['audited']} audited, {m['from_cache']} from cache, {m['new_findings']} new finding(s), "
                 f"{m['merged']} merged into existing ones, {m['rejected_citation']} proposal(s) rejected for a citation that did not hold")
        if out.complete:
            store.mark_stage("discovery", time.time() - t0)
        return findings

    def _apply_by_design(self, f: Finding, a: FindingAnalysis, v, ctx: SecurityContext) -> None:
        if v.by_design and (getattr(ctx, "repo_context", None) or {}).get("kind") == "intentionally_vulnerable":
            if by_design_allowed(f):
                a.by_design, a.by_design_reason = True, v.reasoning[:400]      # honoured only in a project that says it is a lab, and only for an exercise
            else:
                a.verifier_reasoning = ("[by-design claim rejected: a deployment, posture, supply-chain or history gap is never an exercise] "
                                        + a.verifier_reasoning)

    # -- the lean profile's single pass ----------------------------------------------------------------------------
    def _lean_pass(self, todo: list[Finding], analyses: dict, ctx: SecurityContext, store: RunStore, findings: list[Finding],
                   notes: list[str]) -> list[Finding]:
        """Settle what a batched single pass can settle, return the rest for the full pipeline (see lean.py)."""
        lc, th = self.cfg.lean, self.cfg.thresholds
        client = self.clients.verifier if lc.assessor == "verification" else self.clients.hypothesis
        if client is None or not client.available:
            notes.append(f"LEAN PROFILE: the {lc.assessor} model is unavailable ({client.error if client else 'not configured'}); every finding goes to the full pipeline.")
            return todo
        cand = [f for f in todo if analyses[f.id].tier in lc.tiers and f.state == State.HYPOTHESIS_PENDING.value and not analyses[f.id].hypothesis
                and not analyses[f.id].cost.get("assessor") and not _surface_only(f)]
        if not cand:
            return todo
        cand.sort(key=lambda f: (analyses[f.id].tier, f.file, f.line_start))              # one file's findings share a batch and so share its code
        agent, assessor = VerificationAgent(client, th), BatchAssessor(client, th, lc)
        batches = [cand[i:i + lc.batch_size] for i in range(0, len(cand), lc.batch_size)]
        before = self.budget.used
        self.say(f"lean: {len(cand)} finding(s) assessed in {len(batches)} batched call(s), the rest of the {len(todo)} go to the full pipeline as needed")
        settled: set[str] = set()
        if self.parallel > 1 and len(batches) > 1:
            with ThreadPoolExecutor(max_workers=self.parallel) as ex:
                for part in ex.map(lambda b: self._assess_batch(b, client, assessor, agent, analyses, ctx, store, findings), batches):
                    settled |= part
        else:
            for b in batches:
                settled |= self._assess_batch(b, client, assessor, agent, analyses, ctx, store, findings)
        kept = [f for f in todo if f.id not in settled]
        n_deep = sum(1 for f in kept if analyses[f.id].assessment_mode)
        notes.append(f"LEAN PROFILE: {len(settled)} of {len(cand)} finding(s) were settled by a batched single-pass assessment (one model call for up to {lc.batch_size} "
                     f"findings, no tool use, NOT adversarially verified); {n_deep} could not be settled that way and go on to the full pipeline while the token "
                     f"budget lasts. The single pass spent {self.budget.used - before:,} hosted tokens.")
        return kept

    def _assess_batch(self, batch: list[Finding], client, assessor: BatchAssessor, agent: VerificationAgent, analyses: dict, ctx: SecurityContext,
                      store: RunStore, findings: list[Finding]) -> set[str]:
        lc = self.cfg.lean
        if getattr(client, "exhausted", ""):
            for f in batch:
                analyses[f.id].failure = (f"budget_exhausted: the {lc.assessor} model has no quota left ({client.exhausted[:160]}); no new assessment is started")
                self._finish(f, analyses[f.id], State.INCONCLUSIVE, store, findings)
            return {f.id for f in batch}
        ok, why = self.budget.can_start(None)
        why = why or self._time_over()
        if not ok or why:
            for f in batch:
                self._over_budget(f, analyses[f.id], store, findings, why)
            return {f.id for f in batch}
        with call_context("assessor", batch[0].id, batch=[f.id for f in batch]):
            out = assessor.assess([(f, analyses[f.id]) for f in batch], ctx)
        self._record_assessor_cost(batch, analyses, out)
        if not out.ok and out.stopped:                          # never sent: the run's budget could not cover it. Not malformed, so not halved or escalated.
            for f in batch:
                self._over_budget(f, analyses[f.id], store, findings, out.error)
            return {f.id for f in batch}
        if not out.ok:
            if out.unavailable:
                for f in batch:
                    analyses[f.id].failure = f"assessment failed: {out.error[:200]}"
                    self._finish(f, analyses[f.id], State.INCONCLUSIVE, store, findings)
                return {f.id for f in batch}
            if len(batch) > 1:                                   # a reply the model could not shape for the whole batch: halve it
                mid = len(batch) // 2
                return (self._assess_batch(batch[:mid], client, assessor, agent, analyses, ctx, store, findings)
                        | self._assess_batch(batch[mid:], client, assessor, agent, analyses, ctx, store, findings))
        settled: set[str] = set()
        for f in batch:
            a = analyses[f.id]
            s = settle(out.results.get(f.id) if out.ok else None, f, a, ctx, agent, lc) if out.ok else Settlement(
                "escalate", reason=f"malformed assessment: {out.error[:160]}", missing=["a well-formed verdict"])
            if self._apply_settlement(f, a, s, out.model, ctx, store, findings):
                settled.add(f.id)
        return settled

    def _record_assessor_cost(self, batch: list[Finding], analyses: dict, out) -> None:
        """A batch's tokens are shared out evenly between its findings (the total is exact; the split is an apportionment); the call is booked on the first."""
        n = len(batch)
        for i, f in enumerate(batch):
            share = lambda total: total // n + (total % n if i == 0 else 0)
            add_cost(analyses[f.id], "assessor", model_calls=out.model_calls if i == 0 else 0, tokens_in=share(out.tokens_in), tokens_out=share(out.tokens_out),
                     retries=(out.provider_retries + max(out.model_calls - 1, 0)) if i == 0 else 0)
        self._meter(self.clients.verifier if self.cfg.lean.assessor == "verification" else self.clients.hypothesis, out.tokens_in + out.tokens_out)

    def _apply_settlement(self, f: Finding, a: FindingAnalysis, s: Settlement, model: str, ctx: SecurityContext, store: RunStore,
                          findings: list[Finding]) -> bool:
        """Record one single-pass result. True when the finding is finished; False when the full pipeline continues from here."""
        lc = self.cfg.lean
        a.assessment_mode = "single-pass"
        a.routing.hypothesis_route = "single-pass"
        a.routing.hypothesis_model = a.routing.verification_model = model or a.routing.verification_model
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if s.outcome == "confirmed" and s.res is not None:
            a.hypothesis = s.hypothesis
            a.evidence, a.counter_evidence = list(s.res.evidence), list(s.res.counter_evidence)
            if order.get(f.severity, 2) >= order.get(lc.adversarial_min_severity, 4) or a.tier in lc.tool_verified_tiers:
                a.assessment_mode = "single-pass+adversarial"            # confirmed on the single pass, then handed to the adversarial verifier
                f.state = a.state = State.VERIFICATION_PENDING.value
                self._persist(f, a, store, findings)
                return False
            self._apply_verdict(f, a, s.res, confirmed=True)
            self._apply_by_design(f, a, s.res, ctx)
            return self._done(f, a, State.CONFIRMED, store, findings)
        if s.outcome == "refuted" and s.res is not None:
            a.hypothesis = {**s.hypothesis, "verdict": "refuted_by_agent"}
            self._apply_verdict(f, a, s.res, confirmed=False)
            return self._done(f, a, State.REFUTED, store, findings)
        a.verifier_reasoning = "Single-pass assessment could not settle this: " + s.reason + ((" " + s.res.reasoning[:400]) if s.res else "")
        a.missing_information = list(s.missing)[:6]
        a.logic_version = VERIFICATION_LOGIC_VERSION
        if lc.escalate:
            a.history.append({"round": 0, "status": "inconclusive", "ok": True, "confidence": s.res.confidence if s.res else 0.0, "reasoning": s.reason[:400],
                              "missing_information": a.missing_information, "model": model, "downgraded": s.reason if s.attempted_refutation else "",
                              "tool_calls": 0, "hypothesis": {k: s.hypothesis.get(k) for k in ("vulnerability_type", "root_cause", "attack_path", "confidence")}})
            self._persist(f, a, store, findings)
            return False
        a.verification_status = "inconclusive"
        if s.attempted_refutation:
            a.needs_review_reason, a.verification_status = s.reason, "needs_review"
            return self._done(f, a, State.NEEDS_REVIEW, store, findings)
        return self._done(f, a, State.INCONCLUSIVE, store, findings)

    def _done(self, f: Finding, a: FindingAnalysis, state: State, store: RunStore, findings: list[Finding]) -> bool:
        self._finish(f, a, state, store, findings)
        return True

    def _apply_verdict(self, f: Finding, a: FindingAnalysis, v, *, confirmed: bool) -> None:
        a.logic_version = VERIFICATION_LOGIC_VERSION
        a.verification_status = "confirmed" if confirmed else "refuted"
        a.verifier_reasoning = v.reasoning
        a.missing_information = []
        seen = {(e["file"], e["start_line"], e["end_line"]) for e in a.evidence}
        for e in v.evidence:
            if (e["file"], e["start_line"], e["end_line"]) not in seen:
                a.evidence.append(e)
        seen_c = {(e["file"], e["start_line"], e["end_line"]) for e in a.counter_evidence}
        for e in v.counter_evidence:
            if (e["file"], e["start_line"], e["end_line"]) not in seen_c:
                a.counter_evidence.append(e)
        if confirmed:
            a.remediation = (a.hypothesis or {}).get("remediation") or REMEDIATION.get(f.category, "")
            have = {(e.get("file"), e.get("start_line"), e.get("end_line")) for e in a.evidence}
            for fact in a.facts or []:                                    # the file's own lines, read by the program, join the evidence
                if fact.get("established"):
                    for e in fact.get("evidence", []):
                        if e.get("quote") and (e["file"], e["start_line"], e["end_line"]) not in have:
                            a.evidence.append({**e, "verified": True, "source": "deterministic"})


def inconclusive_reason(a: FindingAnalysis, state: State) -> str:
    """Why a finding ended undecided, in one sentence. Never empty: an undecided finding with no reason cannot be acted on."""
    if a.failure:
        return a.failure[:400]
    if state == State.NEEDS_REVIEW:
        return (a.needs_review_reason or "a refutation was attempted but its evidence did not hold")[:400]
    rounds = sum(1 for h in a.history or [] if h.get("ok", True))
    missing = "; ".join(str(x) for x in (a.missing_information or [])[:3])
    if missing:
        return f"after {rounds} verification round(s) the verifier could not decide; it still needs: {missing}"[:400]
    if a.verifier_reasoning:
        return f"after {rounds} verification round(s) the verifier could not decide: {a.verifier_reasoning}"[:400]
    return f"after {rounds} verification round(s) no decision was reached and the verifier gave no specific open question"


def apply_low_value_policy(findings: list[Finding], analyses: dict, th) -> int:
    """Notices that mean nothing on their own (an `assert`, `import subprocess`, a swallowed exception) are logged as LOW_PRIORITY with the
    reason instead of costing two hosted-model investigations each. Nothing is dropped: the finding and its reason stay in the run's record, and
    `thresholds.low_value_families: []` turns the policy off. Attack-surface nominations and anything above `low_value_max_severity` are exempt."""
    if not th.low_value_families and not getattr(th, "skip_info_notices", False):
        return 0
    from .families import rule_family
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    n = 0
    for f in findings:
        if f.state != State.PREFILTERED.value or ORIGIN_SCANNER not in f.origins or f.metadata.get("history"):
            continue
        if getattr(th, "skip_info_notices", False) and f.severity == "info":
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            a.reasoning = ("Info-level scanner notice: the scanner itself rates it informational, so it was logged and not investigated (lean profile). "
                           "Set thresholds.skip_info_notices to false to investigate such findings.")
            f.state = a.state = State.LOW_PRIORITY.value
            n += 1
            continue
        fam = rule_family(f.scanner, f.rule_id, f.category)
        if fam in th.low_value_families and order.get(f.severity, 2) <= order.get(th.low_value_max_severity, 1):
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            a.reasoning = (f"Low-value notice ({fam}, severity {f.severity}): it has no security consequence on its own, so it was logged and "
                           "not investigated. Set thresholds.low_value_families to [] to investigate such findings.")
            f.state = a.state = State.LOW_PRIORITY.value
            n += 1
    return n


def _osv_status(scanner_report: dict) -> dict:
    """What the advisory check did, so a quiet result is never mistaken for a clean one: not run / failed / ran (with what it could not check)."""
    d = (scanner_report.get("diagnostics") or {}).get("osv")
    if d is None:
        return {"state": "not_run"}
    if d.get("status") != "ok":
        return {"state": "failed", "error": d.get("error")}
    return {"state": "ran", "notes": d.get("notes") or [], "findings": d.get("findings_normalized", 0)}


_FLOW_FILE = re.compile(r"^\s*([\w@./\\-]+\.\w+):\d+")


def flow_files(f: Finding) -> set[str]:
    """Every file a finding's source-to-sink path touches: the file it is reported in plus the files its evidence steps cite (a native taint finding lists
    one `file:line - step` per hop). A pull-request run keeps a finding whose sink is in untouched code if a changed file feeds it."""
    out = {f.file}
    for e in f.evidence or []:
        m = _FLOW_FILE.match(str(e))
        if m:
            out.add(m.group(1).replace("\\", "/"))
    return out


#: states a model verdict puts a finding in (a verdict that can go stale when the verification logic changes)
MODEL_VERDICT_STATES = {State.CONFIRMED.value, State.CONFIRMED_NO_ACTION.value, State.REFUTED.value, State.INCONCLUSIVE.value, State.NEEDS_REVIEW.value}


def match_selector(f: Finding, a: FindingAnalysis | None, sel: str) -> bool:
    """`id:<id>` (or a bare id), `family:<f>`, `state:<S>`, `file:<substring>`, `rule:<substring>`, `scanner:<s>`."""
    from .dedupe import family_of
    kind, _, val = sel.partition(":")
    if not val:
        return f.id == sel
    return {"id": f.id == val, "family": family_of(f) == val, "state": f.state == val.upper(), "file": val in f.file,
            "rule": val.lower() in f.rule_id.lower(), "scanner": f.scanner == val}.get(kind.lower(), False)


def invalidate(findings: list[Finding], analyses: dict, store: RunStore, selectors: list[str], why: str) -> list[str]:
    """Explicitly discard the model verdicts of the selected, already-decided findings and queue them again.

    Nothing is rewritten silently: the earlier verdict (state, reasoning, rounds, the hypothesis' claim, its cost) is appended to `superseded`, the
    old verdict is never reused, deterministic facts are kept, and the run's token total still counts what the discarded verdicts cost. Returns the ids."""
    done: list[str] = []
    for f in findings:
        a = analyses.get(f.id)
        if a is None or f.state not in MODEL_VERDICT_STATES | {State.UNVERIFIED.value}:
            continue
        if not any(match_selector(f, a, sel) for sel in selectors):
            continue
        a.superseded.append({"state": f.state, "verification_status": a.verification_status, "reasoning": a.verifier_reasoning[:500], "rounds": a.rounds,
                             "logic_version": a.logic_version or "unknown", "claim": {k: (a.hypothesis or {}).get(k) for k in ("vulnerability_type", "root_cause")},
                             "cost": a.cost, "reason": why, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        a.hypothesis, a.evidence, a.counter_evidence, a.history = {}, [], [], []
        a.verification_status = a.verifier_reasoning = a.failure = a.needs_review_reason = ""
        a.missing_information, a.rounds, a.verifier_failures, a.cost = [], 0, 0, {}
        a.by_design, a.by_design_reason, a.logic_version, a.exploitable = False, "", "", None
        f.state = a.state = State.HYPOTHESIS_PENDING.value
        store.save_analysis(a)
        done.append(f.id)
    if done:
        store.save_findings(findings)
        store.unmark_stage("investigation", "report")
    return done


def _surface_only(f: Finding) -> bool:
    return ORIGIN_SURFACE in f.origins and ORIGIN_SCANNER not in f.origins


def _discovery_failures(path: Path) -> int:
    try:
        done = (json.loads(path.read_text(encoding="utf-8")) or {}).get("done") or {}
    except (OSError, ValueError):
        return 0
    return sum(1 for v in done.values() if (v or {}).get("status") == "failed")


def requeue_failed(findings: list[Finding], analyses: dict, store: RunStore, include_budget: bool = True) -> int:
    """Put findings that ended INCONCLUSIVE for an infrastructure reason (a verifier or hypothesis failure, an outage) back in the queue.
    A finding stopped by a budget is re-queued too (it is only resumable because the budget was raised). A genuine inconclusive verdict (the verifier decided and named what is missing) and a finding skipped by the cost cap are left alone."""
    n = 0
    for f in findings:
        a = analyses.get(f.id)
        if f.state not in (State.UNVERIFIED.value, State.INCONCLUSIVE.value) or a is None or not a.failure or a.failure.startswith("not investigated"):
            continue
        if a.failure.startswith("budget_exhausted") and not include_budget:
            continue
        f.state = a.state = (State.VERIFICATION_PENDING if a.hypothesis else State.HYPOTHESIS_PENDING).value
        a.failure = ""
        store.save_analysis(a)
        n += 1
    if n:
        store.save_findings(findings)
        store.unmark_stage("investigation", "report")
    return n


def rank_for_cap(findings: list[Finding], analyses: dict) -> list[Finding]:
    """Which findings get the limited investigation budget first: by severity, but one per (scanner, rule) before a second of
    any. Eight identical hits of one rule would otherwise starve every other kind of finding."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    key = lambda f: (order.get(f.severity, 5), -(analyses[f.id].exploitability_confidence or 0.0), f.file, f.line_start)
    groups: dict[tuple, list[Finding]] = {}
    for f in sorted(findings, key=key):
        groups.setdefault((f.scanner, f.rule_id), []).append(f)
    ranked: list[Finding] = []
    depth = 0
    while True:
        layer = [g[depth] for g in groups.values() if len(g) > depth]
        if not layer:
            return ranked
        ranked += sorted(layer, key=key)
        depth += 1


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _location_status_counts(locations: list[dict]) -> dict:
    from .per_location import location_status_counts
    return location_status_counts(locations)


def _group_note(f: Finding, a: FindingAnalysis) -> str:
    """One sentence about the other affected locations of a grouped finding. With per-location verification (Gap G1) it reports the
    real per-location status breakdown; without it, that the siblings were not individually verified (today's behaviour)."""
    size = f.metadata.get("group_size", 1)
    if size <= 1:
        return ""
    locs = a.affected_locations or []
    if locs:
        counts = _location_status_counts(locs)
        parts = []
        if counts.get("validated_by_pattern"):
            parts.append(f"{counts['validated_by_pattern']} structurally identical (verdict inherited)")
        if counts.get("verified_individually"):
            parts.append(f"{counts['verified_individually']} verified individually")
        if counts.get("unverified"):
            parts.append(f"{counts['unverified']} not individually verified")
        breakdown = ("; ".join(parts)) or "status recorded per location"
        return (f"Root cause verified at {f.normalized_location}; {len(locs)} affected location(s), each with its own evidence and status "
                f"({breakdown}).")
    return (f"Investigated at {f.normalized_location} only. The other {size - 1} location(s) share the pattern and were NOT individually verified.")


def _scanner_version_token(diag: dict) -> str:
    """A stable token for a scanner's version/content, drawn from the diagnostic the scan already recorded for it (G6).
    Built from the version-bearing fields: the resolved rule sets and packs (semgrep records these; the native engine
    records its rules/taint versions in `rulesets`). A scanner or ruleset upgrade changes these, so the token changes
    and verdicts cached under the old scanner are invalidated. Empty when the diagnostic exposes no such signal, so no
    scanner component is added to the key and behaviour is unchanged for those scanners. No timestamp is folded in, so
    the key is not made needlessly volatile."""
    parts = [diag.get("rulesets") or [], diag.get("packs") or {}]
    if not any(parts):
        return ""
    import hashlib
    return hashlib.sha1(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]


def _stamp_scanner_versions(findings: list[Finding], diagnostics: dict) -> None:
    """Stamp each finding with the version token of the scanner that produced it (G6), read by cache.VerdictCache.key.
    Idempotent and additive: it only writes `metadata["scanner_version"]`, never touches ids or the fingerprint, and
    leaves findings whose scanner has no version signal unstamped (their cache key is then as before)."""
    tokens = {name: _scanner_version_token(d) for name, d in (diagnostics or {}).items()}
    for f in findings:
        tok = tokens.get(f.scanner)
        if tok:
            f.metadata["scanner_version"] = tok


def verified_json(findings: list[Finding], analyses: dict) -> list[dict]:
    """What the report layer renders: only reportable findings, each as one self-contained dict. The report performs no
    security reasoning; it displays this."""
    rows = []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(findings, key=lambda x: (order.get(x.severity, 5), x.file, x.line_start)):
        if State(f.state) not in REPORTABLE:
            continue
        a = analyses.get(f.id) or FindingAnalysis(f.id)
        h = a.hypothesis or {}
        vconf = next((x.get("confidence") for x in reversed(a.history or []) if x.get("ok") and x.get("confidence") is not None), None)
        std = finding_standards(f)
        sure = report_confidence(f.state, a.verification_status, vconf, a.exploitability_confidence, bool(a.direct_report),
                                 any(x.get("established") for x in (a.facts or [])), f.confidence)
        rows.append({"cwe": std["cwe"], "cwe_all": std["cwe_all"], "cwe_source": std["cwe_source"], "owasp": std["owasp"],
                     "owasp_source": std["owasp_source"], "confidence": sure, "scanner_confidence": f.confidence, "id": f.id, "status": f.state, "scanner": f.scanner, "rule_id": f.rule_id, "title": f.title, "category": f.category,
                     "severity": f.severity, "file": f.file, "line_start": f.line_start, "line_end": f.line_end,
                     "location": f.normalized_location, "function": f.function_name, "message": f.message, "snippet": f.snippet,
                     "fingerprint": f.fingerprint,          # G5: the stable root-cause id (schema.logical_fingerprint), durable across runs for triage/incremental reuse
                     "also_reported_by": f.provenance, "family": rule_family(f.scanner, f.rule_id, f.category),
                     "by_design": a.by_design, "by_design_reason": a.by_design_reason,
                     "unverified": f.state == State.UNVERIFIED.value or (f.state == State.INCONCLUSIVE.value and bool(a.failure)),
                     "facts": a.facts, "needs_review_reason": a.needs_review_reason, "no_action_reason": a.no_action_reason,
                     "engines": list(f.engines), "inconclusive_reason": a.inconclusive_reason,
                     "verified_severity": a.verified_severity, "scanner_severity": a.scanner_severity or f.severity,
                     "verified_impact": (a.hypothesis or {}).get("verified_impact", ""),
                     "affected_locations": a.affected_locations,
                     "location_status": _location_status_counts(a.affected_locations),
                     "group_note": _group_note(f, a),
                     "assessment_mode": a.assessment_mode, "cache_hit": a.cache_hit, "cache_saved_tokens": a.cache_saved_tokens,
                     "stale_verdict": f.state in MODEL_VERDICT_STATES and a.logic_version != VERIFICATION_LOGIC_VERSION,
                     "logic_version": a.logic_version, "superseded": len(a.superseded),
                     "origins": list(f.origins), "origin": "+".join(f.origins),
                     "attack_surface": (f.metadata.get("surface") or {}).get("label"), "entrypoint": (f.metadata.get("surface") or {}).get("entrypoint"),
                     "source": f.metadata.get("source"), "sink": f.metadata.get("sink"), "tier": a.tier,
                     "hypothesis_title": h.get("title"), "locations": [g["location"] for g in (f.metadata.get("group") or [])] or [f.normalized_location],
                     "group_size": f.metadata.get("group_size", 1), "vulnerability_type": h.get("vulnerability_type"), "root_cause": h.get("root_cause"),
                     "attack_path": h.get("attack_path") or [], "evidence": a.evidence, "counter_evidence": a.counter_evidence,
                     "exploitable": a.exploitable, "exploitability_confidence": a.exploitability_confidence,
                     "reasoning": a.reasoning, "verification_status": a.verification_status, "verifier_reasoning": a.verifier_reasoning,
                     "missing_information": a.missing_information if hasattr(a, "missing_information") else [],
                     "remediation": a.remediation or remediation_for(f.category, f"{f.rule_id} {f.title}"), "rounds": a.rounds, "failure": a.failure,
                     # pull-request runs (baseline.py): why this finding belongs to the change ("new" / "worsened"), or None outside one
                     "pr_attribution": f.metadata.get("pr_tier"), "pr_reason": f.metadata.get("pr_reason"),
                     "routing": {"prefilter_model": a.routing.prefilter_model, "confidence_model": a.routing.confidence_model,
                                 "hypothesis_model": a.routing.hypothesis_model, "verification_model": a.routing.verification_model,
                                 "fallback_used": a.routing.fallback_used, "hypothesis_route": a.routing.hypothesis_route,
                                 "escalated": a.routing.escalated}})
    return rows


def pr_issue_key(d: dict) -> tuple:
    """One logical issue among baseline.adapt()-shaped records (`rule_id` is "family|CWE"): the same file and line with the same CWE is one
    issue whichever tool reported it (Semgrep's formatted-sql-query and RepoMap's sqli at one line were listed twice as fixed on a real
    pull request); without a CWE, the rule family decides."""
    family, _, cwe = str(d.get("rule_id") or "").partition("|")
    return (d.get("file"), int(d.get("line") or 0), cwe or family)


def pr_outcomes(findings: list[Finding]) -> dict | None:
    """For a pull-request run: what happened to each finding attributed to the change, from the final records.

    `detections` counts every scanner hit attributed to the change; a detection merged into another finding of the same issue
    (DROPPED as DUPLICATE) is counted there and nowhere else, so every other number counts unique findings once. `by_state` is per
    attribution ("new" / "worsened") and final state; the states sum to that attribution's unique findings."""
    rows = [f for f in findings if (f.metadata or {}).get("pr_tier")]
    if not rows:
        return None
    out: dict = {"detections": len(rows), "merged_duplicates": 0, "unique": 0, "by_attribution": {}}
    for f in rows:
        if f.state == State.DROPPED.value and f.drop_reason == "DUPLICATE":
            out["merged_duplicates"] += 1
            continue
        tier = f.metadata["pr_tier"]
        slot = out["by_attribution"].setdefault(tier, {})
        slot[f.state] = slot.get(f.state, 0) + 1
        out["unique"] += 1
    return out


def collect_metrics(meta: dict, findings: list[Finding], analyses: dict, clients: Clients) -> dict:
    sc, pf, cf = meta.get("scanner_report", {}), meta.get("prefilter_metrics", {}), meta.get("confidence_metrics", {})
    hy, vf = meta.get("hypothesis_metrics", {}), meta.get("verification_metrics", {})
    states: dict[str, int] = {}
    for f in findings:
        states[f.state] = states.get(f.state, 0) + 1
    tokens = {}
    for name in ("prefilter", "hypothesis", "hypothesis_fallback", "verifier"):
        c = getattr(clients, name, None)
        if c is not None:
            tokens[name] = {"calls": c.stats.calls, "tokens_in": c.stats.tokens_in, "tokens_out": c.stats.tokens_out,
                            "models": dict(c.stats.models_seen), "unavailable_calls": c.stats.unavailable}
    return {
        "pr_baseline": meta.get("pr_baseline"),
        "pr_outcomes": pr_outcomes(findings),
        "scanner": {"raw": sum((sc.get("raw_counts") or {}).values()), "unique": sum((sc.get("unique") or {}).values()),
                    "duplicates_removed": sc.get("duplicates_removed", 0), "per_scanner": sc.get("raw_counts", {}),
                    "errors": sc.get("errors", {}),
                    "diagnostics": {k: {x: d.get(x) for x in ("status", "mode", "files_scanned", "findings_raw", "findings_normalized",
                                                              "suspicious", "seconds")} for k, d in (sc.get("diagnostics") or {}).items()}},
        "qwen_prefilter": {"filtered": pf.get("dropped", 0), "kept": pf.get("kept", 0), "model_dropped": pf.get("model_dropped", 0),
                           "signal_dropped": pf.get("signal_dropped", 0), "duplicates_removed": pf.get("duplicates_removed", 0),
                           "function_summaries": pf.get("summaries", 0), "schema_failures": pf.get("schema_failures", 0),
                           "kept_without_model_answer": pf.get("kept_without_model_answer", 0),
                           "incorrectly_removed": "needs labelled data: see the prefilter audit in docs/triage.md"},
        "clef": {k: cf.get(k) for k in ("scored", "errors", "high", "medium", "low", "exploitable_yes", "exploitable_no", "calibrated",
                                         "to_hypothesis", "direct", "low_priority", "backend")},
        "hypothesis": {"created": hy.get("hypotheses", 0), "failed": hy.get("failed", 0), "tool_calls": hy.get("tool_calls", 0),
                       "invalid_tool_args": hy.get("invalid_tool_args", 0), "schema_failures": hy.get("schema_failures", 0),
                       "budget_exhaustions_recovered": hy.get("budget_exhaustions", 0), "provider_retries": hy.get("provider_retries", 0),
                       "qwen_served": hy.get("qwen_served", 0), "qwen_fallbacks_for_outage": hy.get("fallback_used", 0),
                       "luna_escalations": hy.get("luna_escalations", 0), "primary_served": hy.get("primary_served", 0)},
        "verification": {"confirmed": states.get(State.CONFIRMED.value, 0), "refuted": states.get(State.REFUTED.value, 0),
                         "inconclusive": states.get(State.INCONCLUSIVE.value, 0) + states.get(State.UNVERIFIED.value, 0), "rounds": vf.get("rounds", {}),
                         "tool_calls": vf.get("tool_calls", 0), "downgraded_verdicts": vf.get("downgraded", 0),
                         "verifier_unavailable": vf.get("verifier_unavailable", 0),
                         "attempt_retries": vf.get("attempt_retries", 0), "budget_exhaustions_recovered": vf.get("budget_exhaustions", 0),
                         "provider_retries": vf.get("provider_retries", 0),
                         "findings_with_verifier_failures": sum(1 for a in analyses.values() if a.verifier_failures)},
        "precision": {"removed_before_models": meta.get("precision_drops") or {}, "repo_context": meta.get("repo_context")},
        "final": {"by_design": sum(1 for a in analyses.values() if a.by_design),
                  "confirmed_vulnerabilities": states.get(State.CONFIRMED.value, 0) - sum(1 for a in analyses.values() if a.by_design),
                  "confirmed_incl_by_design": states.get(State.CONFIRMED.value, 0),
                  "confirmed_no_action": states.get(State.CONFIRMED_NO_ACTION.value, 0),
                  "false_positives_refuted": states.get(State.REFUTED.value, 0),
                  "inconclusive": states.get(State.INCONCLUSIVE.value, 0) + states.get(State.UNVERIFIED.value, 0),
                  "unverified": states.get(State.UNVERIFIED.value, 0), "needs_review": states.get(State.NEEDS_REVIEW.value, 0),
                  "stale_verdicts": sum(1 for f in findings if f.state in MODEL_VERDICT_STATES and analyses.get(f.id) and analyses[f.id].logic_version != VERIFICATION_LOGIC_VERSION),
                  "not_investigated_cap": sum(1 for a in analyses.values() if a.failure.startswith("not investigated")),
                  "inconclusive_after_investigation": sum(1 for f in findings if f.state in (State.INCONCLUSIVE.value, State.UNVERIFIED.value)
                                                          and not (analyses.get(f.id) and analyses[f.id].failure.startswith("not investigated"))),
                  "inconclusive_for_infrastructure": sum(1 for f in findings if f.state in (State.UNVERIFIED.value, State.INCONCLUSIVE.value) and analyses.get(f.id)
                                                         and analyses[f.id].failure and not analyses[f.id].failure.startswith("not investigated")),
                  "inconclusive_genuine": sum(1 for f in findings if f.state == State.INCONCLUSIVE.value and analyses.get(f.id)
                                              and not analyses[f.id].failure),
                  "direct_reports": states.get(State.DIRECT_REPORT.value, 0), "low_priority_logged": states.get(State.LOW_PRIORITY.value, 0),
                  "dropped_by_prefilter": states.get(State.DROPPED.value, 0)},
        "models": meta.get("models", {}), "cost": {"stage_seconds": meta.get("stage_seconds", {}), "tokens": tokens},
        "states": states,
        "stack": {**(meta.get("stack") or {}), "scanner_plan": meta.get("scanner_plan")} if meta.get("stack") else None,
        "dependencies": ({**meta["dependency_inventory"], "osv": _osv_status(sc)} if meta.get("dependency_inventory") else None),
        "usage": usage_summary(meta, findings, analyses),
        "lean": lean_summary(analyses),
        "origins": origin_metrics(findings, analyses, meta),
    }


# ---------------------------------------------------------------------------
# what the run spent, and who found what
# ---------------------------------------------------------------------------

def unresolved_reasons(findings: list[Finding], analyses: dict) -> dict:
    """Why each finding without a settled verdict is unresolved, counted by reason; nothing unresolved is hidden or counted as clean."""
    out: dict = {}
    for f in findings:
        if f.state not in (State.UNVERIFIED.value, State.NEEDS_REVIEW.value, State.INCONCLUSIVE.value):
            continue
        a = analyses.get(f.id)
        why = (a.failure or a.needs_review_reason or "genuinely undecided by the verifier")[:90] if a else "unknown"
        key = f"{f.state}: {re.sub(r'[0-9]+', 'N', why)}"
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


_PREFILTER_REASONS = {"DUPLICATE", "LOW_VALUE_ARTIFACT", "FILTERED_TEST", "FILTERED_VENDOR", "FILTERED_GENERATED", "FILTERED_NON_PRODUCTION", "INVALID_LOCATION"}
_PRECISION_REASONS = {"FRAMEWORK_MISMATCH", "GUARD_PRESENT", "GROUPED"}


def candidate_funnel(findings: list[Finding], analyses: dict, meta: dict) -> list[dict]:
    """How many findings are left after each filtering stage, and what each stage removed. Nothing is dropped silently: each stage's removals carry a reason."""
    raw = sum((meta.get("scanner_report", {}).get("raw_counts") or {}).values()) or len(findings)
    scoped = [f for f in findings if f.drop_reason not in ("OUT_OF_SCOPE", "NOT_SELECTED", "PRE_EXISTING")]
    left = [len(findings)]
    out = [{"stage": "scanner output (raw)", "remaining": raw}, {"stage": "after scanner-level duplicate merging", "remaining": len(findings), "removed": raw - len(findings)}]
    if len(scoped) != len(findings):
        out.append({"stage": "after scope (changed files / pre-existing at the merge base / --only)", "remaining": len(scoped),
                    "removed": len(findings) - len(scoped)})
    after_pre = [f for f in scoped if f.drop_reason not in _PREFILTER_REASONS]
    out.append({"stage": "after pre-filter (duplicates, low-value files, test code)", "remaining": len(after_pre), "removed": len(scoped) - len(after_pre)})
    after_prec = [f for f in after_pre if f.drop_reason not in _PRECISION_REASONS]
    out.append({"stage": "after precision layer (framework mismatch, guards, grouping)", "remaining": len(after_prec), "removed": len(after_pre) - len(after_prec)})
    det = [f for f in after_prec if f.state in (State.LOW_PRIORITY.value,) or (f.state == State.DIRECT_REPORT.value and not finding_tokens(analyses.get(f.id) or FindingAnalysis(f.id)))]
    out.append({"stage": "after deterministic reports and low-value notices (no model needed)", "remaining": len(after_prec) - len(det), "removed": len(det)})
    cand = [f for f in after_prec if f not in det]
    cache_hits = [f for f in cand if (analyses.get(f.id) and analyses[f.id].cache_hit)]
    if cache_hits:
        out.append({"stage": "after reused verdicts (verdict cache)", "remaining": len(cand) - len(cache_hits), "removed": len(cache_hits)})
    single = [f for f in cand if (analyses.get(f.id) and analyses[f.id].assessment_mode == "single-pass" and f.state in (
        State.CONFIRMED.value, State.REFUTED.value, State.NEEDS_REVIEW.value, State.INCONCLUSIVE.value))]
    deep = [f for f in cand if analyses.get(f.id) and (analyses[f.id].cost.get("hypothesis") or analyses[f.id].cost.get("verifier"))]
    out.append({"stage": "settled by the batched single pass (lean profile)", "remaining": None, "removed": len(single)})
    out.append({"stage": "investigated by the full hypothesis + verification pipeline", "remaining": None, "removed": len(deep)})
    return out


def lean_summary(analyses: dict) -> dict | None:
    """What the single pass did, from the per-finding record (so it survives a resume). None when the lean profile was not used."""
    assessed = [a for a in analyses.values() if a.assessment_mode]
    if not assessed:
        return None
    by = lambda state: sum(1 for a in assessed if a.state == state and a.assessment_mode == "single-pass")
    return {"assessed": len(assessed), "settled_confirmed": by(State.CONFIRMED.value), "settled_refuted": by(State.REFUTED.value),
            "settled_inconclusive": by(State.INCONCLUSIVE.value) + by(State.NEEDS_REVIEW.value),
            "escalated_to_full_pipeline": sum(1 for a in assessed if a.history and a.history[0].get("round") == 0 and a.history[0].get("status") == "inconclusive"),
            "adversarially_verified": sum(1 for a in assessed if a.assessment_mode == "single-pass+adversarial"),
            "tokens": sum((a.cost.get("assessor") or {}).get("tokens_in", 0) + (a.cost.get("assessor") or {}).get("tokens_out", 0) for a in assessed),
            "model_calls": sum((a.cost.get("assessor") or {}).get("model_calls", 0) for a in assessed)}


def _agg(analyses: dict, stage: str, any_use: bool = False) -> dict:
    """Sum one stage over all findings. `any_use` counts a finding whose share of a batched call has tokens but whose own model-call count is 0."""
    out = {"model_calls": 0, "tool_calls": 0, "cache_hits": 0, "duplicate_calls": 0, "tokens_in": 0, "tokens_out": 0, "retries": 0, "omitted_chars": 0, "findings": 0}
    for a in analyses.values():
        c = a.cost.get(stage)
        if c and (c.get("model_calls") or (any_use and (c.get("tokens_in") or c.get("tokens_out")))):
            out["findings"] += 1
            for k in ("model_calls", "tool_calls", "cache_hits", "duplicate_calls", "tokens_in", "tokens_out", "retries", "omitted_chars"):
                out[k] += c.get(k, 0)
    return out


def usage_summary(meta: dict, findings: list[Finding], analyses: dict) -> dict:
    """Exact spend, from the provider-reported usage recorded on every finding as it happened (so it survives a resume)."""
    pf, cf, up = meta.get("prefilter_metrics", {}), meta.get("confidence_metrics", {}), meta.get("usage_prefilter", {})
    hyp, loc, ver = _agg(analyses, "hypothesis"), _agg(analyses, "hypothesis_local"), _agg(analyses, "verifier")
    asr = _agg(analyses, "assessor", any_use=True)
    qwen = {"findings": pf.get("input", 0), "model_calls": pf.get("model_calls", 0) + loc["model_calls"], "tool_calls": loc["tool_calls"],
            "tokens": up.get("tokens_in", 0) + up.get("tokens_out", 0) + loc["tokens_in"] + loc["tokens_out"], "local": True}
    clef = {"findings": cf.get("scored", 0), "model_calls": cf.get("scored", 0), "tool_calls": 0, "tokens": 0, "local": False}
    hy = {"findings": hyp["findings"], "model_calls": hyp["model_calls"], "tool_calls": hyp["tool_calls"], "cache_hits": hyp["cache_hits"],
          "tokens": hyp["tokens_in"] + hyp["tokens_out"], "tokens_in": hyp["tokens_in"], "tokens_out": hyp["tokens_out"]}
    vf = {"findings": ver["findings"], "model_calls": ver["model_calls"], "tool_calls": ver["tool_calls"], "cache_hits": ver["cache_hits"],
          "tokens": ver["tokens_in"] + ver["tokens_out"], "tokens_in": ver["tokens_in"], "tokens_out": ver["tokens_out"]}
    asx = {"findings": sum(1 for a in analyses.values() if (a.cost.get("assessor") or {}).get("tokens_in")), "model_calls": asr["model_calls"], "tool_calls": 0,
           "cache_hits": 0, "tokens": asr["tokens_in"] + asr["tokens_out"], "tokens_in": asr["tokens_in"], "tokens_out": asr["tokens_out"]}
    retries = hyp["retries"] + ver["retries"] + loc["retries"] + asr["retries"]
    hosted = hy["tokens"] + vf["tokens"] + asx["tokens"]
    total_tokens = hosted + qwen["tokens"]
    confirmed = sum(1 for f in findings if f.state == State.CONFIRMED.value)
    raw = sum((meta.get("scanner_report", {}).get("raw_counts") or {}).values()) or len(findings)
    candidates = sum(1 for a in analyses.values() if any((a.cost.get(k) or {}).get("model_calls") or (a.cost.get(k) or {}).get("tokens_in")
                                                         for k in ("hypothesis", "hypothesis_local", "assessor")))
    model_calls = qwen["model_calls"] + clef["model_calls"] + hy["model_calls"] + vf["model_calls"] + asx["model_calls"]
    tool_calls = hy["tool_calls"] + vf["tool_calls"] + loc["tool_calls"]
    ratio = lambda a, b: round(a / b, 1) if b else None
    return {
        "stages": {"qwen": qwen, "clef": clef, "assessor": asx, "hypothesis": hy, "verifier": vf}, "retry_calls": retries,
        "total": {"model_calls": model_calls, "tool_calls": tool_calls, "cache_hits": hy["cache_hits"] + vf["cache_hits"],
                  "tokens_in": hy["tokens_in"] + vf["tokens_in"] + asx["tokens_in"], "tokens_out": hy["tokens_out"] + vf["tokens_out"] + asx["tokens_out"],
                  "hosted_tokens": hosted,
                  "tokens_incl_local": total_tokens},
        "scanner_findings": raw, "ai_candidates": candidates, "confirmed": confirmed,
        "ratios": {"tokens_per_scanner_finding": ratio(hosted, raw), "tokens_per_ai_candidate": ratio(hosted, candidates),
                   "tool_calls_per_ai_candidate": ratio(tool_calls, candidates),
                   "model_calls_per_confirmed": ratio(hy["model_calls"] + vf["model_calls"] + asx["model_calls"], confirmed),
                   "tokens_per_confirmed": ratio(hosted, confirmed)},
        "runtime_seconds": round(sum((meta.get("stage_seconds") or {}).values()), 1), "budget": meta.get("run_budget"),
        "tiers": {str(t): sum(1 for a in analyses.values() if a.tier == t) for t in range(4)},
        "budget_exhausted_findings": sum(1 for a in analyses.values() if (a.failure or "").startswith("budget_exhausted")),
        "tool_cache": meta.get("tool_cache"),
        "repeated_material_not_re_sent_chars": hyp["omitted_chars"] + ver["omitted_chars"],
    }


def origin_metrics(findings: list[Finding], analyses: dict, meta: dict | None = None) -> dict:
    """Scanner-only, attack-surface-only and overlap, and what became of each. Counted over findings that were not dropped as duplicates
    (an absorbed nomination shows up on its primary as origin `scanner+attack_surface`)."""
    live = [f for f in findings if f.state != State.DROPPED.value]
    def kind(f: Finding) -> str:
        o = set(f.origins)
        if o == {ORIGIN_DISCOVERY}:
            return "ai_discovery_only"
        if ORIGIN_DISCOVERY in o:
            return "ai_discovery_and_other"
        return "both" if {ORIGIN_SCANNER, ORIGIN_SURFACE} <= o else "attack_surface_only" if o == {ORIGIN_SURFACE} else "scanner_only"
    out = {k: {"candidates": 0, "confirmed": 0, "confirmed_no_action": 0, "refuted": 0, "inconclusive": 0, "unverified": 0, "needs_review": 0, "direct": 0,
               "no_hypothesis": 0, "other": 0}
           for k in ("scanner_only", "attack_surface_only", "both", "ai_discovery_only", "ai_discovery_and_other")}
    for f in live:
        row = out[kind(f)]
        row["candidates"] += 1
        a = analyses.get(f.id)
        if a is not None and a.verification_status == "no_hypothesis":
            row["no_hypothesis"] += 1
        key = {State.CONFIRMED.value: "confirmed", State.CONFIRMED_NO_ACTION.value: "confirmed_no_action", State.REFUTED.value: "refuted", State.INCONCLUSIVE.value: "inconclusive", State.UNVERIFIED.value: "unverified", State.NEEDS_REVIEW.value: "needs_review",
               State.DIRECT_REPORT.value: "direct"}.get(f.state, "other")
        row[key] += 1
    dups = [f for f in findings if f.state == State.DROPPED.value and f.drop_reason == "DUPLICATE"]
    surface_dups = [f for f in dups if ORIGIN_SURFACE in f.origins]
    out["duplicates_removed"] = {"total": len(dups), "attack_surface_nominations": len(surface_dups)}
    out["surface"] = (meta or {}).get("surface_metrics")
    return out


def format_usage(m: dict) -> str:
    """The end-of-run cost summary, as printed by `repomap security --agentic` and written to the report."""
    u, o = m.get("usage") or {}, m.get("origins") or {}
    if not u:
        return ""
    st, tot, r = u["stages"], u["total"], u["ratios"]
    rows = ["stage        findings  model calls  tool calls      tokens",
            "-" * 55]
    for name, label in (("qwen", "Qwen (local)"), ("clef", "Clef"), ("assessor", "Assessor"), ("hypothesis", "Hypothesis"), ("verifier", "Verifier")):
        if name == "assessor" and not (st.get("assessor") or {}).get("model_calls"):
            continue                                        # only a lean run has this stage
        s = st[name]
        rows.append(f"{label:<12}{s['findings']:>8}{s['model_calls']:>13}{s['tool_calls']:>12}{(s['tokens'] or 0):>12,}")
    rows.append(f"{'Retries':<12}{'':>8}{u['retry_calls']:>13}")
    rows.append(f"{'Total':<12}{'':>8}{tot['model_calls']:>13}{tot['tool_calls']:>12}{tot['hosted_tokens']:>12,}   (hosted-model tokens; local Qwen excluded)")
    b = u.get("budget") or {}
    lines = [f"scanner findings: {u['scanner_findings']}   AI candidates: {u['ai_candidates']}   confirmed: {u['confirmed']}", *rows,
             f"tokens: {tot['tokens_in']:,} in / {tot['tokens_out']:,} out   cache hits: {tot['cache_hits']}   runtime: {u['runtime_seconds']}s",
             f"tokens/scanner finding {r['tokens_per_scanner_finding']}  tokens/AI candidate {r['tokens_per_ai_candidate']}  tool calls/AI candidate "
             f"{r['tool_calls_per_ai_candidate']}  model calls/confirmed {r['model_calls_per_confirmed']}  tokens/confirmed {r['tokens_per_confirmed']}",
             "budget: " + (f"{b.get('used', 0):,} of {b['limit']:,} hosted tokens used" + (" - EXHAUSTED: " + b.get("reason", "") if b.get("exhausted") else "")
                           if b.get("limit") else f"{b.get('used', 0):,} hosted tokens used (no run limit)")]
    acc = m.get("accounting") or {}
    if acc.get("hosted") and acc["hosted"]["calls"]:
        h = acc["hosted"]
        cached = "not reported by the provider" if h["cached_in"] is None else f"{h['cached_in']:,} cached"
        lines.append(f"accounting: {h['calls']} hosted provider call(s) incl. retries, {h['tokens_in']:,} in ({cached}) / {h['tokens_out']:,} out, {h['seconds']}s in calls; "
                     f"per candidate p50 {acc.get('candidate_tokens_p50')} tokens / {acc.get('candidate_seconds_p50')}s, p95 {acc.get('candidate_tokens_p95')} tokens / {acc.get('candidate_seconds_p95')}s")
    vc = m.get("verdict_cache") or {}
    if vc.get("enabled"):
        lines.append(f"verdict cache: {vc['hits']} hit(s), {vc['misses']} miss(es), {vc['stored']} stored; {vc.get('tokens_not_re_spent_in_this_report', 0):,} tokens not re-spent")
    if o:
        so, ao, bo = o["scanner_only"], o["attack_surface_only"], o["both"]
        lines.append(f"origin: scanner-only {so['candidates']} ({so['confirmed']} confirmed) | attack-surface-only {ao['candidates']} "
                     f"({ao['confirmed']} confirmed, {ao['no_hypothesis']} examined and found nothing) | both {bo['candidates']} ({bo['confirmed']} confirmed)"
                     f" | duplicates removed {o['duplicates_removed']['total']}")
    return "\n".join(lines)
