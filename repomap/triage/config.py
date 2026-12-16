"""Model and threshold configuration for the triage pipeline.

Nothing in the pipeline hard-codes a model. Each stage names a (provider, model) pair; a YAML file sets them, and
environment variables override the file. The defaults below are the documented production layout:

    models:
      prefilter:    {provider: ollama, model: qwen2.5:7b}
      confidence:   {provider: clef,   model: clef-flash-9b}
      hypothesis:   {primary: {provider: openai, model: gpt-5.6-luna}, fallback: {provider: ollama, model: qwen2.5:7b}}
      verification: {provider: openai, model: gpt-5.6-sol}

Environment overrides (provider / model):  REPOMAP_PREFILTER_{PROVIDER,MODEL}, REPOMAP_CONFIDENCE_{...},
REPOMAP_HYPOTHESIS_{...}, REPOMAP_HYPOTHESIS_FALLBACK_{...}, REPOMAP_VERIFICATION_{...}; thresholds CLEF_LOW_THRESHOLD and
CLEF_HIGH_THRESHOLD. Providers are: ollama, openai (also serves a Portkey key), anthropic, gemini, groq, cloudflare, pool, clef,
claude-code (the Claude Code app on a subscription, model `sonnet` / `opus` / a full id) and none (the stage is turned off).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path

PROVIDERS = ("ollama", "openai", "anthropic", "gemini", "groq", "cloudflare", "pool", "clef", "claude-code", "none")


@dataclass(frozen=True)
class ModelSpec:
    provider: str
    model: str
    rpm: int | None = None          # requests per minute this model may be sent (a free-tier key: set it); None or 0 = no client-side limit

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"


@dataclass
class Thresholds:
    """Clef confidence thresholds. None until calibrated: the pipeline refuses to skip investigation on an
    uncalibrated threshold (see `Clef routing`), and logs every score so a threshold can be chosen from data."""
    clef_low: float | None = None
    clef_high: float | None = None
    qwen_min_confidence: float = 0.6       # a Step-3 answer from the local model below this escalates to the hosted one
    max_verification_rounds: int = 2        # verification rounds per finding: hypothesis -> verdict -> (one targeted re-look -> verdict)
    max_hypothesis_tool_calls: int = 8      # the ceiling for a tier-3 finding; lower tiers get less (tier_tool_calls)
    max_hypothesis_turns: int = 8
    max_summary_lines: int = 80
    max_function_summaries: int = 300
    max_verifier_attempts: int = 2          # tries per verification round before a finding ends INCONCLUSIVE for want of a verdict
    max_investigations: int | None = None   # cap on findings sent to the hypothesis/verifier stages (cost guard); overflow is reported, not dropped
    direct_categories: tuple = ("secret",)    # categories that may be reported straight from a high Clef score + sanity check
    secret_min_entropy: float = 3.0
    secret_min_length: int = 8
    # --- cost controls (none of these changes WHAT is analysed, only how much one analysis may spend) ------------------------------
    max_verifier_tool_calls: int = 6        # the verifier attacks a compact claim; it does not rediscover the vulnerability
    max_verifier_turns: int = 8
    max_model_calls_per_finding: int = 24   # hypothesis + verifier turns for one finding, all rounds; exceeding it ends it INCONCLUSIVE
    max_tokens_per_finding: int = 120000    # hosted-model tokens (in + out) one finding may use, all rounds
    high_extra_rounds: int = 1              # a critical or high finding gets this many more verification rounds before it may end inconclusive
    high_budget_multiplier: float = 1.5     # ... and this multiple of the per-finding token and model-call caps (a severe finding is worth deciding)
    max_run_tokens: int | None = 2000000    # hosted-model tokens the whole run may use; None = unlimited. Exhausting it stops NEW investigations
    run_token_reserve: int = 25000          # tokens that must remain to START another investigation (an estimate of its cost)
    max_read_lines: int = 100               # lines one read_file call may return
    max_tool_result_chars: int = 3500       # characters one tool result may return to a model
    max_verification_evidence: int = 8      # evidence items in the packet handed to the verifier
    tier_tool_calls: dict = field(default_factory=lambda: {"0": [2, 2], "1": [5, 3], "2": [8, 4], "3": [10, 6]})   # tier -> [hypothesis, verifier]
    local_first_tiers: tuple = ()           # tiers tried on the local model first (escalated when weak). Off by default: a local tool loop takes
                                            # minutes per finding on modest hardware, so it saves tokens but costs wall-clock time
    summary_min_tier: int = 2               # the local model summarises a finding's function only for tier >= this (a tier 0/1 finding is its own context)
    # Notices that carry no security consequence on their own. They are LOGGED (state LOW_PRIORITY, with the reason), never silently dropped, and
    # never sent to the hosted models. Empty the tuple to investigate them anyway. Measured on a reviewed benchmark repository: 15 of 65 investigated
    # findings were of these families and every one was refuted after about 57k tokens each.
    low_value_families: tuple = ("assert-used", "dangerous-subprocess-import", "dangerous-import", "swallowed-exception")
    low_value_max_severity: str = "low"
    escalate_severities: tuple = ("critical",)   # a tier-0/1 finding of this severity goes straight to the hosted model
    # --- further budgets (0 / None = off) -------------------------------------------------------------------------------------------
    max_tool_calls_per_finding: int = 0     # tool calls one finding may use across the hypothesis and verifier, all rounds
    max_run_seconds: int | None = None      # wall-clock seconds after which no NEW investigation starts; unfinished findings are reported UNVERIFIED with the reason
    max_pr_tokens: int | None = None        # hosted tokens a scoped (pull-request / --changed-since) run may use; tightens max_run_tokens for such runs
    compact_prompts: bool = False           # shorter system prompts for the hypothesis and verifier agents (same rules, fewer repeated tokens per turn)
    evidence_ledger: bool = False           # never re-send lines or search hits the model has already been shown; stop an investigation that only repeats itself (ledger.py)
    skip_info_notices: bool = False         # lean: scanner findings of severity "info" are logged as low priority instead of costing a model investigation
    prefetch_guard_search: bool = False     # lean: the verifier is handed a deterministic search of the flagged file for guards, so it can decide in one turn
    stale_turns_limit: int = 2              # consecutive turns that taught nothing new before the agent is told to answer, and stopped if it asks for more
    # --- per-location verification of grouped root-cause findings (Gap G1) -----------------------------------------------------
    per_location_verification: bool = False  # OFF by default: when on, every affected location of a GROUPABLE group keeps its own evidence and
                                             # verification status (precision.group_repeatable + per_location.py), instead of only the representative being verified
    max_location_model_calls: int = 3        # bounded extra verifier calls one grouped finding may spend validating materially-different siblings (0 = deterministic only)


@dataclass
class SurfaceConfig:
    """Attack-surface-driven hypotheses: RepoMap's own surface map nominates places for the hypothesis agent to examine, in addition to
    what scanners report. Bounded on every axis; off by default because it adds model cost that is not tied to a scanner finding."""
    enabled: bool = False
    max_attack_surfaces: int = 40           # candidates carried into the pipeline after ranking
    max_hypotheses: int = 12                # candidates that may reach the hypothesis agent
    max_per_category: int = 4               # ... of any one category (ssrf, sqli, authorization, ...)
    max_per_file: int = 3                   # candidates from one file (ten sinks in one wrapper are one question, not ten)
    min_risk: int = 3                       # RepoMap surface risk (0..5) a surface needs to be considered
    token_budget: int = 300000              # hosted tokens the attack-surface investigations may use in total
    categories: tuple = ("sql", "command_injection", "ssrf", "file_path", "deserialization", "xss", "authorization", "authentication")


@dataclass
class DiscoveryConfig:
    """AI discovery (discovery.py): the hypothesis model audits the riskiest functions directly against OWASP Top 10, OWASP LLM Top 10 and
    CWE Top 25, with no scanner pointing at them, and every cited proposal goes to the verifier. Off by default: it adds model cost that no
    scanner finding asked for. A pull-request run audits the changed functions and their callers; a full run audits every unit up to max_units."""
    enabled: bool = False
    max_units: int = 60                     # units audited in one run, riskiest first (a resumed run continues where it stopped)
    max_share: float = 0.5                  # share of the run's token budget discovery may use, so verification always has the rest
    cache: bool = True                      # reuse a unit's answer while its code, its callees, the checklist and the model are unchanged


@dataclass
class LeanConfig:
    """The lean profile: findings that are their own evidence (tier 0) or a local code issue (tier 1) are assessed in SMALL BATCHES by one model call
    that sees the flagged function and the program's deterministic checks, with no tool loop. Only what that pass cannot settle is escalated to the
    full hypothesis/verification pipeline, and only while the run's token budget lasts. Assessed this way a finding is not adversarially verified, and
    the report says so (`assessment_mode`). Off by default."""
    enabled: bool = False
    tiers: tuple = (0, 1)                   # which complexity tiers the single pass may PROPOSE a verdict for. Tier 0 = the finding is its own evidence; it may also settle it.
                                            # Tier 1 = a local flow (injection, SSRF, XSS): a pass without tools cannot trace callers (measured: it confirmed an os.execv
                                            # call the tool-using verifier had correctly refuted), so for these tiers it only PROPOSES: see tool_verified_tiers
    tool_verified_tiers: tuple = (1,)       # a single-pass CONFIRMATION in these tiers always goes to the tool-using adversarial verifier, and a single-pass refutation is
                                            # never accepted (it is escalated to the full pipeline), whatever the severity
    batch_size: int = 5                     # findings per model call
    context_lines: int = 40                 # lines of the flagged function each finding shows the model
    refute_min_confidence: float = 0.8      # a single-pass refutation below this is not accepted: the finding is escalated
    adversarial_min_severity: str = "high"   # a single-pass CONFIRMATION at or above this severity still goes to the adversarial verifier
    assessor: str = "verification"          # which configured model makes the single pass: "verification" (an independent model) or "hypothesis"
    escalate: bool = True                   # send what the single pass cannot settle to the full pipeline (while the budget lasts)


#: What `profile: lean` changes, applied only where the setting is still the default (an explicit setting always wins). The run budget is the point:
#: the pipeline spends it on the highest-value work first and reports the rest as unverified, never as clean.
LEAN_THRESHOLDS = {"max_run_tokens": 300000, "run_token_reserve": 12000, "max_verification_rounds": 1, "max_hypothesis_turns": 5,
                   "max_verifier_turns": 4, "max_read_lines": 60, "max_tool_result_chars": 2500, "max_tokens_per_finding": 40000,
                   "max_model_calls_per_finding": 12, "max_tool_calls_per_finding": 14, "compact_prompts": True, "evidence_ledger": True,
                   "tier_tool_calls": {"0": [2, 2], "1": [4, 2], "2": [4, 2], "3": [5, 3]}, "skip_info_notices": True, "prefetch_guard_search": True}


@dataclass
class CacheConfig:
    """Reuse of finished model verdicts between runs (see cache.py). `enabled: None` means automatic: on for the lean profile, off otherwise."""
    enabled: bool | None = None
    dir: str | None = None                  # default: `_cache` inside the triage output directory; point it at a shared directory to reuse across checkouts or CI jobs


@dataclass
class TriageConfig:
    prefilter: ModelSpec = ModelSpec("ollama", "qwen2.5:7b")
    confidence: ModelSpec = ModelSpec("clef", "clef-flash-9b")
    hypothesis: ModelSpec = ModelSpec("openai", "gpt-5.6-luna")
    hypothesis_fallback: ModelSpec | None = ModelSpec("ollama", "qwen2.5:7b")
    verification: ModelSpec = ModelSpec("openai", "gpt-5.6-sol")
    thresholds: Thresholds = field(default_factory=Thresholds)
    semgrep_config: tuple[str, ...] = ()
    scanners: tuple[str, ...] = ("semgrep", "bandit", "gitleaks", "checkov", "shellcheck", "repomap")
    scanner_selection: str = "auto"         # auto: run only the scanners that can find something in this repository's stack (see stack.py); all: run every one
    scanners_explicit: bool = False         # a person named the scanners (config or --scanners): they are run exactly as named
    history: bool = True                    # also scan git history for secrets. ON: a committed-then-deleted credential is invisible to a working-tree scan,
                                            # and that is often the most severe finding. Turn off for a huge repository with `history: false` or --no-history
    attack_surface: SurfaceConfig = field(default_factory=SurfaceConfig)
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    parallel: int = 4                       # findings investigated at once (the hosted stages; tokens are unchanged, wall-clock time drops)
    hypothesis_simple: ModelSpec | None = None   # optional cheaper hosted model for tier 0/1 findings (None: the local model, then the primary)
    profile: str = "standard"               # standard | lean (see LeanConfig)
    lean: LeanConfig = field(default_factory=LeanConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)

    @property
    def verdict_cache_enabled(self) -> bool:
        return self.cache.enabled if self.cache.enabled is not None else self.lean.enabled

    def models_as_dict(self) -> dict:
        return {"prefilter": self.prefilter.label, "confidence": self.confidence.label, "hypothesis": self.hypothesis.label,
                "hypothesis_fallback": self.hypothesis_fallback.label if self.hypothesis_fallback else None,
                "verification": self.verification.label}


class ConfigError(ValueError):
    pass


PROFILES = ("standard", "lean")


def apply_profile(cfg: TriageConfig, name: str) -> TriageConfig:
    """Switch on a cost profile. `lean` turns the single-pass assessment on and tightens the budgets that are still at their defaults."""
    name = (name or "standard").lower()
    if name not in PROFILES:
        raise ConfigError(f"unknown profile {name!r} (use {', '.join(PROFILES)})")
    cfg.profile = name
    if name == "lean":
        cfg.lean.enabled = True
        base = Thresholds()
        for k, v in LEAN_THRESHOLDS.items():
            if getattr(cfg.thresholds, k) == getattr(base, k):
                setattr(cfg.thresholds, k, dict(v) if isinstance(v, dict) else v)
    return cfg


def _spec(d, where: str, base: ModelSpec | None) -> ModelSpec | None:
    if d is None:
        return base
    if not isinstance(d, dict) or "model" not in d:
        raise ConfigError(f"{where}: expected {{provider, model}}")
    provider = str(d.get("provider") or (base.provider if base else "")).lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"{where}: unknown provider {provider!r} (use {', '.join(PROVIDERS)})")
    return ModelSpec(provider, str(d["model"]), int(d["rpm"]) if d.get("rpm") else (base.rpm if base else None))


def _env_spec(env, prefix: str, base: ModelSpec | None) -> ModelSpec | None:
    prov, model = env.get(f"{prefix}_PROVIDER"), env.get(f"{prefix}_MODEL")
    if not prov and not model:
        return base
    provider = (prov or (base.provider if base else "")).lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"{prefix}_PROVIDER: unknown provider {provider!r}")
    if not (model or base):
        raise ConfigError(f"{prefix}_MODEL is required when {prefix}_PROVIDER is set without a configured model")
    return ModelSpec(provider, model or base.model)


def _float(v, name: str) -> float | None:
    if v in (None, ""):
        return None
    try:
        return float(v)
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{name}: {v!r} is not a number") from e


def load_config(path: Path | str | None = None, env=None) -> TriageConfig:
    """Defaults, then the YAML file (if given or found), then environment variables."""
    env = os.environ if env is None else env
    cfg = TriageConfig()
    candidates = [Path(path)] if path else [Path("repomap.triage.yaml"), Path.home() / ".repomap" / "triage.yaml"]
    doc: dict = {}
    for c in candidates:
        if c.is_file():
            import yaml
            doc = yaml.safe_load(c.read_text("utf-8")) or {}
            break
        if path:
            raise ConfigError(f"config file not found: {c}")
    models = doc.get("models") or {}
    hyp = models.get("hypothesis") or {}
    cfg.prefilter = _spec(models.get("prefilter"), "models.prefilter", cfg.prefilter)
    cfg.confidence = _spec(models.get("confidence"), "models.confidence", cfg.confidence)
    cfg.hypothesis = _spec(hyp.get("primary"), "models.hypothesis.primary", cfg.hypothesis)
    if "fallback" in hyp:
        cfg.hypothesis_fallback = _spec(hyp["fallback"], "models.hypothesis.fallback", None)
    cfg.verification = _spec(models.get("verification"), "models.verification", cfg.verification)
    t = doc.get("thresholds") or {}
    for f in fields(Thresholds):
        if f.name not in t:
            continue
        v = t[f.name]
        if f.name in ("direct_categories", "local_first_tiers", "escalate_severities", "low_value_families"):
            conv = int if f.name == "local_first_tiers" else str
            setattr(cfg.thresholds, f.name, tuple(conv(x) for x in (v or ())))
        elif f.name == "tier_tool_calls":
            merged = {**cfg.thresholds.tier_tool_calls, **{str(k): [int(x) for x in val] for k, val in (v or {}).items()}}
            setattr(cfg.thresholds, f.name, merged)
        elif f.name in ("max_run_tokens", "max_run_seconds", "max_pr_tokens"):
            setattr(cfg.thresholds, f.name, None if v in (None, "", 0) else int(v))
        elif f.name in ("compact_prompts", "evidence_ledger", "per_location_verification"):
            setattr(cfg.thresholds, f.name, bool(v))
        elif f.name.startswith(("clef", "qwen", "secret_min_entropy", "high_budget_multiplier")):
            setattr(cfg.thresholds, f.name, _float(v, f"thresholds.{f.name}"))
        else:
            setattr(cfg.thresholds, f.name, int(v))
    sg = doc.get("semgrep_config") or ()
    cfg.semgrep_config = tuple(c.strip() for c in sg.split(",") if c.strip()) if isinstance(sg, str) else tuple(sg)   # registry | local | path(s)
    cfg.scanners = tuple(doc.get("scanners") or cfg.scanners)
    cfg.scanners_explicit = bool(doc.get("scanners"))
    cfg.scanner_selection = str(doc.get("scanner_selection", cfg.scanner_selection)).lower()
    if cfg.scanner_selection not in ("auto", "all"):
        raise ConfigError("scanner_selection must be 'auto' or 'all'")
    cfg.history = bool(doc.get("history", cfg.history))
    cfg.parallel = max(1, int(doc.get("parallel", cfg.parallel)))
    if hyp.get("simple"):
        cfg.hypothesis_simple = _spec(hyp["simple"], "models.hypothesis.simple", None)
    s = doc.get("attack_surface") or {}
    for f in fields(SurfaceConfig):
        if f.name not in s:
            continue
        v = s[f.name]
        setattr(cfg.attack_surface, f.name, bool(v) if f.name == "enabled" else tuple(str(x) for x in (v or ())) if f.name == "categories" else int(v))
    if str(env.get("REPOMAP_ATTACK_SURFACE", "")).lower() in ("1", "true", "yes", "on"):
        cfg.attack_surface.enabled = True
    dc = doc.get("discovery") or {}
    for f in fields(DiscoveryConfig):
        if f.name in dc:
            v = dc[f.name]
            setattr(cfg.discovery, f.name, bool(v) if f.name in ("enabled", "cache") else float(v) if f.name == "max_share" else int(v))
    if str(env.get("REPOMAP_DISCOVERY", "")).lower() in ("1", "true", "yes", "on"):
        cfg.discovery.enabled = True
    if str(env.get("REPOMAP_PER_LOCATION", "")).lower() in ("1", "true", "yes", "on"):
        cfg.thresholds.per_location_verification = True
    if not 0.0 < cfg.discovery.max_share <= 1.0:
        raise ConfigError("discovery.max_share must be between 0 and 1")
    ca = doc.get("cache") or {}
    if "enabled" in ca:
        cfg.cache.enabled = None if ca["enabled"] is None else bool(ca["enabled"])
    if ca.get("dir"):
        cfg.cache.dir = str(ca["dir"])
    if env.get("REPOMAP_VERDICT_CACHE"):
        cfg.cache.enabled = str(env["REPOMAP_VERDICT_CACHE"]).lower() in ("1", "true", "yes", "on")
    if env.get("REPOMAP_VERDICT_CACHE_DIR"):
        cfg.cache.dir = env["REPOMAP_VERDICT_CACHE_DIR"]
    ln = doc.get("lean") or {}
    for f in fields(LeanConfig):
        if f.name not in ln:
            continue
        v = ln[f.name]
        setattr(cfg.lean, f.name, bool(v) if f.name in ("enabled", "escalate") else tuple(int(x) for x in (v or ())) if f.name == "tiers"
                else float(v) if f.name == "refute_min_confidence" else str(v) if f.name in ("adversarial_min_severity", "assessor") else int(v))
    if cfg.lean.assessor not in ("verification", "hypothesis"):
        raise ConfigError("lean.assessor must be 'verification' or 'hypothesis'")
    profile = str(env.get("REPOMAP_PROFILE") or doc.get("profile") or ("lean" if cfg.lean.enabled else "standard"))
    if env.get("REPOMAP_RUN_TOKEN_BUDGET"):
        cfg.thresholds.max_run_tokens = int(env["REPOMAP_RUN_TOKEN_BUDGET"])
    # environment wins over the file
    cfg.prefilter = _env_spec(env, "REPOMAP_PREFILTER", cfg.prefilter)
    cfg.confidence = _env_spec(env, "REPOMAP_CONFIDENCE", cfg.confidence)
    cfg.hypothesis = _env_spec(env, "REPOMAP_HYPOTHESIS", cfg.hypothesis)
    cfg.hypothesis_fallback = _env_spec(env, "REPOMAP_HYPOTHESIS_FALLBACK", cfg.hypothesis_fallback)
    cfg.verification = _env_spec(env, "REPOMAP_VERIFICATION", cfg.verification)
    if env.get("CLEF_LOW_THRESHOLD"):
        cfg.thresholds.clef_low = _float(env["CLEF_LOW_THRESHOLD"], "CLEF_LOW_THRESHOLD")
    if env.get("CLEF_HIGH_THRESHOLD"):
        cfg.thresholds.clef_high = _float(env["CLEF_HIGH_THRESHOLD"], "CLEF_HIGH_THRESHOLD")
    lo, hi = cfg.thresholds.clef_low, cfg.thresholds.clef_high
    if lo is not None and hi is not None and not 0.0 <= lo <= hi <= 1.0:
        raise ConfigError(f"thresholds must satisfy 0 <= clef_low ({lo}) <= clef_high ({hi}) <= 1")
    if env.get("REPOMAP_SEMGREP_CONFIG"):
        cfg.semgrep_config = tuple(c.strip() for c in env["REPOMAP_SEMGREP_CONFIG"].split(",") if c.strip())
    apply_profile(cfg, profile)
    if env.get("REPOMAP_RUN_TOKEN_BUDGET"):
        cfg.thresholds.max_run_tokens = int(env["REPOMAP_RUN_TOKEN_BUDGET"])
    return cfg
