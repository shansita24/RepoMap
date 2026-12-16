"""The one finding schema every stage of the triage pipeline reads and writes.

A scanner finding becomes a `Finding` (immutable facts about what a scanner reported and where). Later stages add a
`FindingAnalysis` (what each stage concluded and which model said so). Nothing downstream invents its own shape:
scanners and models are adapted *into* these dataclasses, and the report layer only renders them.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field, fields
from enum import Enum


class State(str, Enum):
    """Lifecycle of one finding. Persisted after every stage so a crash resumes from the last completed one."""
    SCANNER_FOUND = "SCANNER_FOUND"
    PREFILTERED = "PREFILTERED"
    CLEF_SCORED = "CLEF_SCORED"
    HYPOTHESIS_PENDING = "HYPOTHESIS_PENDING"
    HYPOTHESIS_CREATED = "HYPOTHESIS_CREATED"
    VERIFICATION_PENDING = "VERIFICATION_PENDING"
    CONFIRMED = "CONFIRMED"
    CONFIRMED_NO_ACTION = "CONFIRMED_NO_ACTION"   # the verifier confirmed the behaviour but found it needs no change (an accepted, documented or compensated risk), with the reason
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"       # the verifier looked and could not decide, after its rounds: genuine uncertainty
    UNVERIFIED = "UNVERIFIED"           # NO verdict was obtained (no model, an outage, a spent quota or budget, a malformed reply): not investigated, not clean
    NEEDS_REVIEW = "NEEDS_REVIEW"       # a refutation was attempted but its evidence did not hold up: the finding stays open and a person should look
    DIRECT_REPORT = "DIRECT_REPORT"
    DROPPED = "DROPPED"                 # removed by the pre-filter (test/vendored/generated code, true duplicate)
    LOW_PRIORITY = "LOW_PRIORITY"       # scored not exploitable: logged, not investigated


TERMINAL = {State.CONFIRMED, State.CONFIRMED_NO_ACTION, State.REFUTED, State.INCONCLUSIVE, State.UNVERIFIED, State.NEEDS_REVIEW, State.DIRECT_REPORT, State.DROPPED, State.LOW_PRIORITY}
#: Everything that is not decided "clean" is reportable. Only REFUTED (with evidence that held up), DROPPED and LOW_PRIORITY leave the report, and each of those
#: keeps its reason in the run record. An unverified or inconclusive finding is never turned into a clean result.
REPORTABLE = {State.CONFIRMED, State.CONFIRMED_NO_ACTION, State.INCONCLUSIVE, State.UNVERIFIED, State.NEEDS_REVIEW, State.DIRECT_REPORT}

#: where a finding came from. A scanner reported it, or RepoMap's attack-surface map nominated it for the hypothesis agent to examine
#: (there is then no scanner behind it). A finding both found keeps both, which is how "scanner-only / agent-only / overlap" is measured.
ORIGIN_SCANNER = "scanner"
ORIGIN_SURFACE = "attack_surface"
ORIGIN_DISCOVERY = "ai_discovery"                 # proposed by the AI discovery stage (discovery.py) with no scanner behind it
SURFACE_SCANNER = ORIGIN_SURFACE                  # the pseudo-scanner name carried by an attack-surface candidate

#: Version of the FindingAnalysis record shape (Gap G5). 1 = every field through `cost`; 2 adds `affected_locations`,
#: which is empty for an ordinary finding, so a version-1 record round-trips as a version-2 one with no locations.
SCHEMA_VERSION = 2

#: Version of the Finding record shape (Gap G5), the scanner-side companion to SCHEMA_VERSION above. Same story, same
#: bump rule: increment when a field's MEANING changes, not merely when a new optional field is added (a new field with
#: a safe default round-trips an old record unchanged via Finding.from_dict). 1 = the current shape, including the
#: first-class `fingerprint` (see `logical_fingerprint`). An old record with no `schema_version` loads as version 1.
FINDING_SCHEMA_VERSION = 1

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("secret", "injection", "sql-injection", "command-injection", "xss", "path-traversal", "ssrf", "deserialization",
              "crypto", "authentication", "authorization", "configuration", "dependency", "error-handling", "dos", "other")


def normalize_severity(s: str | None) -> str:
    s = (s or "").strip().lower()
    return {"error": "high", "warning": "medium", "note": "low", "informational": "info", "moderate": "medium",
            "severe": "high"}.get(s, s if s in SEVERITIES else "medium")


def normalize_confidence(c: str | float | None) -> str:
    """Scanner confidence as low | medium | high (scanners say HIGH/MEDIUM/LOW, or give nothing)."""
    if isinstance(c, (int, float)):
        return "high" if c >= 0.75 else "medium" if c >= 0.4 else "low"
    c = (c or "").strip().lower()
    return c if c in ("low", "medium", "high") else "medium"


@dataclass
class Finding:
    scanner: str                              # semgrep | bandit | gitleaks
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    file: str                                 # repository-relative, forward slashes
    line_start: int
    line_end: int
    message: str
    snippet: str = ""                         # the code at the location, secrets already redacted
    function_name: str = ""
    repository: str = ""
    metadata: dict = field(default_factory=dict)
    provenance: list = field(default_factory=list)      # other scanner hits folded into this one: {scanner, rule_id, ...}
    state: str = State.SCANNER_FOUND.value
    id: str = ""
    # --- the canonical fields every detector fills, native or external (Phase 7) ----------------------------------------------
    column: int = 0                                     # 1-based, 0 when the detector does not report one
    cwe: str = ""
    owasp: str = ""
    evidence: list = field(default_factory=list)        # "file:line - note" strings the detector produced (a taint path, a source line)
    fingerprint: str = ""                               # stable key of the logical issue (see `logical_fingerprint`), not of one report of it
    engines: list = field(default_factory=list)         # every engine that reported this logical finding, e.g. ["semgrep", "repomap"]
    confidence_score: float | None = None               # the detector's own numeric confidence, when it has one
    drop_reason: str = ""                               # machine-readable code when a stage removed this finding (see DROP_REASONS)
    origins: list = field(default_factory=list)         # how this logical finding was discovered: "scanner" and/or "attack_surface"
    schema_version: int = FINDING_SCHEMA_VERSION        # the finding-record shape (G5): see FINDING_SCHEMA_VERSION. An old record with no value loads as its default.

    @property
    def normalized_location(self) -> str:
        return f"{self.file}:{self.line_start}-{self.line_end}"

    def __post_init__(self):
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_confidence(self.confidence)
        self.file = (self.file or "").replace("\\", "/")
        if self.file.startswith("./"):
            self.file = self.file[2:]
        self.line_start = int(self.line_start or 0)
        self.line_end = int(self.line_end or self.line_start)
        if not self.id:
            self.id = finding_id(self.scanner, self.rule_id, self.file, self.line_start, self.line_end)
        if not self.engines:
            self.engines = [self.scanner]
        if not self.origins:
            self.origins = [ORIGIN_SURFACE if self.scanner == ORIGIN_SURFACE else ORIGIN_SCANNER]
        if not self.fingerprint:
            self.fingerprint = logical_fingerprint(self)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["normalized_location"] = self.normalized_location
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


#: every reason a finding can leave the pipeline before investigation. Nothing is dropped without one of these on the record.
DROP_REASONS = {
    "FILTERED_TEST": "the finding sits in test code",
    "FILTERED_VENDOR": "the finding sits in vendored or third-party code",
    "FILTERED_GENERATED": "the finding sits in generated or minified code",
    "FILTERED_NON_PRODUCTION": "the finding sits in documentation, examples, fixtures or build output that does not ship",
    "DUPLICATE": "the same logical issue was reported by another detector; its evidence is kept as provenance on the primary",
    "INVALID_LOCATION": "the finding points at a file or line that does not exist in the repository",
    "UNSUPPORTED_FILE": "the finding is in a file type the pipeline cannot read",
    "LOW_VALUE_ARTIFACT": "an informational finding with no security consequence (for example OS metadata files)",
    "NOT_SELECTED": "the finding is not among those this run was asked to investigate (--only)",
    "GROUPED": "the same repeatable defect as another finding; it is investigated once, at the representative, and listed with its locations",
    "OUT_OF_SCOPE": "the finding is in a file this run was not asked to review (a branch or pull-request run reviews the files it changed)",
    "PRE_EXISTING": "the finding is already present at the merge base and this pull request does not make it worse: it is not this change's to fix",
    "FRAMEWORK_MISMATCH": "the rule is written for a framework the repository does not use (for example a Django rule on a Flask project)",
    "GUARD_PRESENT": "the control the rule says is missing is present next to the flagged code",
}


def logical_fingerprint(f: "Finding") -> str:
    """A stable key for the LOGICAL issue, so the same defect reported by Semgrep, Bandit and RepoMap shares one fingerprint while two
    different defects on neighbouring lines do not. It is built from what the issue IS, not from where one tool happened to put a line
    number: the file, the normalised category, the CWE (or, failing that, the rule family) and the sink/source when a detector gave
    them. Two findings with the same fingerprint may still be different issues if they sit far apart: the pipeline's dedup also
    requires the locations to overlap."""
    from .families import rule_family
    family = rule_family(f.scanner, f.rule_id, f.category)
    anchor = f.metadata.get("sink") or f.metadata.get("source") or ""
    key = "|".join([f.file, family, (f.cwe or "").upper(), str(anchor)])
    return "lfp_" + hashlib.sha1(key.encode()).hexdigest()[:12]


def finding_id(scanner: str, rule_id: str, file: str, start: int, end: int) -> str:
    key = f"{scanner}|{rule_id}|{file}|{start}|{end}"
    return "fnd_" + hashlib.sha1(key.encode()).hexdigest()[:12]


@dataclass
class ModelRouting:
    """Which model actually served each stage. Never the model that was merely requested."""
    prefilter_model: str = ""
    confidence_model: str = ""
    hypothesis_model: str = ""
    verification_model: str = ""
    fallback_used: bool = False                 # the configured primary was unavailable and the fallback model served
    hypothesis_route: str = ""                  # luna | qwen-simple | luna-after-qwen | qwen-fallback
    escalated: bool = False                     # a local-model answer was rejected and the hosted model redid it
    notes: list = field(default_factory=list)


@dataclass
class FindingAnalysis:
    finding_id: str
    exploitable: bool | None = None
    exploitability_confidence: float | None = None
    reasoning: str = ""
    hypothesis: dict = field(default_factory=dict)       # vulnerability_type, root_cause, attack_path, ...
    evidence: list = field(default_factory=list)
    counter_evidence: list = field(default_factory=list)
    verification_status: str = ""                        # confirmed | refuted | inconclusive
    verifier_reasoning: str = ""
    missing_information: list = field(default_factory=list)
    remediation: str = ""
    prefilter: dict = field(default_factory=dict)        # keep / classification / reason / function summary / cluster
    clef: dict = field(default_factory=dict)             # the raw confidence decision, kept for threshold calibration
    rounds: int = 0
    history: list = field(default_factory=list)          # one entry per verification round (status, missing information, ...)
    verifier_failures: int = 0                          # verification attempts that produced no verdict (an outage, an empty or malformed reply)
    failure: str = ""                                  # why a finding ended INCONCLUSIVE without a verdict (outage, malformed, ...)
    routing: ModelRouting = field(default_factory=ModelRouting)
    state: str = State.SCANNER_FOUND.value
    direct_report: bool = False
    by_design: bool = False                              # the flaw IS the exercise of an intentionally vulnerable project (see precision.py)
    by_design_reason: str = ""
    facts: list = field(default_factory=list)            # deterministic checks read from the repository (facts.py): objective evidence, not a verdict
    logic_version: str = ""                              # the verification logic that produced the current model verdict (stale when it differs from the code's)
    superseded: list = field(default_factory=list)       # earlier verdicts discarded by an explicit --rerun: kept, never silently rewritten
    needs_review_reason: str = ""
    no_action_reason: str = ""                           # CONFIRMED_NO_ACTION: why the confirmed behaviour needs no change
    inconclusive_reason: str = ""                        # INCONCLUSIVE / UNVERIFIED: why no decision was reached, always set
    verified_severity: str = ""                          # the severity the verifier assessed from the impact it confirmed ("" = not assessed)
    scanner_severity: str = ""                           # the severity the scanner or proposal gave, kept when the verifier changes it
    tier: int = -1                                       # complexity tier 0..3 (see tiers.py); -1 = not classified
    tier_reason: str = ""
    cache_hit: bool = False                              # the verdict was reused from an earlier run (cache.py): nothing was spent on it this time
    cache_saved_tokens: int = 0                          # what the first run spent on it
    hypothesis_cache_saved_tokens: int = 0               # the hypothesis (not the verdict) was reused: what producing it cost the first time
    assessment_mode: str = ""                            # "" or "deep" = the full hypothesis + adversarial verification; "single-pass" = one batched model call, no tools
    cost: dict = field(default_factory=dict)             # per stage: {model_calls, tool_calls, cache_hits, tokens_in, tokens_out, retries}
    # --- per-location verification of a grouped root-cause finding (Gap G1) ----------------------------------------------------
    # When this finding is the representative of a GROUPABLE group (precision.group_repeatable), every affected location keeps its own
    # evidence and verification status here: [{location, finding_id, scanner, rule_id, severity, verification_status, verdict/inherits,
    # evidence, note}]. Empty for an ordinary single-location finding, so its serialized shape is unchanged (schema_version 1).
    affected_locations: list = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION                 # the analysis-record shape (G5): bump when a field's meaning changes, not merely when one is added

    def as_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "FindingAnalysis":
        known = {f.name for f in fields(cls)}
        d = {k: v for k, v in d.items() if k in known}
        d["routing"] = ModelRouting(**(d.get("routing") or {}))
        return cls(**d)
