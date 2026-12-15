"""Phase G: persistent run state, so a crash never costs expensive scanner or model results.

A run lives in one directory:

    <root>/<run_id>/
        run.json              repository, config fingerprint, stages completed, versions, timings, scanner report
        findings.json         every normalized Finding with its current lifecycle state
        analyses/<id>.json    one FindingAnalysis per finding (prefilter, Clef, hypothesis, verification rounds, routing)
        clef_decisions.jsonl  every confidence decision, for threshold calibration

Every write is atomic (temp file, then rename), so a kill mid-write leaves the previous good file. The orchestrator saves
after each stage, and for the investigation stage after every hypothesis and every verification round, so resuming picks
the run up at the next unfinished step.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict
from pathlib import Path

from .config import TriageConfig
from .schema import Finding, FindingAnalysis

SCHEMA_VERSION = 1
STAGES = ("scan", "prefilter", "confidence", "investigation", "report")


#: thresholds that bound spending and so may be changed between a run and its resumption
BUDGET_FIELDS = {"high_extra_rounds", "high_budget_multiplier", "max_run_tokens", "run_token_reserve", "max_tokens_per_finding", "max_model_calls_per_finding", "max_investigations",
                 "max_verifier_tool_calls", "max_verifier_turns", "max_hypothesis_tool_calls", "max_hypothesis_turns", "tier_tool_calls",
                 "max_read_lines", "max_tool_result_chars", "max_verification_evidence", "max_verification_rounds", "max_verifier_attempts",
                 "max_tool_calls_per_finding", "max_run_seconds", "max_pr_tokens"}


def config_fingerprint(cfg: TriageConfig) -> str:
    """Resuming with a different model layout would mix results: the fingerprint ties a run to the config that made it."""
    th = {k: v for k, v in asdict(cfg.thresholds).items() if k not in BUDGET_FIELDS}       # raising a budget must not orphan a run
    doc = {"models": cfg.models_as_dict(), "thresholds": th, "scanners": cfg.scanners,
           "semgrep": cfg.semgrep_config, "surface": sorted(cfg.attack_surface.categories) if cfg.attack_surface.enabled else None}
    if cfg.lean.enabled:                                                    # a lean run and a standard run assess differently: never mix them
        doc["lean"] = asdict(cfg.lean)
    blob = json.dumps(doc, sort_keys=True, default=str)
    return hashlib.sha1(blob.encode()).hexdigest()[:12]


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class RunStore:
    def __init__(self, root: Path, run_id: str):
        self.dir = Path(root) / run_id
        self.run_id = run_id
        self._lock = threading.Lock()
        self.meta: dict = {}

    # -- lifecycle ---------------------------------------------------------------------------------------------
    @property
    def exists(self) -> bool:
        return (self.dir / "run.json").is_file()

    def init(self, repo: Path, cfg: TriageConfig, extra: dict | None = None) -> None:
        self.meta = {"schema": SCHEMA_VERSION, "run_id": self.run_id, "repository": str(repo), "created": int(time.time()),
                     "config_fingerprint": config_fingerprint(cfg), "models": cfg.models_as_dict(), "stages_done": [],
                     "stage_seconds": {}, **(extra or {})}
        self._write_meta()

    def load_meta(self) -> dict:
        self.meta = json.loads((self.dir / "run.json").read_text("utf-8"))
        return self.meta

    def compatible(self, cfg: TriageConfig) -> tuple[bool, str]:
        if not self.exists:
            return False, "no saved run"
        m = self.load_meta()
        if m.get("schema") != SCHEMA_VERSION:
            return False, f"saved run has schema {m.get('schema')}, expected {SCHEMA_VERSION}"
        if m.get("config_fingerprint") != config_fingerprint(cfg):
            return False, "the model or threshold configuration changed since this run started"
        return True, ""

    def _write_meta(self) -> None:
        with self._lock:
            _atomic_write(self.dir / "run.json", json.dumps(self.meta, indent=1, default=str))

    def update_meta(self, **kv) -> None:
        self.meta.update(kv)
        self._write_meta()

    def stage_done(self, stage: str) -> bool:
        return stage in self.meta.get("stages_done", [])

    def unmark_stage(self, *stages: str) -> None:
        """Forget that stages were completed, so a resume runs them again (used to re-queue findings that failed for infrastructure reasons)."""
        self.meta["stages_done"] = [s for s in self.meta.get("stages_done", []) if s not in stages]
        self._write_meta()

    def mark_stage(self, stage: str, seconds: float = 0.0) -> None:
        done = self.meta.setdefault("stages_done", [])
        if stage not in done:
            done.append(stage)
        self.meta.setdefault("stage_seconds", {})[stage] = round(self.meta.get("stage_seconds", {}).get(stage, 0.0) + seconds, 2)
        self._write_meta()

    # -- findings and analyses ------------------------------------------------------------------------------------
    def save_findings(self, findings: list[Finding]) -> None:
        with self._lock:
            _atomic_write(self.dir / "findings.json", json.dumps([f.as_dict() for f in findings], indent=1))

    def save_raw(self, raw: dict) -> None:
        """Each scanner's raw output, as the engine produced it, so a finding lost between raw output and normalization can be traced."""
        for name, doc in (raw or {}).items():
            with self._lock:
                _atomic_write(self.dir / "scanner_raw" / f"{name}.json", json.dumps(doc, default=str))

    def save_analysis(self, a: FindingAnalysis) -> None:
        with self._lock:
            _atomic_write(self.dir / "analyses" / f"{a.finding_id}.json", json.dumps(a.as_dict(), indent=1, default=str))

    def load(self) -> tuple[list[Finding], dict]:
        findings = [Finding.from_dict(d) for d in json.loads((self.dir / "findings.json").read_text("utf-8"))] \
            if (self.dir / "findings.json").is_file() else []
        analyses = {}
        adir = self.dir / "analyses"
        if adir.is_dir():
            for p in adir.glob("*.json"):
                try:
                    a = FindingAnalysis.from_dict(json.loads(p.read_text("utf-8")))
                    analyses[a.finding_id] = a
                except (ValueError, TypeError):
                    continue                    # a corrupt analysis file is re-derived by re-running its stage, never trusted
        return findings, analyses

    @property
    def decisions_log(self) -> Path:
        return self.dir / "clef_decisions.jsonl"
