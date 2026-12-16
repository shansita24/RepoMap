"""Reuse of finished model verdicts between runs, without ever reusing a verdict whose basis has changed.

A pull request that is pushed again, a nightly scan of a repository that changed in three files, or a CI job that re-runs: most findings are on code nobody
touched, and re-investigating them re-spends the same tokens to reach the same answer. A verdict is stored with everything it was derived from and is reused only
when ALL of that still holds:

  * the finding itself (scanner, rule, location, message, flagged lines, the deterministic checks the program read) and the code the models were shown;
  * the SHA-256 of every file the verdict depended on: the flagged file, every file cited as evidence or counter-evidence, and every file an investigation opened.
    Checked again, byte for byte, when the verdict is looked up: change one dependency and the verdict is a miss;
  * the models that produced it (hypothesis, verification, single-pass assessor), the prompts (a hash of their text), the verification-logic version, the
    non-budget thresholds and the profile, via the run's config fingerprint;
  * the repository's detected purpose (it changes how "by design" is judged).

Only verdicts a model produced are stored: CONFIRMED, REFUTED, NEEDS_REVIEW and a genuinely INCONCLUSIVE one. UNVERIFIED (an outage, a quota, a budget) is never
cached, and a reused verdict is marked as reused in the report and counted separately from fresh spend. `--rerun` always bypasses the cache for what it selects.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from .schema import Finding, FindingAnalysis

CACHEABLE = {"CONFIRMED", "CONFIRMED_NO_ACTION", "REFUTED", "NEEDS_REVIEW", "INCONCLUSIVE"}
FORMAT = 1


def prompt_version() -> str:
    """A hash of every prompt a model verdict can depend on: changing a prompt invalidates every cached verdict that used it."""
    from . import hypothesis, lean, verifier
    text = "\n".join([hypothesis.SYSTEM, hypothesis.SYSTEM_COMPACT, hypothesis.SURFACE_ADDENDUM, verifier.SYSTEM, verifier.SYSTEM_COMPACT, lean.SYSTEM])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def hypothesis_prompt_version() -> str:
    from . import hypothesis
    return hashlib.sha256("\n".join([hypothesis.SYSTEM, hypothesis.SYSTEM_COMPACT, hypothesis.SURFACE_ADDENDUM]).encode("utf-8")).hexdigest()[:12]


def hypothesis_fingerprint(cfg) -> str:
    """What a stored HYPOTHESIS depends on besides the code: the investigating model(s), its prompts and the settings that shape the investigation. Deliberately NOT the
    verification model or the verification logic: when only those change, the (expensive) investigation is reused and just the verification is redone."""
    th = cfg.thresholds
    return _h({"model": cfg.hypothesis.label, "fallback": cfg.hypothesis_fallback.label if cfg.hypothesis_fallback else None,
               "simple": cfg.hypothesis_simple.label if cfg.hypothesis_simple else None, "prompts": hypothesis_prompt_version(), "compact": th.compact_prompts,
               "ledger": th.evidence_ledger, "stale": th.stale_turns_limit, "read": th.max_read_lines, "chars": th.max_tool_result_chars, "turns": th.max_hypothesis_turns,
               "tiers": th.tier_tool_calls})


def file_sha(repo: Path, rel: str) -> str:
    try:
        return hashlib.sha256((Path(repo) / rel).read_bytes()).hexdigest()
    except OSError:
        return ""


def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class VerdictCache:
    def __init__(self, root: Path, enabled: bool = True):
        self.root, self.enabled = Path(root), bool(enabled)
        self._lock = threading.Lock()
        self.hits = self.misses = self.stored = self.saved_tokens = 0
        self.h_hits = self.h_misses = self.h_stored = self.h_saved = 0          # the same, for stored hypotheses

    # -- the key ---------------------------------------------------------------------------------------------------
    def key(self, f: Finding, a: FindingAnalysis, repo: Path, cfg, fingerprint: str, purpose: dict | None, kind: str = "verdict") -> str:
        from .prefilter import function_source
        from .verifier import VERIFICATION_LOGIC_VERSION
        src, _ = function_source(repo, f, cfg.thresholds.max_summary_lines)
        facts = [{k: x.get(k) for k in ("kind", "established", "summary")} for x in (a.facts or [])]
        body = {"format": FORMAT, "kind": kind, "finding": [f.scanner, f.rule_id, f.category, f.severity, f.file, f.line_start, f.line_end, f.message, f.snippet],
                "group": f.metadata.get("group_size", 1), "locations": [g.get("location") for g in (f.metadata.get("group") or [])],
                "code": _h(src), "file": file_sha(repo, f.file), "facts": facts, "tier": a.tier, "config": fingerprint, "purpose": (purpose or {}).get("kind"),
                # G6: the version/content token of the scanner that produced this finding (pipeline stamps it from the scan
                # diagnostics into f.metadata["scanner_version"]). A scanner or ruleset upgrade changes this token, so the
                # key changes and a verdict cached under the old scanner is re-investigated rather than silently reused.
                # Empty for findings whose scanner exposes no version signal, so the key is then unchanged from before.
                "scanner_version": f.metadata.get("scanner_version", "")}
        if kind == "verdict":                       # a stored hypothesis does not depend on the verification side: see hypothesis_fingerprint
            body.update(prompts=prompt_version(), logic=VERIFICATION_LOGIC_VERSION, assessor=cfg.lean.assessor if cfg.lean.enabled else "")
        return _h(body)

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    # -- lookup / store ----------------------------------------------------------------------------------------------
    def lookup(self, f: Finding, a: FindingAnalysis, repo: Path, cfg, fingerprint: str, purpose: dict | None) -> dict | None:
        if not self.enabled:
            return None
        try:
            key = self.key(f, a, repo, cfg, fingerprint, purpose)
            rec = json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._count(miss=True)
            return None
        if rec.get("format") != FORMAT or rec.get("key") != key or any(file_sha(repo, p) != sha or not sha for p, sha in (rec.get("depends") or {}).items()):
            self._count(miss=True)
            return None                                                  # a dependency changed (or vanished): the verdict is not trusted
        self._count(hit=True, saved=int(rec.get("tokens", 0)))
        return rec

    def store(self, f: Finding, a: FindingAnalysis, state: str, repo: Path, cfg, fingerprint: str, purpose: dict | None, touched: set[str], tokens: int) -> None:
        if not self.enabled or state not in CACHEABLE or a.failure or a.cache_hit:
            return
        files = {f.file} | {e.get("file") for e in (a.evidence or []) + (a.counter_evidence or []) if isinstance(e, dict) and e.get("file")} | set(touched or ())
        depends = {p: file_sha(repo, p) for p in sorted(files) if p}
        if any(not v for v in depends.values()):                         # a file that cannot be read cannot be verified later
            return
        try:
            key = self.key(f, a, repo, cfg, fingerprint, purpose)
            rec = {"format": FORMAT, "key": key, "state": state, "tokens": tokens, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "depends": depends,
                   "analysis": {k: getattr(a, k) for k in ("exploitable", "exploitability_confidence", "reasoning", "hypothesis", "evidence", "counter_evidence",
                                                           "verification_status", "verifier_reasoning", "missing_information", "remediation", "rounds", "history",
                                                           "by_design", "by_design_reason", "needs_review_reason", "logic_version", "assessment_mode")},
                   "routing": a.routing.__dict__.copy()}
            p = self._path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, p)
            with self._lock:
                self.stored += 1
        except OSError:
            return

    # -- the investigation (hypothesis) on its own --------------------------------------------------------------------
    def lookup_hypothesis(self, f: Finding, a: FindingAnalysis, repo: Path, cfg, purpose: dict | None) -> dict | None:
        if not self.enabled:
            return None
        fp = hypothesis_fingerprint(cfg)
        try:
            key = self.key(f, a, repo, cfg, fp, purpose, "hypothesis")
            rec = json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._count_h(miss=True)
            return None
        if rec.get("key") != key or any(file_sha(repo, p) != sha or not sha for p, sha in (rec.get("depends") or {}).items()):
            self._count_h(miss=True)
            return None
        self._count_h(hit=True, saved=int(rec.get("tokens", 0)))
        return rec

    def store_hypothesis(self, f: Finding, a: FindingAnalysis, repo: Path, cfg, purpose: dict | None, touched: set[str], tokens: int) -> None:
        if not self.enabled or not a.hypothesis or a.failure:
            return
        files = {f.file} | {e.get("file") for e in (a.evidence or []) + (a.counter_evidence or []) if isinstance(e, dict) and e.get("file")} | set(touched or ())
        depends = {p: file_sha(repo, p) for p in sorted(files) if p}
        if any(not v for v in depends.values()):
            return
        try:
            key = self.key(f, a, repo, cfg, hypothesis_fingerprint(cfg), purpose, "hypothesis")
            rec = {"format": FORMAT, "kind": "hypothesis", "key": key, "tokens": tokens, "depends": depends,
                   "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "analysis": {"hypothesis": a.hypothesis, "evidence": a.evidence, "counter_evidence": a.counter_evidence},
                   "routing": {k: getattr(a.routing, k) for k in ("hypothesis_model", "hypothesis_route", "escalated", "fallback_used")}}
            p = self._path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, p)
            with self._lock:
                self.h_stored += 1
        except OSError:
            return

    def apply_hypothesis(self, a: FindingAnalysis, rec: dict) -> None:
        for k, v in rec["analysis"].items():
            setattr(a, k, v)
        for k, v in (rec.get("routing") or {}).items():
            setattr(a.routing, k, v)
        a.hypothesis_cache_saved_tokens = int(rec.get("tokens", 0))

    def _count_h(self, hit=False, miss=False, saved=0) -> None:
        with self._lock:
            self.h_hits += 1 if hit else 0
            self.h_misses += 1 if miss else 0
            self.h_saved += saved

    def apply(self, a: FindingAnalysis, rec: dict) -> str:
        """Load a stored verdict into `a` and return its state. The analysis carries what it cost the first time; this run spent nothing."""
        for k, v in rec["analysis"].items():
            setattr(a, k, v)
        for k, v in (rec.get("routing") or {}).items():
            if hasattr(a.routing, k):
                setattr(a.routing, k, v)
        a.failure = ""
        a.cache_hit, a.cache_saved_tokens = True, int(rec.get("tokens", 0))
        return rec["state"]

    def _count(self, hit=False, miss=False, saved=0) -> None:
        with self._lock:
            self.hits += 1 if hit else 0
            self.misses += 1 if miss else 0
            self.saved_tokens += saved

    def stats(self) -> dict:
        n = self.hits + self.misses
        h = self.h_hits + self.h_misses
        return {"enabled": self.enabled, "hits": self.hits, "misses": self.misses, "stored": self.stored, "hit_rate": round(self.hits / n, 3) if n else None,
                "tokens_not_re_spent": self.saved_tokens,
                "hypothesis": {"hits": self.h_hits, "misses": self.h_misses, "stored": self.h_stored, "hit_rate": round(self.h_hits / h, 3) if h else None,
                               "tokens_not_re_spent": self.h_saved}}
