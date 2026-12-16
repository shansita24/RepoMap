"""Step 2: Clef-flash as a confidence classifier.

Clef-flash is not a chat model. It reads a *state* and a schema of typed questions and returns, in one forward pass,
a probability for every option of every question: no generation, no parsing. Here it answers two true/false questions
about a scanner finding:

  exploitable    "could an attacker realistically exploit this in this code context?"
  needs_context  "does judging it require code outside what is shown?"

It does NOT investigate. The output feeds a routing decision:

  * score below CLEF_LOW_THRESHOLD   -> LOW_PRIORITY (logged, not investigated)
  * score above CLEF_HIGH_THRESHOLD  -> may skip investigation, but only for categories allowed to be reported directly
                                        (default: secrets) and only after a deterministic sanity check
  * everything else                  -> the hypothesis agent

Calibration comes first: while the thresholds are unset the stage scores and logs every finding and routes ALL of them to
investigation. A threshold is never guessed. If the backend fails, the finding is investigated, never skipped.

Backends: `CloudflareClef` (Workers AI hosted model), `LocalClef` (the open weights on a CUDA machine; 17.8 GB, needs
torch + transformers), and anything with a `score(record)` method (tests use a scripted one).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from ..sast.providers import ProviderError, _post
from .config import Thresholds
from .redact import redact_obj, redact_text
from .schema import Finding, FindingAnalysis, State

QUESTIONS = {
    "exploitable": {"type": "noul", "instructions": (
        "Could an attacker realistically exploit this scanner finding in the code shown? Answer true only if "
        "attacker-controlled input can plausibly reach the flagged operation without an effective guard, or if the finding "
        "is a real committed secret. Answer false for scanner patterns that are test data, placeholders, unreachable or "
        "already guarded."),
        "criteria": {"true": "A realistic attacker could exploit this.", "false": "Not exploitable in this context."}},
    "needs_context": {"type": "noul", "instructions": (
        "Does judging this finding require reading code that is not shown here (callers, other files, data flow)?"),
        "criteria": {"true": "More code is needed.", "false": "The shown code is enough to judge."}},
}


class ClefUnavailable(RuntimeError):
    pass


class ClefBackend(Protocol):
    name: str
    model: str

    def score(self, record: dict) -> dict:
        """-> {"answers": {question_id: float | {"probability": float}}, ...} (the Jev/SystemOne response shape)."""


# ---------------------------------------------------------------------------
# backends
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Cloudflare Neuron budget
# ---------------------------------------------------------------------------

#: Neurons per million input tokens (Workers AI pricing page, 2026-10-05); Clef models have no output-token charge.
NEURONS_PER_M_INPUT = {"@cf/cloudflare/clef-flash": 8182.0, "@cf/cloudflare/clef": 21818.0}
FREE_DAILY_NEURONS = 10_000
DEFAULT_DAILY_BUDGET = 8_000          # 80% of the free allowance: headroom for estimation error and other uses of the account
_CHARS_PER_TOKEN = 3.0                # deliberately low (typical English/JSON is 3.5-4): over-estimates cost, never under-


def estimate_neurons(body: dict, model: str) -> float:
    """A conservative upper-ish estimate of what one request costs, from the size of what is sent."""
    tokens = len(json.dumps(body, ensure_ascii=False)) / _CHARS_PER_TOKEN
    return max(round(tokens * NEURONS_PER_M_INPUT.get(model, NEURONS_PER_M_INPUT["@cf/cloudflare/clef"]) / 1e6, 3), 0.01)


class UsageLedger:
    """Neurons spent today (UTC), persisted so separate runs share one budget. Cloudflare's own allowance resets at 00:00 UTC.

    The ledger is local: it cannot see other applications using the same Cloudflare account, hence the default budget of 80%
    of the free allowance. On the Free plan an overspend makes requests fail rather than bill; on a paid plan it would bill,
    so the guard refuses *before* the call in both cases."""

    def __init__(self, path: Path | None = None, budget: float = DEFAULT_DAILY_BUDGET, clock=time.time):
        self.path = Path(path) if path else Path.home() / ".repomap" / "cloudflare_usage.json"
        self.budget, self._clock, self._lock = float(budget), clock, threading.Lock()

    def _today(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(self._clock()))

    def _load(self) -> dict:
        try:
            d = json.loads(self.path.read_text("utf-8"))
            if d.get("date") == self._today():
                return d
        except (OSError, ValueError):
            pass
        return {"date": self._today(), "neurons": 0.0, "requests": 0, "refused": 0}

    def _save(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        os.replace(tmp, self.path)

    def status(self) -> dict:
        with self._lock:
            d = self._load()
        return {**d, "budget": self.budget, "remaining": round(self.budget - d["neurons"], 3), "free_allowance": FREE_DAILY_NEURONS}

    def reserve(self, neurons: float) -> bool:
        """Spend `neurons` if they fit in today's budget; False (and nothing spent) if they do not."""
        with self._lock:
            d = self._load()
            if d["neurons"] + neurons > self.budget:
                d["refused"] = d.get("refused", 0) + 1
                self._save(d)
                return False
            d["neurons"] = round(d["neurons"] + neurons, 3)
            d["requests"] += 1
            self._save(d)
            return True

    def adjust(self, delta: float) -> None:
        """Correct an estimate once the response reports the real usage."""
        with self._lock:
            d = self._load()
            d["neurons"] = round(max(d["neurons"] + delta, 0.0), 3)
            self._save(d)


def reported_input_tokens(response: dict) -> int | None:
    u = (response or {}).get("usage")
    if isinstance(u, dict):
        for k in ("prompt_tokens", "input_tokens", "total_tokens"):
            if isinstance(u.get(k), int) and not isinstance(u.get(k), bool):
                return u[k]
    return None


def workers_ai_id(model: str) -> str:
    """The Workers AI model id. The documented id is `@cf/cloudflare/clef-flash`; the configuration name `clef-flash-9b` (the
    model's size is in its name on Hugging Face) and the bare `clef-flash` both map to it."""
    m = model.strip()
    if m.startswith("@cf/"):
        return m
    return "@cf/cloudflare/" + re.sub(r"-9b$", "", m.lower())


class CloudflareClef:
    """Cloudflare Workers AI: POST /accounts/{id}/ai/run/@cf/cloudflare/clef-flash with the Jev/SystemOne body.
    NOT yet verified against the live service (no credentials were available when this was written); the response
    parser is deliberately tolerant and any shape it cannot read becomes an error, which routes to investigation."""

    def __init__(self, account_id: str, token: str, model: str = "@cf/cloudflare/clef-flash",
                 base_url: str = "https://api.cloudflare.com/client/v4", timeout: int = 60, ledger: "UsageLedger | None" = None):
        self.account_id, self._token, self.model, self.base_url, self.timeout = account_id, token, model, base_url.rstrip("/"), timeout
        self.ledger = ledger if ledger is not None else UsageLedger()
        self.name = f"cloudflare:{model}"
        self.local = False

    @classmethod
    def from_env(cls, model: str = "@cf/cloudflare/clef-flash", env=None) -> "CloudflareClef":
        env = os.environ if env is None else env
        acct, tok = env.get("CLOUDFLARE_ACCOUNT_ID"), env.get("CLOUDFLARE_API_TOKEN")
        if not (acct and tok):
            raise ClefUnavailable("Cloudflare credentials are not set: CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN")
        if not re.fullmatch(r"[0-9a-fA-F]{32}", acct.strip()):
            raise ClefUnavailable("CLOUDFLARE_ACCOUNT_ID must be the 32-character hexadecimal account id (found a value of a different shape)")
        try:
            budget = float(env.get("CLEF_DAILY_NEURON_BUDGET", DEFAULT_DAILY_BUDGET))
        except ValueError as e:
            raise ClefUnavailable("CLEF_DAILY_NEURON_BUDGET must be a number of Neurons") from e
        return cls(acct.strip(), tok.strip(), workers_ai_id(model), env.get("CLOUDFLARE_API_BASE", "https://api.cloudflare.com/client/v4"),
                   ledger=UsageLedger(budget=budget))

    def score(self, record: dict) -> dict:
        url = f"{self.base_url}/accounts/{self.account_id}/ai/run/{self.model}"
        body = {"state": record["state"], "questions": record["questions"]}
        cost = estimate_neurons(body, self.model)
        if not self.ledger.reserve(cost):
            st = self.ledger.status()
            raise ClefUnavailable(f"Cloudflare daily Neuron budget reached ({st['neurons']:.0f} of {st['budget']:.0f} used today UTC; this "
                                  f"request needs about {cost:.1f}); the finding is investigated instead. Resets 00:00 UTC.")
        try:
            data = _post(url, body, {"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"}, self.timeout,
                         (self._token,))
        except ProviderError as e:
            raise ClefUnavailable(f"cloudflare request failed: {e}") from e
        if isinstance(data, dict) and data.get("success") is False:
            raise ClefUnavailable(f"cloudflare reported failure: {str(data.get('errors'))[:200]}")
        result = data.get("result", data) if isinstance(data, dict) else {}
        real = reported_input_tokens(result)
        if real is not None:                                    # replace the estimate with what Cloudflare says it metered
            self.ledger.adjust(real * NEURONS_PER_M_INPUT.get(self.model, NEURONS_PER_M_INPUT["@cf/cloudflare/clef"]) / 1e6 - cost)
        return result


class LocalClef:
    """The open weights (Cloudflare/clef-flash, Apache-2.0, 17.8 GB) on a CUDA machine. Requires torch with CUDA and the
    snapshot's own `joint_schema_model.py`, which is imported from `path`: review that file before pointing this at it."""

    def __init__(self, path: str | Path, device: str = "cuda"):
        self.name, self.model, self.local = "local:clef-flash", "clef-flash", True
        try:
            import sys
            import torch
        except ImportError as e:
            raise ClefUnavailable(f"torch is not installed: {e}") from e
        if device == "cuda" and not torch.cuda.is_available():
            raise ClefUnavailable("no CUDA device: Clef-flash 9B needs a GPU with roughly 20 GB of memory")
        sys.path.insert(0, str(path))
        from joint_schema_model import load_release_model, systemone          # noqa: E402
        self._systemone = systemone
        self._model, self._processor = load_release_model(str(path), device=device)

    def score(self, record: dict) -> dict:
        return self._systemone(self._model, self._processor,
                               {"model": "clef-flash", "state": record["state"], "questions": record["questions"]})


def build_backend(provider: str, model: str, env=None) -> ClefBackend:
    """The backend for a configured (provider, model); `provider` is `clef` (hosted) or `clef-local`."""
    env = os.environ if env is None else env
    if provider == "none":
        raise ClefUnavailable("turned off in the configuration (provider: none)")
    if env.get("CLEF_LOCAL_PATH"):
        return LocalClef(env["CLEF_LOCAL_PATH"])
    return CloudflareClef.from_env(model, env)


# ---------------------------------------------------------------------------
# the record, the answer, the routing
# ---------------------------------------------------------------------------

def code_context(repo: Path, f: Finding, max_lines: int = 60, window: int = 25) -> str:
    """The code Clef should judge: the enclosing function (RepoMap supplies the span) or, failing that, `window` lines either side.
    The guard that makes a finding safe usually sits *above* the flagged line, so a scanner's three-line snippet is not enough."""
    try:
        lines = (Path(repo) / f.file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return ""
    span = f.metadata.get("function_span") or [None, None]
    a, b = span
    if not (a and b and a <= f.line_start <= b):
        a, b = max(f.line_start - window, 1), f.line_end + window
    b = min(b, a + max_lines - 1, len(lines))
    return redact_text("\n".join(f"{n}: {lines[n - 1]}" for n in range(a, b + 1)))


def build_record(f: Finding, a: FindingAnalysis | None = None, context: str | None = None) -> dict:
    """The state Clef reads. Secrets are redacted: a value never leaves the machine, only its shape does."""
    pre = (a.prefilter if a else {}) or {}
    state = {"scanner": f.scanner, "rule_id": f.rule_id, "category": f.category, "scanner_severity": f.severity,
             "scanner_confidence": f.confidence, "message": f.message, "location": f.normalized_location,
             "function": f.function_name or None, "code": f.snippet, "surrounding_code": context or None,
             "function_summary": (pre.get("function_summary") or {}).get("function_summary"),
             "file_classification": pre.get("classification")}
    if f.category == "secret":
        state["secret_shape"] = f.metadata.get("secret_shape")
        state["secret_type"] = f.metadata.get("secret_type")
    if f.provenance:
        state["also_reported_by"] = [{"scanner": p["scanner"], "rule_id": p["rule_id"]} for p in f.provenance]
    state = {k: v for k, v in state.items() if v not in (None, "", {}, [])}
    return {"state": redact_obj(state), "questions": QUESTIONS}


def parse_answers(response: dict) -> tuple[float, float]:
    """(P(exploitable), P(needs_context)) from a Jev/SystemOne response; raises ValueError on any unreadable shape."""
    answers = (response or {}).get("answers")
    if not isinstance(answers, dict):
        raise ValueError("response has no `answers`")

    def prob(q: str) -> float:
        v = answers.get(q)
        if isinstance(v, dict):
            for k in ("noul", "probability", "p_true", "true", "probability_true", "score", "confidence"):
                if isinstance(v.get(k), (int, float)) and not isinstance(v.get(k), bool):
                    v = v[k]
                    break
            else:
                probs = v.get("probabilities")
                v = probs.get("true") if isinstance(probs, dict) else None
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0.0 <= float(v) <= 1.0:
            raise ValueError(f"answer for {q!r} is not a probability: {v!r}")
        return float(v)
    return prob("exploitable"), prob("needs_context")


def direct_eligible(f: Finding, th: Thresholds) -> tuple[bool, str]:
    """May this finding be reported without a hypothesis agent? Only categories listed in `direct_categories`, and for
    secrets only after a deterministic look at the secret's shape (never the value)."""
    if f.category not in th.direct_categories:
        return False, f"category {f.category} is not allowed to skip investigation"
    if f.category == "secret":
        shape = f.metadata.get("secret_shape") or {}
        if not shape:
            return False, "no secret shape was measured"
        if shape.get("placeholder_like"):
            return False, "value looks like a placeholder"
        if shape.get("length", 0) < th.secret_min_length:
            return False, f"secret shorter than {th.secret_min_length} characters"
        if shape.get("entropy", 0.0) < th.secret_min_entropy:
            return False, f"entropy {shape.get('entropy')} below {th.secret_min_entropy}"
        if not (shape.get("provider_shape") or shape.get("char_classes", 0) >= 3):
            return False, "neither a known provider shape nor mixed character classes"
    return True, "passed the deterministic sanity check"


@dataclass
class ClefDecision:
    finding_id: str
    route: str                          # hypothesis | direct | low_priority
    reason: str
    p_exploitable: float | None = None
    p_needs_context: float | None = None
    backend: str = ""
    error: str = ""
    latency_ms: int = 0
    thresholds: dict = field(default_factory=dict)
    sanity: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def route_for(f: Finding, p: float | None, ctx_p: float | None, th: Thresholds, error: str = "") -> ClefDecision:
    tinfo = {"clef_low": th.clef_low, "clef_high": th.clef_high}
    if p is None:
        return ClefDecision(f.id, "hypothesis", f"no Clef score ({error or 'unavailable'}): investigated, not skipped", thresholds=tinfo)
    base = f"Clef-flash P(exploitable)={p:.3f}, P(needs_context)={ctx_p:.3f}"
    if th.clef_low is None or th.clef_high is None:
        return ClefDecision(f.id, "hypothesis", f"{base}; thresholds uncalibrated: scored and logged only, investigated", p, ctx_p, thresholds=tinfo)
    if p < th.clef_low:
        return ClefDecision(f.id, "low_priority", f"{base}; below the low threshold {th.clef_low}", p, ctx_p, thresholds=tinfo)
    if p >= th.clef_high:
        ok, why = direct_eligible(f, th)
        simple = ctx_p is not None and ctx_p < 0.5
        if ok and simple:
            return ClefDecision(f.id, "direct", f"{base}; above the high threshold {th.clef_high} and {why}", p, ctx_p,
                                thresholds=tinfo, sanity=why)
        return ClefDecision(f.id, "hypothesis", f"{base}; high confidence but investigated ({why if not ok else 'needs context'})",
                            p, ctx_p, thresholds=tinfo, sanity=why)
    return ClefDecision(f.id, "hypothesis", f"{base}; between the thresholds", p, ctx_p, thresholds=tinfo)


@dataclass
class ConfidenceOutcome:
    decisions: dict = field(default_factory=dict)          # finding id -> ClefDecision
    to_hypothesis: list = field(default_factory=list)
    direct: list = field(default_factory=list)
    low_priority: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)


def run_confidence(findings: list[Finding], analyses: dict, backend: ClefBackend | None, th: Thresholds, *,
                   log_path: Path | None = None, progress: Callable[[str], None] | None = None,
                   repo: Path | None = None) -> ConfidenceOutcome:
    out = ConfidenceOutcome()
    say = progress or (lambda _m: None)
    m = {"scored": 0, "errors": 0, "not_scored": 0, "high": 0, "medium": 0, "low": 0, "exploitable_yes": 0, "exploitable_no": 0,
         "calibrated": th.clef_low is not None and th.clef_high is not None, "backend": getattr(backend, "name", "none"),
         "seconds": 0.0}
    t_all = time.time()
    log = log_path.open("a", encoding="utf-8") if log_path else None
    try:
        for f in findings:
            a = analyses.setdefault(f.id, FindingAnalysis(f.id))
            p = cp = None
            err, ms = "", 0
            if backend is None:
                err = "no Clef backend configured"
            else:
                t0 = time.time()
                try:
                    p, cp = parse_answers(backend.score(build_record(f, a, code_context(repo, f) if repo else None)))
                except (ClefUnavailable, ValueError, KeyError, ProviderError) as e:
                    err = str(e)[:200]
                ms = int((time.time() - t0) * 1000)
            d = route_for(f, p, cp, th, err)
            d.backend, d.error, d.latency_ms = getattr(backend, "name", ""), err, ms
            out.decisions[f.id] = d
            if p is None and backend is None:
                m["not_scored"] += 1                     # confidence scoring is off: every finding goes on to the investigator
            elif p is None:
                m["errors"] += 1
            else:
                m["scored"] += 1
                bucket = "high" if p >= 0.8 else "medium" if p >= 0.4 else "low"       # reporting buckets only, not thresholds
                m[bucket] += 1
                m["exploitable_yes" if p >= 0.5 else "exploitable_no"] += 1
            a.clef = {**d.as_dict(), "category": f.category, "scanner": f.scanner, "rule_id": f.rule_id}
            a.exploitable = None if p is None else p >= 0.5
            a.exploitability_confidence = p
            a.reasoning = d.reason
            a.routing.confidence_model = getattr(backend, "model", "") if p is not None else ""
            if d.route == "direct":
                f.state = a.state = State.DIRECT_REPORT.value
                a.direct_report = True
                out.direct.append(f)
            elif d.route == "low_priority":
                f.state = a.state = State.LOW_PRIORITY.value
                out.low_priority.append(f)
            else:
                f.state = a.state = State.HYPOTHESIS_PENDING.value
                out.to_hypothesis.append(f)
            if log:
                log.write(json.dumps({"ts": int(time.time()), "finding": f.id, "scanner": f.scanner, "rule": f.rule_id,
                                      "category": f.category, "severity": f.severity, **d.as_dict(),
                                      "record_sha": hashlib.sha1(json.dumps(build_record(f, a, code_context(repo, f) if repo else None), sort_keys=True).encode()).hexdigest()[:12]}) + "\n")
    finally:
        if log:
            log.close()
    m["seconds"] = round(time.time() - t_all, 2)
    m.update(to_hypothesis=len(out.to_hypothesis), direct=len(out.direct), low_priority=len(out.low_priority))
    out.metrics = m
    if backend is None:
        say(f"confidence scoring off: {m['to_hypothesis']} finding(s) go to the investigator, {m['direct']} direct, {m['low_priority']} low priority")
    else:
        say(f"clef: {m['scored']} scored, {m['errors']} errors -> {m['to_hypothesis']} to hypothesis, "
            f"{m['direct']} direct, {m['low_priority']} low priority" + ("" if m["calibrated"] else " (thresholds uncalibrated)"))
    return out
