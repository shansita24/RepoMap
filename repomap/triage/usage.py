"""What a run spends, measured exactly and bounded.

`CostLedger` records, per finding and per stage, the model calls, tool calls, cache hits, tokens and retries that actually happened (taken
from the provider's reported usage, never estimated). It is saved with the finding's analysis, so a resumed run knows what was already
spent and never pays for a completed step twice.

`RunBudget` is the hard stop. Hosted-model tokens (hypothesis + verifier) are counted as they are used; before each NEW investigation the
pipeline asks `can_start()`, and when the remaining budget cannot cover another one it stops starting new ones, saves state and reports
`budget_exhausted`. A single finding has its own, smaller budget (`FindingBudget`) so one hard finding cannot drain the run.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path

STAGES = ("qwen", "clef", "assessor", "hypothesis", "verifier")
HOSTED = ("hypothesis", "verifier", "assessor")      # what counts against the run and finding budgets


# ---------------------------------------------------------------------------------------------------------------------------
# per-call accounting
# ---------------------------------------------------------------------------------------------------------------------------

_ctx = threading.local()


def current_context() -> dict:
    """What the model call being made is for (stage, finding id, round...), as set by `call_context` on this thread."""
    return dict(getattr(_ctx, "v", None) or {})


class call_context:
    """`with call_context("verifier", finding_id, round=1): ...` labels every provider call made inside the block."""

    def __init__(self, stage: str, finding_id: str = "", **extra):
        self.v = {"stage": stage, **({"finding_id": finding_id} if finding_id else {}), **extra}

    def __enter__(self):
        self.prev = getattr(_ctx, "v", None)
        _ctx.v = self.v
        return self

    def __exit__(self, *exc):
        _ctx.v = self.prev
        return False


class CallLog:
    """An append-only JSON-lines record of every provider call: stage, finding, model, tokens, cached tokens, seconds, outcome. Thread-safe, and it survives
    a resume (the file is appended to), so a finished run's accounting is complete however many sessions made it."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.events: list[dict] = []
        if self.path and self.path.is_file():
            self.events = self.read(self.path)

    @staticmethod
    def read(path: Path) -> list[dict]:
        out = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def emit(self, event: dict) -> None:
        with self._lock:
            self.events.append(event)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(round(q * (len(v) - 1))))], 2)


def accounting_summary(events: list[dict], final_state: dict[str, str] | None = None) -> dict:
    """Exact per-stage and per-candidate accounting from the call log. A cached-token figure is the provider's own; it is None when no call reported one.

    Local-model calls are listed apart (`local: true`) and never counted as hosted tokens. A batched call's tokens and seconds are shared evenly between the
    findings it covered (the totals are exact; the split is an apportionment). Failed and retried calls are included: they cost time and, often, tokens."""
    final_state = final_state or {}
    stages: dict[str, dict] = {}
    cands: dict[str, dict] = {}
    for e in events:
        st = e.get("stage") or "unlabelled"
        s = stages.setdefault(st, {"calls": 0, "ok_calls": 0, "failed_or_retried_calls": 0, "tokens_in": 0, "tokens_out": 0, "cached_in": None, "seconds": 0.0,
                                   "local": bool(e.get("local")), "models": {}, "_lat": []})
        s["calls"] += 1
        s["ok_calls"] += 1 if e.get("outcome") == "ok" else 0
        s["failed_or_retried_calls"] += 0 if e.get("outcome") == "ok" else 1
        s["tokens_in"] += e.get("tokens_in") or 0
        s["tokens_out"] += e.get("tokens_out") or 0
        if e.get("cached_in") is not None:
            s["cached_in"] = (s["cached_in"] or 0) + e["cached_in"]
        s["seconds"] += e.get("seconds") or 0.0
        s["_lat"].append(e.get("seconds") or 0.0)
        if e.get("model"):
            s["models"][e["model"]] = s["models"].get(e["model"], 0) + 1
        ids = e.get("batch") or ([e["finding_id"]] if e.get("finding_id") else [])
        if ids and not e.get("local"):
            n = len(ids)
            for i in ids:
                c = cands.setdefault(i, {"finding_id": i, "calls": 0.0, "tokens_in": 0.0, "tokens_out": 0.0, "seconds": 0.0, "stages": {}})
                c["calls"] += 1.0 / n
                c["tokens_in"] += (e.get("tokens_in") or 0) / n
                c["tokens_out"] += (e.get("tokens_out") or 0) / n
                c["seconds"] += (e.get("seconds") or 0.0) / n
                c["stages"][st] = round(c["stages"].get(st, 0) + ((e.get("tokens_in") or 0) + (e.get("tokens_out") or 0)) / n, 1)
    for s in stages.values():
        lat = s.pop("_lat")
        s["seconds"] = round(s["seconds"], 2)
        s["uncached_in"] = None if s["cached_in"] is None else s["tokens_in"] - s["cached_in"]
        s["call_seconds_p50"], s["call_seconds_p95"] = _pct(lat, 0.5), _pct(lat, 0.95)
    rows = []
    for i, c in cands.items():
        rows.append({"finding_id": i, "status": final_state.get(i, ""), "calls": round(c["calls"], 2), "tokens_in": round(c["tokens_in"], 1), "tokens_out": round(c["tokens_out"], 1),
                     "tokens": round(c["tokens_in"] + c["tokens_out"], 1), "seconds": round(c["seconds"], 2), "tokens_by_stage": c["stages"]})
    secs = [r["seconds"] for r in rows]
    hosted = {k: v for k, v in stages.items() if not v["local"]}
    return {"stages": stages, "candidates": sorted(rows, key=lambda r: -r["tokens"]),
            "candidate_seconds_p50": _pct(secs, 0.5), "candidate_seconds_p95": _pct(secs, 0.95),
            "candidate_tokens_p50": _pct([r["tokens"] for r in rows], 0.5), "candidate_tokens_p95": _pct([r["tokens"] for r in rows], 0.95),
            "hosted": {"calls": sum(v["calls"] for v in hosted.values()), "tokens_in": sum(v["tokens_in"] for v in hosted.values()),
                       "tokens_out": sum(v["tokens_out"] for v in hosted.values()),
                       "cached_in": None if all(v["cached_in"] is None for v in hosted.values()) else sum(v["cached_in"] or 0 for v in hosted.values()),
                       "seconds": round(sum(v["seconds"] for v in hosted.values()), 2)},
            "final_report_tokens": 0, "note": "the final report is rendered from a template; no model is used"}


def empty_cost() -> dict:
    return {"model_calls": 0, "tool_calls": 0, "cache_hits": 0, "duplicate_calls": 0, "tokens_in": 0, "tokens_out": 0, "retries": 0, "omitted_chars": 0}


def add_cost(analysis, stage: str, *, model_calls=0, tool_calls=0, cache_hits=0, duplicate_calls=0, tokens_in=0, tokens_out=0, retries=0, omitted_chars=0) -> None:
    c = analysis.cost.setdefault(stage, empty_cost())
    for k, v in (("model_calls", model_calls), ("tool_calls", tool_calls), ("cache_hits", cache_hits), ("duplicate_calls", duplicate_calls),
                 ("tokens_in", tokens_in), ("tokens_out", tokens_out), ("retries", retries), ("omitted_chars", omitted_chars)):
        c[k] = c.get(k, 0) + int(v)


def finding_tokens(analysis, stages=HOSTED) -> int:
    return sum(analysis.cost.get(s, {}).get("tokens_in", 0) + analysis.cost.get(s, {}).get("tokens_out", 0) for s in stages)


def superseded_tokens(analysis, stages=HOSTED) -> int:
    """Tokens spent on verdicts a --rerun discarded: still spent, so still counted against the run."""
    n = 0
    for old in getattr(analysis, "superseded", None) or []:
        for s in stages:
            c = (old.get("cost") or {}).get(s, {})
            n += c.get("tokens_in", 0) + c.get("tokens_out", 0)
    return n


def total_tokens(analysis) -> int:
    return finding_tokens(analysis) + superseded_tokens(analysis)


def finding_model_calls(analysis, stages=HOSTED) -> int:
    return sum(analysis.cost.get(s, {}).get("model_calls", 0) for s in stages)


def finding_tool_calls(analysis, stages=HOSTED) -> int:
    return sum(analysis.cost.get(s, {}).get("tool_calls", 0) for s in stages)


@dataclass
class FindingBudget:
    max_tokens: int
    max_model_calls: int
    max_tool_calls: int = 0           # 0 = no limit on tool calls (the per-tier tool budgets still apply)

    def exceeded(self, analysis) -> str:
        """Why this finding may not spend more, or ''."""
        t, m = finding_tokens(analysis), finding_model_calls(analysis)
        if self.max_tool_calls and finding_tool_calls(analysis) >= self.max_tool_calls:
            return f"per-finding tool-call budget reached ({finding_tool_calls(analysis)} >= {self.max_tool_calls})"
        if t >= self.max_tokens:
            return f"per-finding token budget reached ({t} >= {self.max_tokens})"
        if m >= self.max_model_calls:
            return f"per-finding model-call budget reached ({m} >= {self.max_model_calls})"
        return ""


class RunBudget:
    """Hosted-model tokens for the whole run. Thread-safe; `limit=None` means unlimited (and `can_start` is then always True)."""

    def __init__(self, limit: int | None, reserve: int = 0, used: int = 0):
        self.limit, self.reserve, self.used = limit, max(0, reserve), max(0, used)
        self.exhausted = False
        self.reason = ""
        self.reserved = 0                       # tokens promised to requests that are in flight right now
        self.reservations = 0                   # requests that were allowed to start
        self.denied = 0                         # requests that were NOT started because they would have crossed the limit
        self.reconciled_over = 0                # tokens by which actual usage exceeded the estimates reserved for it (summed)
        self._lock = threading.Lock()

    def add(self, tokens: int) -> None:
        with self._lock:
            self.used += max(0, int(tokens))

    def reserve_tokens(self, tokens: int) -> tuple[bool, str, int]:
        """Promise `tokens` to one request about to be sent. Refused when used + already promised + this would cross the limit, so the work is never started."""
        tokens = max(0, int(tokens))
        with self._lock:
            if self.limit is not None and self.used + self.reserved + tokens > self.limit:
                self.exhausted, self.denied = True, self.denied + 1
                self.reason = (f"run token budget {self.limit} would be crossed by the next request "
                               f"(used {self.used}, in flight {self.reserved}, this request about {tokens})")
                return False, self.reason, 0
            self.reserved += tokens
            self.reservations += 1
            return True, "", tokens

    def settle(self, reserved: int, actual: int) -> None:
        """The request finished: release its promise and book what the provider says it actually used."""
        with self._lock:
            self.reserved = max(0, self.reserved - reserved)
            self.used += max(0, int(actual))
            self.reconciled_over += max(0, int(actual) - reserved)

    def can_start(self, expected: int | None = None) -> tuple[bool, str]:
        """May another investigation begin? `expected` is the measured average cost of one so far, when there is one."""
        if self.limit is None:
            return True, ""
        need = max(self.reserve, int(expected or 0))
        with self._lock:
            if self.used + self.reserved + need > self.limit:
                self.exhausted = True
                self.reason = (f"run token budget {self.limit} cannot cover another investigation "
                               f"(used {self.used}, in flight {self.reserved}, needs about {need})")
                return False, self.reason
        return True, ""

    def remaining(self) -> int | None:
        return None if self.limit is None else max(0, self.limit - self.used - self.reserved)

    def as_dict(self) -> dict:
        return {"limit": self.limit, "used": self.used, "remaining": self.remaining(), "exhausted": self.exhausted, "reason": self.reason,
                "reserve": self.reserve, "in_flight": self.reserved, "requests_allowed": self.reservations, "requests_denied": self.denied,
                "overshoot": max(0, self.used - self.limit) if self.limit is not None else 0, "actual_over_estimate_total": self.reconciled_over}


class SurfaceBudget(RunBudget):
    """The same bound, for what attack-surface investigations may use between them."""
