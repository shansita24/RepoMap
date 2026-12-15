"""Stop before a Claude subscription runs out: a run on the subscription (`provider: claude-code`) stops starting model calls once the
5-hour or the 7-day usage window passes a share of its limit (default 80%).

The Claude Code CLI reports the subscription's windows in its stream output as
    {"type": "rate_limit_event", "rate_limit_info": {"rateLimitType": "five_hour", "utilization": 0.42, "status": "allowed",
                                                       "resetsAt": 1760000000, ...}}
where `utilization` is the fraction of the window used (it can pass 1). Every observation is kept per window and saved to
`~/.repomap/usage-window.json` (REPOMAP_USAGE_STATE), so a resumed run knows the state before its first call; a window whose reset time
has passed is forgotten. Only the 5-hour and 7-day windows count: an overage or spend window is not the subscription allowance.

Configuration: REPOMAP_MAX_USAGE (a share, 0.8, or a percentage, 80; 0 or 100 turns the guard off), or --max-usage. A blocked call is
refused as an exhausted quota, so no new investigation starts, and what was not finished is re-queued by --retry-failed once the window
has reset.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

DEFAULT_SHARE = 0.8
_COUNTED = ("five_hour", "seven_day")


def parse_share(v) -> float | None:
    """0.8 or 80 or '80%' -> 0.8; 0, 100, '' or None -> None (off)."""
    if v in (None, ""):
        return DEFAULT_SHARE
    s = str(v).strip().rstrip("%")
    try:
        x = float(s)
    except ValueError:
        return DEFAULT_SHARE
    if x > 1.0:
        x /= 100.0
    return None if x <= 0.0 or x >= 1.0 else x


def _window_name(name: str) -> str | None:
    n = str(name or "").lower().replace("-", "_")
    if n in ("5h", "five_hour", "fivehour", "session"):
        return "five_hour"
    if n.startswith(("seven_day", "7d", "sevenday", "weekly")):
        return n if n.startswith("seven_day") else "seven_day"
    return None


def _fraction(v) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    return v / 100.0 if v > 5.0 else v          # a percentage slipped through: 83 -> 0.83


class UsageGuard:
    def __init__(self, share: float | None = DEFAULT_SHARE, state_path: Path | None = None, now=time.time):
        self.share = share
        self.state_path = Path(state_path) if state_path else None
        self.now = now
        self.windows: dict[str, dict] = {}
        self.observations = 0
        self.stopped = ""
        self._lock = threading.Lock()
        self._load()

    # -- state -------------------------------------------------------------------------------------------------------------
    def _load(self) -> None:
        if not self.state_path:
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for k, w in (data.get("windows") or {}).items():
            if isinstance(w, dict):
                self.windows[k] = w
        self._expire()

    def _save(self) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_name(self.state_path.name + f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps({"windows": self.windows, "saved_at": self.now()}), encoding="utf-8")
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    def _expire(self) -> None:
        t = self.now()
        for k in [k for k, w in self.windows.items() if w.get("resets_at") and float(w["resets_at"]) <= t]:
            del self.windows[k]

    # -- observations -------------------------------------------------------------------------------------------------------
    def observe(self, info: dict) -> None:
        """One `rate_limit_info` object (or the whole event). Reads the limiting window at the top level and any per-window objects inside."""
        if not isinstance(info, dict):
            return
        info = info.get("rate_limit_info", info) if isinstance(info.get("rate_limit_info"), dict) else info
        found: list[tuple[str, dict]] = []
        name = _window_name(info.get("rateLimitType") or info.get("rate_limit_type") or info.get("type") or "")
        if name:
            found.append((name, info))
        for k, v in info.items():                                   # per-window tracking: {"five_hour": {...}, "seven_day": {...}}
            if isinstance(v, dict):
                n = _window_name(k) or _window_name(v.get("rateLimitType") or "")
                if n:
                    found.append((n, v))
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, dict) and (n := _window_name(x.get("rateLimitType") or x.get("type") or x.get("window") or "")):
                        found.append((n, x))
        with self._lock:
            for n, w in found:
                util = _fraction(w.get("utilization"))
                status = str(w.get("status") or "")
                if util is None and status == "rejected":
                    util = 1.0
                if util is None and not status:
                    continue
                rec = {"utilization": util, "status": status, "resets_at": w.get("resetsAt") or w.get("resets_at"), "seen_at": self.now()}
                self.windows[n] = rec
                self.observations += 1
            if found:
                self._save()

    def blocked(self) -> str:
        """Why no new call may start, or ''."""
        if self.share is None:
            return ""
        with self._lock:
            self._expire()
            for n, w in sorted(self.windows.items()):
                if not n.startswith(_COUNTED):
                    continue
                u = w.get("utilization")
                if (u is not None and u >= self.share) or w.get("status") == "rejected":
                    when = ""
                    if w.get("resets_at"):
                        when = " until it resets at " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(w["resets_at"])))
                    pct = f"{u * 100:.0f}%" if u is not None else "its limit"
                    self.stopped = (f"usage_limit: the subscription's {n.replace('_', '-')} window is at {pct}, at or above the "
                                    f"{self.share * 100:.0f}% stop share{when}; resume with the same --run-id and --retry-failed after the reset")
                    return self.stopped
        return ""

    def as_dict(self) -> dict:
        with self._lock:
            return {"stop_share": self.share, "windows": dict(self.windows), "observations": self.observations, "stopped": self.stopped}


_GUARD: UsageGuard | None = None
_GUARD_KEY: tuple | None = None


def get_guard(env=None) -> UsageGuard:
    """The process-wide guard for the current settings."""
    global _GUARD, _GUARD_KEY
    env = os.environ if env is None else env
    share = parse_share(env.get("REPOMAP_MAX_USAGE"))
    path = env.get("REPOMAP_USAGE_STATE") or str(Path.home() / ".repomap" / "usage-window.json")
    key = (share, path)
    if _GUARD is None or _GUARD_KEY != key:
        _GUARD, _GUARD_KEY = UsageGuard(share, Path(path)), key
    return _GUARD
