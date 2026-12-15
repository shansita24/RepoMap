"""The run summary every report carries: how much code was reviewed, what each stage and model spent, and how long it took.

  code     files, lines and code lines (non-blank, not a comment-only line) of the analysed source; for a pull-request run, the same for
           the changed files (the slice the review was scoped to)
  tokens   per stage and per model: calls, input tokens (and how many came from the provider's prompt cache), output tokens, failed or
           retried calls, seconds in calls. From the run's call log: provider-reported numbers, nothing estimated
  time     wall-clock seconds of the run and of each stage that ran in it
"""
from __future__ import annotations

import re
from pathlib import Path

_COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;|%|<!--)")
_MAX_FILES = 60000


def count_lines(repo: Path, rels) -> dict:
    files = lines = code = 0
    for rel in list(rels)[:_MAX_FILES]:
        try:
            text = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files += 1
        for ln in text.splitlines():
            lines += 1
            if ln.strip() and not _COMMENT.match(ln):
                code += 1
    return {"files": files, "lines": lines, "code_lines": code}


def load_events(path: Path) -> list[dict]:
    """Every call of the run, across resumes (the call log is appended to by each process that worked on the run)."""
    import json
    out = []
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        pass
    return out


def build(repo: Path, model: dict | None, events: list[dict], meta: dict, wall_seconds: float, scope_files=None) -> dict:
    analysed = [f["path"] for f in (model or {}).get("files") or [] if f.get("status") in (None, "ok", "parsed", "analyzed", "analysed")]
    if not analysed:
        analysed = [f["path"] for f in (model or {}).get("files") or []]
    out = {"code": {"repository": count_lines(repo, analysed)}}
    if scope_files is not None:
        out["code"]["pull_request_slice"] = count_lines(repo, sorted(scope_files))
    rows: dict[tuple, dict] = {}
    for e in events:
        k = (e.get("stage") or "unlabelled", e.get("model") or e.get("configured") or "unknown")
        r = rows.setdefault(k, {"stage": k[0], "model": k[1], "local": bool(e.get("local")), "calls": 0, "tokens_in": 0, "cached_in": None,
                                "tokens_out": 0, "failed_or_retried": 0, "seconds": 0.0})
        r["calls"] += 1
        r["tokens_in"] += e.get("tokens_in") or 0
        r["tokens_out"] += e.get("tokens_out") or 0
        if e.get("cached_in") is not None:
            r["cached_in"] = (r["cached_in"] or 0) + e["cached_in"]
        r["failed_or_retried"] += 0 if e.get("outcome") == "ok" else 1
        r["seconds"] = round(r["seconds"] + (e.get("seconds") or 0.0), 2)
    out["tokens"] = sorted(rows.values(), key=lambda r: (r["local"], r["stage"], r["model"]))
    hosted = [r for r in out["tokens"] if not r["local"]]
    cached = [r["cached_in"] for r in hosted if r["cached_in"] is not None]
    out["tokens_total"] = {"calls": sum(r["calls"] for r in hosted), "tokens_in": sum(r["tokens_in"] for r in hosted),
                           "cached_in": sum(cached) if cached else None, "tokens_out": sum(r["tokens_out"] for r in hosted),
                           "failed_or_retried": sum(r["failed_or_retried"] for r in hosted)}
    out["time"] = {"wall_seconds": round(wall_seconds, 1),
                   "stages": {k: round(float(v), 1) for k, v in (meta.get("stage_seconds") or {}).items()}}
    return out


def _n(x) -> str:
    return "n/a" if x is None else f"{x:,}"


def markdown(s: dict | None) -> str:
    if not s:
        return ""
    lines = ["| Code | Files | Lines | Code lines |", "|---|---:|---:|---:|"]
    for k, label in (("repository", "Repository (analysed)"), ("pull_request_slice", "Pull request (changed files)")):
        c = (s.get("code") or {}).get(k)
        if c:
            lines.append(f"| {label} | {c['files']:,} | {c['lines']:,} | {c['code_lines']:,} |")
    if s.get("tokens"):
        lines += ["", "| Stage | Model | Calls | Input tokens | of which cached | Output tokens | Failed or retried | Seconds in calls |",
                  "|---|---|---:|---:|---:|---:|---:|---:|"]
        for r in s["tokens"]:
            lines.append(f"| {r['stage']}{' (local)' if r['local'] else ''} | {r['model']} | {r['calls']:,} | {r['tokens_in']:,} | {_n(r['cached_in'])} | "
                         f"{r['tokens_out']:,} | {r['failed_or_retried']:,} | {r['seconds']} |")
        t = s.get("tokens_total") or {}
        lines.append(f"| **Hosted total** | | {t.get('calls', 0):,} | {t.get('tokens_in', 0):,} | {_n(t.get('cached_in'))} | {t.get('tokens_out', 0):,} | "
                     f"{t.get('failed_or_retried', 0):,} | |")
    tm = s.get("time") or {}
    if tm:
        stages = ", ".join(f"{k} {v}s" for k, v in (tm.get("stages") or {}).items())
        lines += ["", f"Wall-clock time: {tm.get('wall_seconds')}s" + (f" ({stages})" if stages else "")]
    return "\n".join(lines)
