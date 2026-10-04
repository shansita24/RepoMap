"""The security coverage ledger and the work queues that feed it.

Two queues feed one verifier pipeline:

  Queue A  deterministic findings, offered as *candidates*: leads to confirm or dismiss, never verdicts.
  Queue B  coverage-driven items: every enumerated security surface (endpoints, handlers, sinks, limits...)
           that no rule flagged, which an analyst must still read and judge.

An item counts as *investigated* only when an analyst resolved it with a reason AND the tool log shows that the
analyst actually opened the code (`SecurityContext.has_read`). A category is COMPLETE only when every surface
discovered in it was investigated; the ledger prints the real numbers, so "complete" cannot be claimed by
asserting it.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field

from .surfaces import CATEGORIES, OWNER, Candidate, Surface, build_candidates, build_surfaces

_SEV = {"critical": 3, "high": 2, "medium": 1, "low": 0}


@dataclass
class WorkItem:
    id: str
    kind: str                 # "candidate" | "surface"
    category: str
    owner: str
    file: str
    line: int
    label: str
    snippet: str = ""
    risk: int = 1
    service: str = ""
    severity: str = ""
    rule: str = ""
    count: int = 1            # an overflow item stands for several unitemised surfaces
    status: str = "open"      # open | investigated | unresolved
    result: str = ""          # issue | safe | unknown
    why: str = ""
    by: str = ""
    read_ok: bool | None = None
    finding: str = ""         # id of the agent finding that resolved it
    finding_verdict: str = ""

    @property
    def priority(self) -> int:
        if self.kind == "candidate":
            return self.risk + (3 if self.severity in ("critical", "high") else 2)
        return self.risk

    def line_text(self, with_snippet: bool = True) -> str:
        head = (f"{self.id} [{'native candidate: ' + self.rule if self.kind == 'candidate' else self.category}] "
                f"{self.file}:{self.line}  {self.label}")
        if self.kind == "candidate":
            head += f"  (severity {self.severity})"
        if with_snippet and self.snippet:
            head += "\n    " + self.snippet.replace("\n", "\n    ")
        return head


class CoveragePlan:
    def __init__(self, items: list[WorkItem]):
        self.items: dict[str, WorkItem] = {i.id: i for i in items}
        self._lock = threading.Lock()

    # -- construction ------------------------------------------------------------------------
    @classmethod
    def build(cls, contexts: dict, *, use_candidates: bool = True, planned: list[str] | None = None) -> "CoveragePlan":
        multi = len(contexts) > 1
        items: list[WorkItem] = []
        for name, ctx in contexts.items():
            pre = f"{name}:" if multi else ""
            for s in build_surfaces(ctx):
                items.append(WorkItem(pre + s.id, "surface", s.category, s.owner, s.file, s.line, s.label, s.snippet, s.risk,
                                      name, count=int(s.facts.get("count", 1)) if s.kind == "overflow" else 1))
            if use_candidates:
                for c in build_candidates(ctx):
                    items.append(WorkItem(pre + c.id, "candidate", c.category, c.owner, c.file, c.line,
                                          c.title + (": " + c.message[:140] if c.message else ""), "", 3, name,
                                          severity=c.severity, rule=c.rule))
        plan = cls(items)
        if planned is not None:
            plan.reassign(planned)
        return plan

    def reassign(self, planned: list[str]) -> None:
        """Items owned by a specialist that is not running move to the closest one that is (dataflow first)."""
        if not planned:
            return
        fallback = "dataflow" if "dataflow" in planned else planned[0]
        for it in self.items.values():
            if it.owner not in planned:
                it.owner = fallback if it.owner not in ("multi_repo",) else it.owner

    # -- queues ------------------------------------------------------------------------------
    def queue_for(self, owner: str) -> list[WorkItem]:
        rows = [i for i in self.items.values() if i.owner == owner]
        rows.sort(key=lambda i: (-i.priority, 0 if i.kind == "candidate" else 1, i.file, i.line))
        return rows

    def open_for(self, owner: str) -> list[WorkItem]:
        """Items still to judge: never-attempted ones first (by priority), then ones an analyst could not decide."""
        rows = [i for i in self.queue_for(owner) if i.status in ("open", "unresolved")]
        rows.sort(key=lambda i: bool(i.result))          # stable: priority order is kept within each group
        return rows

    def owners(self) -> list[str]:
        return sorted({i.owner for i in self.items.values()})

    # -- resolution --------------------------------------------------------------------------
    def resolve(self, item_id: str, *, result: str, why: str, by: str, read_ok: bool) -> str:
        """Record an analyst's judgement. Returns '' on success or the reason it was not accepted."""
        with self._lock:
            it = self.items.get(item_id)
            if it is None:
                return f"unknown item {item_id}"
            if result not in ("issue", "safe", "unknown"):
                return "result must be issue, safe or unknown"
            if result != "unknown" and len((why or "").strip()) < 15:
                return "give the reason: what you read and what it showed"
            if result != "unknown" and not read_ok:
                it.status, it.result, it.why, it.by, it.read_ok = "unresolved", result, why[:400], by, False
                return ("you have not opened this code (get_symbol_source / get_file_context / read_file around "
                        f"{it.file}:{it.line}); judge it after reading it")
            it.result, it.why, it.by, it.read_ok = result, (why or "")[:400], by, read_ok
            it.status = "investigated" if result in ("issue", "safe") else "unresolved"
            return ""

    @staticmethod
    def covers(it: "WorkItem", evidence, window: int = 40) -> bool:
        """Does any evidence item sit in the work item's file, close to its line? A finding speaks for an item only
        through code it actually cites; naming an item is not enough."""
        for e in evidence:
            if e.file == it.file and (it.line <= 1 or abs((e.start_line or 0) - it.line) <= window
                                      or abs((e.end_line or 0) - it.line) <= window):
                return True
        return False

    def item_report(self) -> list[dict]:
        with self._lock:
            return [{"id": i.id, "kind": i.kind, "category": i.category, "owner": i.owner, "file": i.file, "line": i.line,
                     "label": i.label[:160], "status": i.status, "result": i.result, "why": i.why[:300], "by": i.by,
                     "read": i.read_ok, "finding": i.finding, "finding_verdict": i.finding_verdict}
                    for i in sorted(self.items.values(), key=lambda x: x.id)]

    def link(self, item_ids: list[str], finding_id: str, verdict: str) -> None:
        with self._lock:
            for i in item_ids:
                it = self.items.get(i)
                if it is not None:
                    it.finding, it.finding_verdict = finding_id, verdict

    def reconcile(self, findings, window: int = 30) -> None:
        """Tie `issue` items that no hypothesis referenced to a verified finding at the same place, and demote the
        rest: an `issue` claim with no finding behind it is unresolved, not investigated."""
        with self._lock:
            for it in self.items.values():
                if it.result != "issue" or it.finding:
                    continue
                for f in findings:
                    if any(e.file == it.file and abs((e.start_line or 0) - it.line) <= window for e in f.evidence):
                        it.finding, it.finding_verdict = f.id, f.verdict
                        break
                if not it.finding:
                    it.status = "unresolved"
                    it.why = (it.why + " [no verified finding was filed for this claim]")[:420]

    # -- reporting ---------------------------------------------------------------------------
    def ledger(self, only: set[str] | None = None) -> list[dict]:
        rows = []
        with self._lock:
            by: dict[str, list[WorkItem]] = {c: [] for c in CATEGORIES}
            for it in self.items.values():
                by.setdefault(it.category, []).append(it)
        for cat in CATEGORIES:
            its = by.get(cat, [])
            discovered = sum(i.count for i in its)
            done = sum(i.count for i in its if i.status == "investigated")
            unread = sum(1 for i in its if i.read_ok is False)
            rows.append({
                "category": cat, "discovered": discovered, "investigated": done,
                "unresolved": discovered - done, "claimed_without_reading": unread,
                "candidates": sum(1 for i in its if i.kind == "candidate"),
                "issues_found": sum(1 for i in its if i.result == "issue" and i.finding),
                "status": ("NOT_APPLICABLE" if discovered == 0 else "COMPLETE" if done == discovered
                           else "NOT_STARTED" if done == 0 else "PARTIAL")})
        return rows

    def candidate_report(self) -> list[dict]:
        out = []
        for it in self.items.values():
            if it.kind != "candidate":
                continue
            if it.finding and it.finding_verdict in ("CONFIRMED", "LIKELY"):
                status = "confirmed" if it.finding_verdict == "CONFIRMED" else "likely"
            elif it.finding and it.finding_verdict == "REJECTED":
                status = "rejected_by_verifier"
            elif it.finding:
                status = "uncertain"
            elif it.result == "safe" and it.status == "investigated":
                status = "dismissed"
            else:
                status = "unreviewed"
            out.append({"id": it.id, "rule": it.rule, "title": it.label[:120], "severity": it.severity, "file": it.file,
                        "line": it.line, "status": status, "finding": it.finding, "analyst": it.by, "why": it.why[:300]})
        return sorted(out, key=lambda r: r["id"])

    def counts(self) -> dict:
        its = list(self.items.values())
        return {"surfaces": sum(i.count for i in its if i.kind == "surface"),
                "candidates": sum(1 for i in its if i.kind == "candidate"),
                "investigated": sum(i.count for i in its if i.status == "investigated"),
                "unresolved": sum(i.count for i in its if i.status != "investigated")}


def format_ledger(rows: list[dict]) -> str:
    lines = ["Security coverage ledger", "-" * 24]
    for r in rows:
        if r["status"] == "NOT_APPLICABLE":
            continue
        extra = f", claimed-without-reading {r['claimed_without_reading']}" if r["claimed_without_reading"] else ""
        lines.append(f"{r['category']}: discovered {r['discovered']}, investigated {r['investigated']}, "
                     f"unresolved {r['unresolved']}{extra}, status {r['status']}")
    na = [r["category"] for r in rows if r["status"] == "NOT_APPLICABLE"]
    if na:
        lines.append("no surfaces enumerated: " + ", ".join(na))
    return "\n".join(lines)
