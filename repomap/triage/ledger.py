"""The evidence ledger: what an investigation has already been shown, so the model is never sent the same lines twice and the loop can tell when it has stopped learning.

A tool loop re-sends its whole history on every turn. Much of that history is repetition: the opening already contains the flagged function, and the agent then reads the same
window of the same file; two reads overlap; a search returns hits an earlier search returned. None of it is evidence the model lacks. The ledger records, per file, every
line number already put in front of the model and every search hit already returned, and rewrites each new tool result so that it carries ONLY what is new, with a one-line
note saying what was left out. Line numbers are preserved, so evidence cited from a trimmed result still verifies against the file.

It also answers one question the loop needs: did this turn teach anything? A turn whose every result was a repeat is "stale"; after `stale_limit` stale turns in a row the
loop asks for its final answer instead of letting the agent circle.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .tools import ToolResult

_NUMBERED = re.compile(r"^(\d+): ")


@dataclass
class EvidenceLedger:
    lines: dict = field(default_factory=dict)        # file -> {line number: True} for every line already shown to the model
    hits: set = field(default_factory=set)           # grep hits ("file:line: text") already returned
    seen_results: set = field(default_factory=set)   # hashes of structural / definition / caller answers already returned
    stale_turns: int = 0                             # consecutive turns in which nothing new was learned
    omitted_chars: int = 0                           # characters of repeated material not re-sent (an exact count of what was withheld)
    steps: list = field(default_factory=list)

    def seed(self, file: str, numbered_source: str) -> None:
        """Lines already in the opening prompt (the flagged function)."""
        shown = self.lines.setdefault(file, {})
        for row in numbered_source.split("\n"):
            m = _NUMBERED.match(row)
            if m:
                shown[int(m.group(1))] = True

    def filter(self, name: str, args: dict, res: ToolResult) -> tuple[ToolResult, bool]:
        """The result to show the model, and whether it contained anything new."""
        if res.invalid or not res.ok:
            return res, True
        try:
            d = json.loads(res.text)
        except ValueError:
            return res, True
        if name == "read_file" and isinstance(d, dict) and "source" in d and "file" in d:
            return self._read(d, res)
        if name == "grep_repo" and isinstance(d, dict) and isinstance(d.get("matches"), list):
            return self._grep(d, res)
        key = hash((name, res.text))
        if key in self.seen_results:                                     # the same answer to a differently spelled question
            self.omitted_chars += len(res.text)
            return ToolResult(json.dumps({"note": f"{name} returned exactly what you already hold; nothing new"}), evidence=res.evidence, files=res.files), False
        self.seen_results.add(key)
        return res, True

    def _read(self, d: dict, res: ToolResult) -> tuple[ToolResult, bool]:
        shown = self.lines.setdefault(str(d["file"]), {})
        fresh, repeated = [], 0
        for row in str(d["source"]).split("\n"):
            m = _NUMBERED.match(row)
            if m and int(m.group(1)) in shown:
                repeated += 1
                self.omitted_chars += len(row) + 1                 # exactly what was left out of this result
                continue
            if m:
                shown[int(m.group(1))] = True
            fresh.append(row)
        if not repeated:
            return res, True
        if not any(_NUMBERED.match(r) for r in fresh):
            out = json.dumps({"file": d["file"], "start_line": d.get("start_line"), "end_line": d.get("end_line"),
                              "note": "these lines were already shown to you earlier in this investigation; nothing new"}, separators=(",", ":"))
            return ToolResult(out, evidence=res.evidence, files=res.files), False
        out = json.dumps({**d, "source": "\n".join(fresh), "note": f"{repeated} line(s) you were already shown were left out"}, ensure_ascii=False, separators=(",", ":"))
        return ToolResult(out, evidence=res.evidence, files=res.files), True

    def _grep(self, d: dict, res: ToolResult) -> tuple[ToolResult, bool]:
        fresh = [h for h in d["matches"] if h not in self.hits]
        self.omitted_chars += sum(len(h) + 4 for h in d["matches"] if h in self.hits)
        self.hits.update(fresh)
        if len(fresh) == len(d["matches"]):
            return res, True
        if not fresh:
            out = json.dumps({"pattern": d.get("pattern"), "note": "every match was already returned to you earlier; nothing new", "total": d.get("total")}, separators=(",", ":"))
            return ToolResult(out, evidence=res.evidence, files=res.files), False
        out = json.dumps({**d, "matches": fresh, "note": f"{len(d['matches']) - len(fresh)} match(es) already returned to you were left out"}, ensure_ascii=False, separators=(",", ":"))
        return ToolResult(out, evidence=res.evidence, files=res.files), True

    def end_turn(self, learned: list[bool]) -> int:
        """Record a turn. Returns the number of consecutive stale turns (0 when this turn taught something)."""
        self.stale_turns = 0 if (not learned or any(learned)) else self.stale_turns + 1
        return self.stale_turns
