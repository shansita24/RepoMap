"""The evidence-first finding model and the deterministic check that backs every claim.

An AI-proposed finding is a *candidate* until its evidence is checked against the repository on disk:
every cited file must exist inside the repository, every cited line range must exist, and any quoted
code must actually appear in that range (whitespace-normalised). A candidate whose evidence fails the
check cannot be CONFIRMED, whatever the model or the verifier said.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

CONFIRMED, LIKELY, UNCERTAIN, REJECTED = "CONFIRMED", "LIKELY", "UNCERTAIN", "REJECTED"
VERDICTS = (CONFIRMED, LIKELY, UNCERTAIN, REJECTED)
_RANK = {REJECTED: 0, UNCERTAIN: 1, LIKELY: 2, CONFIRMED: 3}
SEVERITIES = ("critical", "high", "medium", "low")

#: the coverage checklist a lead agent works through (investigators are assigned subsets of it)
COVERAGE = (
    "authentication", "authorization", "session-management", "input-validation", "injection", "ssrf",
    "path-traversal", "file-upload", "deserialization", "xss", "csrf", "sql-nosql-injection",
    "command-injection", "secrets", "cryptography", "sensitive-data-exposure", "business-logic",
    "race-conditions", "configuration", "container-security", "kubernetes", "iac", "supply-chain", "oauth",
    "jwt", "webhooks", "graphql", "websockets", "llm-agent-security", "multi-tenant-isolation",
    "cross-service-trust", "privilege-escalation", "exception-handling",
)


@dataclass
class Evidence:
    file: str
    start_line: int = 0
    end_line: int = 0
    symbol: str = ""
    reason: str = ""
    quote: str = ""                  # optional verbatim code; verified against the file when present
    verified: bool | None = None     # None = not checked yet
    problem: str = ""                # why verification failed


@dataclass
class AgentFinding:
    title: str
    category: str = ""
    severity: str = "medium"
    confidence: float = 0.0
    description: str = ""
    attack_path: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    security_invariant: str = ""
    exploitability: str = ""
    impact: str = ""
    recommendation: str = ""
    verification: str = ""
    verdict: str = UNCERTAIN
    attacker_controlled: str = ""
    sources: list[str] = field(default_factory=list)        # which analysts reported / merged into this
    service: str = ""                                       # multi-repo: which member the evidence is in
    limitation: str = ""                                    # STATIC ANALYSIS LIMITATION text, when applicable
    steps: int = 0
    id: str = ""
    related: list[str] = field(default_factory=list)        # work-queue item ids (native candidates / surfaces) it concerns
    security_control_missing: bool | None = None            # verifier (a): the control gap exists as the evidence shows
    exploitability_confidence: float | None = None          # verifier (b): how likely it is exploitable as deployed
    deployment_assumptions: list[str] = field(default_factory=list)
    origin: str = ""                                        # "candidate" (led by a native finding) | "discovered"
    family: str = ""                                        # root-cause family: access | input | data | errors | deploy | ...

    def finalize(self) -> "AgentFinding":
        key = "|".join([self.title.lower(), *sorted({f"{e.file}:{e.start_line}" for e in self.evidence})])
        self.id = "af_" + hashlib.sha1(key.encode()).hexdigest()[:12]
        return self

    def as_dict(self) -> dict:
        return asdict(self)


def normalise_severity(s: str | None) -> str:
    s = (s or "").lower().strip()
    return s if s in SEVERITIES else ("high" if s in ("severe", "major") else "medium")


def worse(a: str, b: str) -> str:
    """The less-confident of two verdicts."""
    return a if _RANK[a] <= _RANK[b] else b


def rank(verdict: str) -> int:
    return _RANK.get(verdict, 0)


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


def safe_path(repo: Path, rel: str) -> Path | None:
    """`rel` resolved inside `repo`, or None for anything that escapes it (traversal, absolute paths, symlinks)."""
    if not rel or "\x00" in rel:
        return None
    root = repo.resolve()
    try:
        p = (root / rel.replace("\\", "/").lstrip("/")).resolve()
    except (OSError, ValueError):
        return None
    try:
        p.relative_to(root)
    except ValueError:
        return None
    return p if p.is_file() else None


def verify_evidence(repo: Path, ev: Evidence, read: "callable | None" = None) -> Evidence:
    """Check one evidence item against the repository on disk and fill `verified` / `problem`."""
    p = safe_path(repo, ev.file)
    if p is None:
        ev.verified, ev.problem = False, "file does not exist in the repository"
        return ev
    text = read(p) if read else p.read_text("utf-8", "replace")
    lines = text.splitlines()
    start = max(int(ev.start_line or 0), 0)
    end = max(int(ev.end_line or start), start)
    if start and start > len(lines):
        ev.verified, ev.problem = False, f"line {start} is beyond the end of the file ({len(lines)} lines)"
        return ev
    if ev.quote:
        window = "\n".join(lines[max(start - 1 - 3, 0): end + 3]) if start else text
        if _norm(ev.quote) not in _norm(window):
            if start and _norm(ev.quote) in _norm(text):
                ev.verified, ev.problem = False, "quoted code exists in the file but not at the cited lines"
            else:
                ev.verified, ev.problem = False, "quoted code does not appear in the file"
            return ev
    elif not start:
        ev.verified, ev.problem = False, "no line range and no quote: nothing to check"
        return ev
    ev.verified, ev.problem = True, ""
    return ev


def evidence_gate(repo: Path, f: AgentFinding, *, minimum: int = 1) -> tuple[bool, str]:
    """True when the finding has at least `minimum` evidence items and *all* of them verify."""
    if len(f.evidence) < minimum:
        return False, "no concrete repository evidence"
    for e in f.evidence:
        if e.verified is None:
            verify_evidence(repo, e)
    bad = [e for e in f.evidence if not e.verified]
    if bad:
        return False, "; ".join(f"{e.file}:{e.start_line} {e.problem}" for e in bad[:3])
    return True, ""


def prune_evidence(repo: Path, f: AgentFinding) -> tuple[list[Evidence], list[Evidence]]:
    """Verify every evidence item; return (kept, dropped). Unverifiable items are removed from the finding
    (and disclosed by the caller): a claim stands on the evidence that checks out, never on what does not."""
    for e in f.evidence:
        if e.verified is None:
            verify_evidence(repo, e)
    kept = [e for e in f.evidence if e.verified]
    dropped = [e for e in f.evidence if not e.verified]
    return kept, dropped


def parse_evidence(items) -> list[Evidence]:
    out: list[Evidence] = []
    for it in items or []:
        if not isinstance(it, dict) or not it.get("file"):
            continue
        try:
            s = int(it.get("start_line") or it.get("line") or 0)
            e = int(it.get("end_line") or s)
        except (TypeError, ValueError):
            s = e = 0
        out.append(Evidence(str(it["file"]).strip(), s, e, str(it.get("symbol") or ""), str(it.get("reason") or ""),
                            str(it.get("quote") or "")))
    return out
