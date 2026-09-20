from __future__ import annotations

from dataclasses import dataclass, field

from ..model import make_id

STATUS = {"open", "confirmed", "rejected", "insufficient"}


@dataclass
class Hypothesis:
    statement: str
    target: str                     # endpoint key / symbol / file:line
    kind: str                       # rule_id it relates to
    status: str = "open"
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    rejected_reason: str | None = None
    finding_id: str | None = None
    #: narrative only — what the investigator (LLM or otherwise) believes
    #: is still unknown about this lead. Never read by validator.py and
    #: never affects status; purely lets an investigation state track its
    #: own open questions instead of only in free-text reasoning.
    missing_evidence: list[str] = field(default_factory=list)
    id: str = ""

    def finalize(self) -> "Hypothesis":
        self.id = make_id("hyp", self.kind, self.target, self.statement)
        return self

    def to_dict(self) -> dict:
        return {
            "id": self.id, "statement": self.statement, "target": self.target,
            "kind": self.kind, "status": self.status, "confidence": self.confidence,
            "evidence": self.evidence, "rejected_reason": self.rejected_reason,
            "finding_id": self.finding_id, "missing_evidence": self.missing_evidence,
        }
