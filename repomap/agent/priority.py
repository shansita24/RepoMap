"""Deterministic investigation-order hints — not a vulnerability score.

`score_endpoints` reuses signals already proven reliable elsewhere in this
codebase (the same checks `validator.py` and the business-logic hypothesis
generator use) to rank endpoints by how much they look worth a closer look.
It answers "where should an investigator start," never "how vulnerable is
this" — no LLM involved, nothing here can mark anything confirmed, and a
low score means "fewer of these signals fired," not "safe."
"""
from __future__ import annotations

from ..query import Query
from . import validator


def score_endpoints(q: Query) -> list[dict]:
    findings_by_file = set()
    for f in q.get_findings():
        findings_by_file.add(f["file"])

    scored = []
    for e in q.get_endpoints():
        handler = e["handler"]
        key = f"{e['method']} {e['path']}"
        score = 0.0
        signals: list[str] = []

        if validator.ID_PARAM_IN_PATH.search(e["path"]):
            score += 1
            signals.append("id-shaped path parameter")

        reaches_db, _ = validator.check_reaches_resource(q, handler)
        if reaches_db:
            score += 1
            signals.append("reaches a database operation")

        reaches_ext, _ = validator.check_reaches_external(q, handler)
        if reaches_ext:
            score += 1
            signals.append("reaches an external service")

        no_authz, _ = validator.check_no_authz(q, key, handler)
        if no_authz:
            score += 1
            signals.append("no authorization check found")
        else:
            owned, _ = validator.check_ownership_verified(q, handler)
            if not owned:
                score += 0.5
                signals.append("authorization present but no ownership-check")

        if e["file"] in findings_by_file:
            score += 1
            signals.append("file already has a deterministic finding")

        scored.append({
            "endpoint": key, "handler": handler, "file": e["file"], "line": e["line"],
            "score": score, "signals": signals,
        })

    scored.sort(key=lambda s: s["score"], reverse=True)
    return scored
