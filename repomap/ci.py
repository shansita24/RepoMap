"""CI-mode orchestration: scope a security run to a PR's changed files and
emit GitHub-friendly output (workflow annotations + a job-summary Markdown
block), advisory by default.

`repomap ci` runs the same deterministic pipeline as `repomap security
--since <base>` and then filters findings down to files the diff actually
touched, so a PR only surfaces issues in the files it changed — not the
repo's entire pre-existing backlog. That filtering is itself the cheap,
deterministic "70%" triage: no LLM is needed to cut review noise down to
the diff.

This module itself makes no network call by default — the only opt-in one
that lives here is `--post-comment` (`repomap/github.py`), off unless you
ask for it, using a `GITHUB_TOKEN` RepoMap never stores or logs. Otherwise
posting an actual PR comment is left to the calling workflow, which already
holds a `GITHUB_TOKEN` of its own; see docs/ci-integration.md. (RepoMap's
other network calls, both also opt-in: `security --osv`, and cloning a
`path` that's itself a git URL — see docs/limitations.md for the complete
list.)
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .report_security import finding_block

SEV_ORDER = ["info", "low", "medium", "high", "critical"]

#: GitHub workflow-command text escaping (order matters: % first).
_ESCAPE = (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"))


def filter_findings_to_changed(security_model: dict[str, Any],
                                changed: set[str]) -> list[dict]:
    """Findings whose primary location is one of the changed files.

    Findings outside the diff are not dropped from the run — they still
    appear in the full JSON/MD artifact — just excluded from PR-facing
    annotations/summary, which should reflect what this change touched.
    """
    return [f for f in security_model.get("findings", []) if f["file"] in changed]


def _escape(text: str) -> str:
    for a, b in _ESCAPE:
        text = text.replace(a, b)
    return text


def format_annotations(findings: list[dict]) -> list[str]:
    """GitHub Actions workflow-command lines (`::warning ...` / `::error ...`)
    that surface each finding inline on the PR diff."""
    lines = []
    for f in findings:
        level = "error" if f["severity"] in ("critical", "high") else "warning"
        mapping = " / ".join(x for x in (f.get("cwe"), f.get("owasp")) if x)
        detail = f"{f['message']} (confidence {f['confidence']:.0%}"
        detail += f", {mapping})" if mapping else ")"
        title = _escape(f"{f['rule_id']} — {f['severity']}")
        lines.append(f"::{level} file={f['file']},line={f['line']},title={title}::"
                      f"{_escape(detail)}")
    return lines


def render_step_summary(security_model: dict[str, Any], changed_findings: list[dict],
                        base: str, changed_files: list[str]) -> str:
    """Markdown for `$GITHUB_STEP_SUMMARY` (or a plain file), scoped to the
    changed-file findings only."""
    lines: list[str] = []
    w = lines.append
    w("## RepoMap security review (changed files)")
    w("")
    w(f"Diff base: `{base}` · {len(changed_files)} file(s) changed")
    w("")
    if not changed_findings:
        w("No findings in the changed files.")
        return "\n".join(lines) + "\n"

    counts: dict[str, int] = {}
    for f in changed_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    rollup = " · ".join(f"{sev} {counts[sev]}" for sev in reversed(SEV_ORDER) if sev in counts)
    w(f"**{len(changed_findings)} finding(s)** — {rollup}")
    w("")
    ordered = sorted(changed_findings,
                     key=lambda f: (-SEV_ORDER.index(f["severity"]), -f["confidence"]))
    for f in ordered:
        finding_block(w, f, security_model)
    return "\n".join(lines) + "\n"


def write_step_summary(text: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)
