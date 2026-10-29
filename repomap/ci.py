"""CI-mode orchestration: scope a security run to what a PR changed and
emit GitHub-friendly output (workflow annotations + a job-summary Markdown
block), advisory by default.

`repomap ci` runs the same deterministic pipeline as `repomap security
--since <base>`. By default (`--scope new`) it also scans the merge base and
reports only findings the PR introduced, wherever they are, plus an FYI list
of pre-existing ones in code the PR edits (see `repomap/prscope.py`).
`--scope files` keeps the older behaviour: every finding whose file the PR
touched. Either way it is deterministic triage: no LLM is needed to cut
review noise down to the change.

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

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .report_security import finding_block

SEV_ORDER = ["info", "low", "medium", "high", "critical"]

#: GitHub workflow-command text escaping (order matters: % first).
_ESCAPE = (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"))


def _git(repo: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    return (out.stdout.strip() or None) if out.returncode == 0 else None


def resolve_base(repo: Path, explicit: str | None = None, env=None) -> tuple[str | None, str]:
    """The ref to diff against, and why. `None` means "scan everything".

    * a ref given on the command line is used as it is;
    * a pull-request job (`GITHUB_BASE_REF`) diffs against `origin/<base branch>`;
    * a push to a feature branch diffs against the repository's default branch (`origin/HEAD`, else main/master/develop), so the run reviews
      what THIS BRANCH changed;
    * a push to the default branch, or a checkout where no base can be found (a shallow clone: use `fetch-depth: 0`), scans the whole
      repository and says so, instead of failing or silently reviewing nothing."""
    env = os.environ if env is None else env
    if explicit and explicit != "auto":
        return explicit, "given on the command line"
    pr_base = env.get("GITHUB_BASE_REF")
    if pr_base:
        cand = f"origin/{pr_base}"
        return (cand, f"pull request base {cand}") if _git(repo, "rev-parse", "--verify", "--quiet", cand) else \
            (None, f"pull request base {cand} is not fetched (use fetch-depth: 0): scanning the whole repository")
    current = env.get("GITHUB_REF_NAME") or _git(repo, "rev-parse", "--abbrev-ref", "HEAD") or ""
    head = _git(repo, "symbolic-ref", "--short", "refs/remotes/origin/HEAD") or ""
    default = env.get("REPOMAP_DEFAULT_BRANCH") or (head.split("/", 1)[1] if "/" in head else "")
    if not default:
        default = next((b for b in ("main", "master", "develop")
                        if _git(repo, "rev-parse", "--verify", "--quiet", f"origin/{b}") or _git(repo, "rev-parse", "--verify", "--quiet", b)), "")
    if not default:
        return None, "no default branch found: scanning the whole repository"
    if current == default:
        return None, f"on the default branch ({default}): scanning the whole repository"
    cand = f"origin/{default}"
    if not _git(repo, "rev-parse", "--verify", "--quiet", cand):
        if _git(repo, "rev-parse", "--verify", "--quiet", default):          # a local-only checkout (no remote): the local branch is the base
            return default, f"branch {current or 'HEAD'} against the local branch {default}"
        return None, f"{cand} is not fetched (use fetch-depth: 0): scanning the whole repository"
    return cand, f"branch {current or 'HEAD'} against {cand}"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: list[dict], version: str = "") -> str:
    """SARIF 2.1.0 for GitHub code scanning. Only what the finding already says: no verdicts are added, and `kind` stays `review`."""
    rules, results = {}, []
    for f in findings:
        rid = f["rule_id"]
        rules.setdefault(rid, {"id": rid, "name": f.get("title", rid), "shortDescription": {"text": f.get("title", rid)},
                               "properties": {"tags": [x for x in (f.get("cwe"), f.get("owasp")) if x]}})
        results.append({"ruleId": rid, "level": _SARIF_LEVEL.get(f["severity"], "warning"), "kind": "review",
                        "message": {"text": f["message"][:900]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"].replace(chr(92), "/")},
                                                            "region": {"startLine": max(int(f.get("line") or 1), 1)}}}],
                        "partialFingerprints": {"repomapFinding/v1": f.get("id", "")},
                        "properties": {"confidence": f.get("confidence"), "severity": f["severity"], "engines": f.get("engines", [])}})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "RepoMap", "version": version, "informationUri": "https://github.com", "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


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


def render_pr_summary(security_model: dict[str, Any], tiers: dict[str, list[dict]], base: str,
                      changed_files: list[str]) -> str:
    """Step summary for `--scope new` (see `prscope`): full detail for what this pull request introduced or made
    worse, where its analysis was incomplete, a collapsed FYI list for pre-existing issues in code it edits, and
    only counts for everything else. "No new findings" is only said when nothing was left unanalysed."""
    new, worse, touched = tiers["new"], tiers.get("worsened", []), tiers["touched"]
    gaps = tiers.get("inconclusive", [])
    lines: list[str] = []
    w = lines.append
    w("## RepoMap security review (introduced by this pull request)")
    w("")
    w(f"Compared with `{base}` · {len(changed_files)} file(s) changed · "
      f"{len(new)} new · {len(worse)} worsened · {len(gaps)} inconclusive · "
      f"{len(touched)} pre-existing in edited code · "
      f"{len(tiers['backlog'])} elsewhere (not shown) · {len(tiers['fixed'])} fixed by this change")
    w("")
    if not new and not worse:
        w("No new or worsened findings." if not gaps else
          "**No new or worsened findings were found, but the analysis of this change is incomplete** (see "
          "*Inconclusive* below). This is not a clean result.")
    for title, items, why in (("new finding(s)", new, None), ("worsened finding(s)", worse, "worsened_reason")):
        if not items:
            continue
        counts: dict[str, int] = {}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        rollup = " · ".join(f"{sev} {counts[sev]}" for sev in reversed(SEV_ORDER) if sev in counts)
        w(f"**{len(items)} {title}** — {rollup}")
        w("")
        for f in sorted(items, key=lambda f: (-SEV_ORDER.index(f["severity"]), -f["confidence"])):
            if why:
                w(f"> **Why this is attributed to this pull request:** {f[why]}")
                w("")
            finding_block(w, f, security_model)
    if gaps:
        w("")
        w(f"### Inconclusive: {len(gaps)} place(s) where this change was not fully analysed")
        w("")
        for g in gaps:
            w(f"- **{g['kind']}** `{g['where']}`: {g['detail']}")
    if touched:
        w("")
        w(f"<details><summary>{len(touched)} pre-existing finding(s) in code this pull request edits "
          "(FYI, not introduced here, does not block)</summary>")
        w("")
        for f in sorted(touched, key=lambda f: (-SEV_ORDER.index(f["severity"]), f["file"], f["line"])):
            w(f"- **{f['severity']}** `{f['rule_id']}` at `{f['file']}:{f['line']}`: {f['title']} ({f['touch_reason']})")
        w("")
        w("</details>")
    if tiers.get("superseded"):
        w("")
        w(f"<details><summary>{len(tiers['superseded'])} finding(s) present at `{base}` were replaced by a worse one "
          "(not fixed)</summary>")
        w("")
        for f in tiers["superseded"]:
            w(f"- `{f['rule_id']}` at `{f['file']}:{f['line']}` (line at the base) is now reported as `{f['superseded_by']}`")
        w("")
        w("</details>")
    if tiers["fixed"]:
        w("")
        w(f"<details><summary>{len(tiers['fixed'])} finding(s) present at `{base}` are gone after this change"
          "</summary>")
        w("")
        for f in sorted(tiers["fixed"], key=lambda f: (f["file"], f["line"])):
            w(f"- `{f['rule_id']}` at `{f['file']}:{f['line']}` (line at the base): {f['title']}")
        w("")
        w("</details>")
    return "\n".join(lines) + "\n"


def write_step_summary(text: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)
