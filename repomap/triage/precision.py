"""Precision: fewer findings that are not real, decided from facts about the repository rather than from a model's mood.

Three deterministic checks run before any model is called, and one piece of context travels with the investigation. Each removes or
labels a class of false positive that scanners cannot see, and each leaves a machine-readable reason on the record (nothing is dropped
silently, and a dropped finding keeps its evidence):

  * FRAMEWORK_MISMATCH  a rule written for a framework the repository does not use. A Django CSRF rule on a Flask project is a rule that
                        does not apply, not a vulnerability. Decided by the rule's own namespace against the repository's imports and
                        declared dependencies.
  * GUARD_PRESENT       the control the rule says is missing is present next to the flagged code (a form that renders `hidden_tag()` or a
                        CSRF token). Conservative: the evidence must sit in the same file within a few lines of the finding.
  * repository purpose  an intentionally vulnerable project (a CTF, a training lab, a "vulnerable by design" app) contains flaws that ARE
                        the exercise. `detect_repo_context` recognises such a project from its own README, name and directory layout, and
                        the agents are told, so that they can mark a flaw that is the exercise as `by_design` instead of asking the reader
                        to "fix" it. Flaws that endanger whoever clones or runs the project and belong to no exercise stay findings.

The report layer (`report.py`) additionally groups the same repeatable defect found in many places into one entry with its locations.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..sast.context import SecurityContext
from .families import rule_family
from .schema import ORIGIN_SCANNER, Finding, FindingAnalysis, State

# ---------------------------------------------------------------------------------------------------------------------------
# framework applicability
# ---------------------------------------------------------------------------------------------------------------------------

#: framework token in a rule id -> import roots and dependency names that show the repository uses it
_FRAMEWORKS = {
    "django": ("django",), "flask": ("flask", "flask_wtf", "flask_login", "flask_sqlalchemy"), "fastapi": ("fastapi",),
    "tornado": ("tornado",), "pyramid": ("pyramid",), "starlette": ("starlette",), "aiohttp": ("aiohttp",),
    "express": ("express",), "koa": ("koa",), "hapi": ("hapi", "@hapi"), "nestjs": ("@nestjs",), "react": ("react",), "angular": ("@angular",),
    "vue": ("vue",), "spring": ("org.springframework", "spring"), "struts": ("org.apache.struts", "struts"), "rails": ("rails", "actionpack"),
    "laravel": ("illuminate", "laravel"), "symfony": ("symfony",), "gin": ("github.com/gin-gonic",), "echo": ("github.com/labstack/echo",),
    "aspnet": ("microsoft.aspnetcore", "system.web"),
}
_RULE_SPLIT = re.compile(r"[.\-_/:]")


def frameworks_in_use(ctx: SecurityContext) -> set[str]:
    """Frameworks the repository demonstrably uses: from its imports and its declared dependencies, never from file names."""
    mods = {(i.get("module") or "").lower() for i in ctx.imports}
    raws = " ".join((i.get("raw") or "").lower() for i in ctx.imports)
    deps = {(d.get("name") or "").lower().replace("_", "-") for d in ctx.dependencies}
    used = set()
    for fw, roots in _FRAMEWORKS.items():
        for r in roots:
            rl = r.lower()
            if any(m == rl or m.startswith(rl + ".") or m.startswith(rl + "/") for m in mods) or rl.replace("_", "-") in deps \
                    or any(d == rl.replace("_", "-") or d.startswith(rl.replace("_", "-") + "-") for d in deps) or (("import " + rl) in raws):
                used.add(fw)
                break
    return used


def rule_framework(rule_id: str) -> str | None:
    """The framework a rule is written for, read from the rule's own namespace (`python.django.security...`), or None for a generic rule."""
    parts = [p for p in _RULE_SPLIT.split(rule_id.lower()) if p]
    for p in parts[:4]:                                  # the framework sits in the leading namespace, not in the rule's descriptive name
        if p in _FRAMEWORKS:
            return p
    return None


def framework_mismatch(f: Finding, used: set[str]) -> str:
    """A reason when the rule targets a framework the repository does not use, else ''."""
    if f.scanner not in ("semgrep",) and not f.rule_id.count("."):
        return ""
    fw = rule_framework(f.rule_id)
    if fw is None or fw in used:
        return ""
    return (f"the rule is written for {fw}, and the repository imports no {fw} module and declares no {fw} dependency "
            f"(it uses: {', '.join(sorted(used)) or 'no recognised web framework'})")


# ---------------------------------------------------------------------------------------------------------------------------
# guard present
# ---------------------------------------------------------------------------------------------------------------------------

_CSRF_GUARD = re.compile(r"(?i)hidden_tag\s*\(|csrf_token|csrfmiddlewaretoken|\{%\s*csrf_token|form\.csrf|X-CSRF-?Token|_csrf\b|antiforgery")
_CSRF_FAMILIES = {"missing-csrf"}


def guard_present(f: Finding, repo: Path, window: int = 25) -> str:
    """Evidence that the control a finding says is missing is right there, else ''. Only the same file, within `window` lines."""
    if f.scanner == "bandit" and f.rule_id in ("B603", "B607"):
        from ..noise import inert_subprocess_call
        try:
            return inert_subprocess_call((repo / f.file).read_text("utf-8", "replace").splitlines(), f.line_start)
        except OSError:
            return ""
    fam = rule_family(f.scanner, f.rule_id, f.category)
    if fam not in _CSRF_FAMILIES:
        return ""
    try:
        lines = (repo / f.file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return ""
    lo, hi = max(f.line_start - window, 1), min(max(f.line_end, f.line_start) + window, len(lines))
    for n in range(lo, hi + 1):
        if _CSRF_GUARD.search(lines[n - 1]):
            return f"{f.file}:{n} renders a CSRF control next to the flagged form: {lines[n - 1].strip()[:100]}"
    return ""


# ---------------------------------------------------------------------------------------------------------------------------
# what kind of repository this is
# ---------------------------------------------------------------------------------------------------------------------------

_PURPOSE = re.compile(
    r"(?i)intentionally\s+(?:vulnerable|insecure|flawed)|deliberately\s+(?:vulnerable|insecure|flawed)|vulnerable[\s-]+by[\s-]+design|"
    r"capture[\s-]+the[\s-]+flag|\bctf\b|damn\s+vulnerable|security\s+(?:training|education|lab|playground)|educational\s+(?:purposes|application|platform)|"
    r"hands[\s-]on\s+(?:lab|labs|challenges)|wargame|learn(?:ing)?\s+(?:about\s+)?(?:application\s+|web\s+)?security\s+by\s+exploiting|"
    r"purposely\s+(?:vulnerable|insecure)|designed\s+to\s+be\s+(?:exploited|vulnerable)")
_NAME = re.compile(r"(?i)(dvwa|webgoat|juice[-_ ]?shop|vulnerable|vuln|ctf|goat|bwapp|mutillidae|hackme|wargame|insecure|promptme)")
_LAB_DIRS = {"challenges", "challenge", "labs", "lab", "exercises", "levels", "ctf", "vulnerable", "wargames"}
_DOCS = ("README.md", "README.rst", "README.txt", "README", "docs/README.md", "CONTRIBUTING.md", "project.owasp.yaml", "index.md")


def detect_repo_context(repo: Path, ctx: SecurityContext | None = None) -> dict:
    """Is this an intentionally vulnerable project? Decided from the project's own words, its name and its directory layout, and reported
    with the signals so a reader can disagree. Two independent kinds of signal are required (a single README sentence is not enough)."""
    signals: list[str] = []
    for name in _DOCS:
        p = repo / name
        if p.is_file():
            try:
                head = p.read_text("utf-8", "replace")[:12000]
            except OSError:
                continue
            m = _PURPOSE.search(head)
            if m:
                signals.append(f"{name} says: \"{m.group(0).strip()[:60]}\"")
    if _NAME.search(repo.name):
        signals.append(f"repository name '{repo.name}'")
    lab_paths: list[str] = []
    seen_dirs = {p.relative_to(repo).as_posix() for p in repo.glob("*") if p.is_dir()} | \
                {p.relative_to(repo).as_posix() for p in repo.glob("*/*") if p.is_dir()}
    for d in sorted(seen_dirs):
        if d.rsplit("/", 1)[-1].lower() in _LAB_DIRS:
            lab_paths.append(d)
    if lab_paths:
        signals.append("lab directories: " + ", ".join(lab_paths[:3]))
    readme_signal = any("says:" in s for s in signals)
    other = len(signals) - (1 if readme_signal else 0)
    kind = "intentionally_vulnerable" if (readme_signal and other >= 1) or sum("says:" in s for s in signals) >= 2 else "normal"
    return {"kind": kind, "signals": signals[:6], "lab_paths": lab_paths[:6]}


def context_brief(rc: dict | None, compact: bool = False) -> str:
    """The paragraph the agents receive for an intentionally vulnerable project ('' otherwise). `compact` is the same rule in fewer words."""
    if not rc or rc.get("kind") != "intentionally_vulnerable":
        return ""
    if compact:
        return ("REPOSITORY PURPOSE: intentionally vulnerable training material (" + "; ".join(rc.get("signals", [])[:2]) + "). A flaw that IS the exercise (the injectable query, "
                "the leaked flag, the weak guard a challenge teaches) is not a defect to fix: set \"by_design\": true and name the exercise. A flaw that harms whoever clones "
                "or runs the project and belongs to no exercise (a debug console or bind-all against the project's own safety text, real credentials in history, build or "
                "supply-chain gaps) is NOT by design. Judge each on its own.")
    return ("REPOSITORY PURPOSE: this project is intentionally vulnerable training material (" + "; ".join(rc.get("signals", [])[:3]) + "). "
            "A flaw that IS the exercise - the injectable query, the leaked flag, the weak model guard a challenge teaches - is the product, not a "
            "defect to fix: if a finding is exactly that, set \"by_design\": true and say which exercise it is. A flaw that harms whoever clones or "
            "runs the project and belongs to no exercise (a debug console or bind-all contradicting the project's own safety instructions, real "
            "credentials in git history, build or supply-chain gaps) is NOT by design. Judge each on its own.")


# ---------------------------------------------------------------------------------------------------------------------------
# applying the deterministic checks
# ---------------------------------------------------------------------------------------------------------------------------

#: The only families a verifier may call "by design" in an intentionally vulnerable project: the application-level weaknesses a challenge teaches. A
#: deployment or posture gap (a debug console, a bind-all contradicting the docs, a root container, a mutable image tag), a supply-chain gap and anything in
#: git history harms whoever runs or clones the project and belongs to no exercise, so a "by design" claim for them is rejected whoever makes it.
BY_DESIGN_ELIGIBLE = {"sqli", "command-injection", "code-injection", "path-traversal", "ssrf", "open-redirect", "xss", "template-injection",
                      "insecure-deserialization", "hardcoded-secret", "missing-authorization", "missing-csrf", "weak-crypto"}


def by_design_allowed(f: Finding) -> bool:
    from .dedupe import family_of
    return family_of(f) in BY_DESIGN_ELIGIBLE and not f.metadata.get("history")


MAX_GROUP_LOCATIONS = 40


def group_repeatable(findings: list[Finding], analyses: dict) -> int:
    """Collapse the same repeatable defect found in many places into ONE candidate, before any model sees it.

    Findings of a `GROUPABLE` family with the same severity become a group: the highest-severity one (then the first by path) is the representative
    and is what the agents investigate; the others are recorded as `GROUPED` (never silently dropped), their locations are kept on the
    representative (`metadata["group"]`), and the agents are told about them. A verdict is therefore a verdict on the PATTERN at the representative:
    the report says how many locations share it and that the others were not individually examined. Returns how many findings were folded away."""
    from .dedupe import family_of
    from .families import GROUPABLE
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    buckets: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.state != State.PREFILTERED.value or ORIGIN_SCANNER not in f.origins or f.metadata.get("history"):
            continue
        fam = family_of(f)
        if fam in GROUPABLE:
            buckets.setdefault((fam, f.severity), []).append(f)
    folded = 0
    for (fam, _sev), members in buckets.items():
        if len(members) < 2:
            continue
        members.sort(key=lambda f: (order.get(f.severity, 5), f.file, f.line_start))
        rep, rest = members[0], members[1:]
        rep.metadata["group"] = [{"id": m.id, "location": m.normalized_location, "scanner": m.scanner, "rule_id": m.rule_id, "severity": m.severity}
                                 for m in members[:MAX_GROUP_LOCATIONS]]
        rep.metadata["group_size"] = len(members)
        for m in rest:
            a = analyses.setdefault(m.id, FindingAnalysis(m.id))
            a.prefilter = {**(a.prefilter or {}), "keep": False, "decided_by": "deterministic", "classification": "grouped", "grouped_into": rep.id,
                           "reason": f"the same repeatable defect ({fam}) as {rep.normalized_location}; investigated once there, listed with its locations"}
            m.state = a.state = State.DROPPED.value
            m.drop_reason = "GROUPED"
            folded += 1
    return folded


def apply_precision(findings: list[Finding], analyses: dict, repo: Path, ctx: SecurityContext) -> dict:
    """Drop scanner findings that cannot be real, with the reason and evidence on the record. Returns counts by reason."""
    used = frameworks_in_use(ctx)
    counts: dict[str, int] = {}
    for f in findings:
        if f.state != State.PREFILTERED.value or ORIGIN_SCANNER not in f.origins:
            continue
        why = framework_mismatch(f, used)
        code = "FRAMEWORK_MISMATCH"
        if not why:
            why, code = guard_present(f, repo), "GUARD_PRESENT"
        if not why:
            continue
        a = analyses.setdefault(f.id, FindingAnalysis(f.id))
        a.prefilter = {**(a.prefilter or {}), "keep": False, "reason": why, "decided_by": "deterministic", "classification": code.lower()}
        f.state = a.state = State.DROPPED.value
        f.drop_reason = code
        counts[code] = counts.get(code, 0) + 1
    return counts
