"""RepoMap's own detectors, and Checkov, as sources of canonical findings for the triage pipeline.

The native engine (`repomap.securityscan`) already finds taint-based injection, SSRF and path traversal, template and CORS misconfiguration,
Docker and IaC problems, repository hygiene, and (opt-in) secrets in git history. The external layer (`repomap.external`) already wraps
Checkov with diagnostics. This module does not re-implement any of that. It runs those existing engines and converts what they report,
without losing a field, into the single `Finding` the rest of the pipeline reads.

A native finding is a CANDIDATE like any other scanner hit: its confidence is a detector's confidence, not a verdict. It then goes through
the same pre-filter, Clef triage, hypothesis agent and verifier as a Semgrep finding does.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from .families import rule_family
from .scanners import ScannerDiagnostic, _snippet
from .schema import Finding

#: native/external rule family -> the coarse triage category used for display and Clef context
_FAMILY_CATEGORY = {
    "sqli": "sql-injection", "command-injection": "command-injection", "code-injection": "injection", "path-traversal": "path-traversal",
    "ssrf": "ssrf", "open-redirect": "open-redirect", "xss": "xss", "template-injection": "injection", "insecure-deserialization": "deserialization",
    "weak-crypto": "crypto", "hardcoded-secret": "secret", "secret-in-history": "secret", "missing-authorization": "authorization",
    "flask-bind-all-interfaces": "configuration", "flask-debug-enabled": "configuration", "permissive-cors": "configuration",
    "missing-csrf": "authentication", "container-root-user": "configuration", "container-dev-server": "configuration",
    "curl-pipe-shell": "configuration", "unpinned-ci-action": "dependency", "ci-permissions": "configuration",
    "unpinned-container-image": "dependency", "missing-subresource-integrity": "configuration",
    "committed-bytecode": "repository-hygiene", "committed-database": "repository-hygiene", "committed-os-metadata": "repository-hygiene",
    "committed-env-file": "repository-hygiene", "committed-private-key": "repository-hygiene", "committed-backup": "repository-hygiene",
    "committed-credential-file": "repository-hygiene", "committed-vendored-dependencies": "repository-hygiene", "committed-log-file": "repository-hygiene",
    "swallowed-exception": "error-handling", "dependency-update-policy": "dependency",
}
_SEV_OK = {"info", "low", "medium", "high", "critical"}


def _band(score: float | None) -> str:
    if score is None:
        return "medium"
    return "high" if score >= 0.61 else "medium" if score >= 0.31 else "low"


def convert(f: dict, repo: Path, *, engine: str = "repomap") -> Finding:
    """One RepoMap `model.Finding` (as a dict) to the canonical triage `Finding`. Every field the detector produced is kept."""
    rule = str(f.get("rule_id") or "")
    fam = rule_family(engine, rule, f.get("category") or "")
    engines = list(f.get("engines") or [engine])
    category = _FAMILY_CATEGORY.get(fam) or ("configuration" if engine == "checkov" else (f.get("category") or "other"))
    line = max(int(f.get("line") or 1), 1)
    score = f.get("confidence")
    sev = str(f.get("severity") or "medium").lower()
    meta = {k: f[k] for k in ("impact", "remediation", "nist", "mitre", "endpoint", "source", "sink", "flow_id", "reasoning", "language",
                              "validation", "related_tests") if f.get(k)}
    meta["native_id"] = f.get("id") or ""
    if rule == "secret-in-history":
        meta["history"] = True                       # a fact about the git history, which no agent tool can read
    meta["engines_reported"] = engines
    file = str(f.get("file") or "").replace("\\", "/")
    out = Finding(scanner=engine, rule_id=rule, title=str(f.get("title") or rule), category=category,
                  severity=sev if sev in _SEV_OK else "medium", confidence=_band(score if isinstance(score, (int, float)) else None),
                  file=file, line_start=line, line_end=line, message=str(f.get("message") or "")[:900],
                  snippet=_snippet(repo, file, line, line), metadata=meta, cwe=str(f.get("cwe") or ""), owasp=str(f.get("owasp") or ""),
                  evidence=[str(e)[:300] for e in (f.get("evidence") or [])][:12], engines=engines,
                  confidence_score=float(score) if isinstance(score, (int, float)) else None)
    return out


def native_findings(model: dict, repo: Path) -> tuple[list[Finding], ScannerDiagnostic]:
    """The findings the native engine produced when the repository was analysed (`analyze_repo(..., security=True)`).

    The model is passed in because the pipeline has already analysed the repository for its own context: this must not analyse it twice.
    Findings the engine itself suppressed are counted in the diagnostic, never silently discarded."""
    diag = ScannerDiagnostic(scanner="repomap", mode="native-engine")
    t0 = time.time()
    sec = (model or {}).get("security") or {}
    raw = sec.get("findings") or []
    if not sec:
        diag.status, diag.error = "failed", "the model carries no security section: analyze_repo was not run with security=True"
        return [], diag
    reported = [f for f in raw if f.get("status", "reported") != "suppressed"]
    suppressed = len(raw) - len(reported)
    out = [convert(f, repo) for f in reported]
    hist = sec.get("history") or {}
    diag.status, diag.findings_raw, diag.findings_normalized = "ok", len(raw), len(out)
    diag.files_scanned = (sec.get("summary") or {}).get("files_analyzed")
    diag.rulesets = [f"rules {((sec.get('versions') or {}).get('rules'))}", f"taint {((sec.get('versions') or {}).get('taint'))}"]
    if suppressed:
        diag.notes.append(f"{suppressed} finding(s) were suppressed by the native engine's own suppression rules and are not candidates")
    if hist.get("requested"):
        diag.mode = "native-engine+git-history"
        if hist.get("error"):
            diag.notes.append(f"git-history scan: {hist['error']}")
    hyg = sec.get("hygiene") or {}
    if hyg.get("error"):
        diag.notes.append(f"repository-hygiene scan: {hyg['error']}")
    diag.seconds = round(time.time() - t0, 2)
    return out, diag


def osv_findings(model: dict, repo: Path, timeout: int = 30) -> tuple[list[Finding], ScannerDiagnostic]:
    """Known-vulnerable dependencies, matched DETERMINISTICALLY by osv.dev against exact versions only (a lockfile's resolved version or an
    exact manifest pin). Nothing here involves a model. Only `{ecosystem, name, version}` leaves the machine; never source, never findings.
    Packages whose exact version cannot be established are listed in the diagnostic, so a quiet result is not mistaken for a clean one."""
    from dataclasses import asdict, is_dataclass

    from ..osv import check
    diag = ScannerDiagnostic(scanner="osv", mode="osv.dev lookup (sends ecosystem, package name and exact version only)")
    t0 = time.time()
    deps = ((model or {}).get("security") or {}).get("dependencies")
    if deps is None:
        diag.status, diag.error = "failed", "the model carries no dependency inventory: analyze_repo was not run with security=True"
        return [], diag
    found, od = check(deps, timeout=timeout)
    diag.files_scanned = len(deps)
    if od.get("error") and not od.get("queried"):
        diag.status, diag.error = "failed", "osv.dev lookup failed: " + od["error"]
        return [], diag
    out = []
    for f in found:
        d = asdict(f) if is_dataclass(f) else dict(f)
        c = convert(d, repo, engine="osv")
        c.category = "dependency"
        c.metadata["package"] = (d.get("source") or "")
        out.append(c)
    diag.status, diag.findings_raw, diag.findings_normalized = "ok", len(found), len(out)
    diag.notes.append(f"queried {od.get('queried', 0)} packages ({od.get('from_lockfile', 0)} at a lockfile version, "
                      f"{od.get('from_manifest_pin', 0)} at an exact manifest pin); {od.get('vulnerable', 0)} vulnerable")
    if od.get("details_missing"):
        diag.notes.append(f"{od['details_missing']} advisory detail(s) could not be fetched: their severity is the default 'medium', not a rating")
    if od.get("error"):
        diag.notes.append(f"osv.dev FAILED part-way ({od['error'][:120]}): {od.get('not_checked', 0)} package(s) with an exact version were NOT checked")
    if od.get("skipped_no_version"):
        diag.notes.append(f"{od['skipped_no_version']} package(s) NOT checked because their exact version is unknown (a range or none declared): "
                          + "; ".join(od.get("unresolved", [])[:8]))
    diag.seconds = round(time.time() - t0, 2)
    return out, diag


def checkov_findings(repo: Path, timeout: int = 300) -> tuple[list[Finding], ScannerDiagnostic]:
    """Checkov through RepoMap's existing adapter (which already works around Checkov's Windows path bugs and detects its silent failures)."""
    from ..external.checkov import CheckovScanner
    findings, d = CheckovScanner().run(repo, timeout=timeout)
    diag = ScannerDiagnostic(scanner="checkov", mode="iac")
    diag.exit_code, diag.seconds, diag.findings_raw, diag.files_scanned = d.exit_code, d.duration_sec, d.findings, d.resources_scanned
    diag.suspicious = bool(d.suspicious)
    if not d.available:
        diag.status, diag.error = "not_installed", d.error or "checkov is not installed"
        return [], diag
    if not d.ran:
        diag.status, diag.error = "failed", d.error or "checkov did not run"
        return [], diag
    from dataclasses import asdict
    out = [convert(asdict(f), repo, engine="checkov") for f in findings]
    diag.status, diag.findings_normalized = "ok", len(out)
    return out, diag
