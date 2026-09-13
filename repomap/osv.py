"""Dependency-vulnerability lookup via OSV.dev — **the one feature in RepoMap
that calls the network**.

Everything else in this tool (parsing, taint, rules, Semgrep/Bandit/Gitleaks,
SCIP, the local embedder) is local by design. Real CVE/GHSA/PYSEC coverage for
*declared* dependencies genuinely requires an external vulnerability database —
there is no local, offline substitute for "is this exact version of this
package known-vulnerable." So this module exists, is opt-in (`security --osv`
/ the dashboard's OSV checkbox — never enabled by "maximum coverage" presets),
and sends only `{ecosystem, name, version}` for each declared dependency —
never file contents, never source code, never findings.

Uses stdlib `urllib` only — no new dependency for a feature most scans won't
enable. Any network failure (offline, DNS, timeout, non-200) degrades to an
empty result plus a diagnostic, exactly like the external scanners; it never
raises into `repomap security`.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .model import Finding

API_BASE = "https://api.osv.dev/v1"

#: RepoMap ecosystem id -> OSV ecosystem name (https://ossf.github.io/osv-schema/#affectedpackage-field)
ECOSYSTEM = {
    "pypi": "PyPI", "npm": "npm", "go": "Go", "cargo": "crates.io",
    "maven": "Maven", "composer": "Packagist", "nuget": "NuGet",
}

#: cap on individual GET /v1/vulns/{id} detail calls, so one dependency with a
#: huge advisory history can't turn an opt-in scan into hundreds of requests.
MAX_DETAIL_LOOKUPS = 40


@dataclass
class OsvDiagnostic:
    requested: bool = True
    queried: int = 0
    skipped_no_version: int = 0
    skipped_unmapped_ecosystem: int = 0
    vulnerable: int = 0
    detail_lookups: int = 0
    error: str | None = None


def check(dependencies: list[dict[str, Any]], *, timeout: int = 20) -> tuple[list[Finding], dict]:
    """`dependencies` is the same list of dicts already in `sec["dependencies"]`
    (ecosystem/name/version/manifest/line). Returns (findings, diagnostic)."""
    diag = OsvDiagnostic()
    queries, query_deps = [], []
    for d in dependencies:
        eco = ECOSYSTEM.get(d.get("ecosystem", ""))
        version = d.get("version")
        if eco is None:
            diag.skipped_unmapped_ecosystem += 1
            continue
        if not version:
            diag.skipped_no_version += 1
            continue
        queries.append({"package": {"name": d["name"], "ecosystem": eco}, "version": version})
        query_deps.append(d)

    if not queries:
        return [], vars(diag)

    try:
        batch = _post_json(f"{API_BASE}/querybatch", {"queries": queries}, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        diag.error = f"{type(exc).__name__}: {exc}"[:300]
        return [], vars(diag)

    diag.queried = len(queries)
    results = batch.get("results", [])
    findings: list[Finding] = []
    lookups = 0
    for dep, result in zip(query_deps, results):
        vuln_ids = [v["id"] for v in (result.get("vulns") or []) if v.get("id")]
        if not vuln_ids:
            continue
        diag.vulnerable += 1
        for vid in vuln_ids:
            detail = None
            if lookups < MAX_DETAIL_LOOKUPS:
                try:
                    detail = _get_json(f"{API_BASE}/vulns/{vid}", timeout)
                    lookups += 1
                except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                    detail = None
            findings.append(_to_finding(dep, vid, detail))
    diag.detail_lookups = lookups
    return findings, vars(diag)


def _to_finding(dep: dict, vuln_id: str, detail: dict | None) -> Finding:
    detail = detail or {}
    summary = (detail.get("summary") or detail.get("details") or "").strip()
    aliases = detail.get("aliases") or []
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    severity = _severity_of(detail)
    title = f"Known-vulnerable dependency: {dep['name']} {dep.get('version') or ''}".strip()
    ids = vuln_id + (f" ({cve})" if cve and cve != vuln_id else "")
    return Finding(
        rule_id=f"osv:{vuln_id}", title=title, severity=severity,
        confidence=0.9,   # this is a database match, not a heuristic — high but not 1.0
        cwe=None, owasp=None, category="vulnerable-dependency",
        file=dep.get("manifest", ""), line=dep.get("line", 0) or 0, language="",
        message=(f"{dep['name']} {dep.get('version') or '?'} ({dep.get('ecosystem')}) "
                 f"has known vulnerability {ids}" + (f": {summary[:200]}" if summary else ".")),
        evidence=[f"{dep.get('manifest','')}:{dep.get('line',0)} — {dep['name']} "
                  f"{dep.get('version') or '?'}", f"osv.dev/vulnerability/{vuln_id}"],
        source=dep["name"],   # lets UIs match this finding back to its dependency row
        reasoning=f"OSV.dev database match on {dep.get('ecosystem')} package "
                 f"{dep['name']}=={dep.get('version')}.",
        remediation="Upgrade to a version outside the affected range "
                   "(see the advisory link in evidence); re-run to confirm it clears.",
        engines=["osv"],
    ).finalize()


def _severity_of(detail: dict) -> str:
    for sev in detail.get("severity") or []:
        score = sev.get("score", "")
        # CVSS vector strings aren't scored here (no CVSS parser dependency) —
        # only the common "type: score" numeric form some OSV records carry.
        try:
            v = float(score)
        except (TypeError, ValueError):
            continue
        return ("critical" if v >= 9 else "high" if v >= 7 else
                "medium" if v >= 4 else "low")
    return "medium"   # unknown severity -> don't over- or under-state it


def _post_json(url: str, body: dict, timeout: int) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, timeout: int) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))
