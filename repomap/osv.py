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

        # One dependency easily has a dozen+ OSV ids (GHSA + PyPI Advisory DB
        # + OSS-Fuzz often all describe the *same* underlying CVE) — dedupe by
        # CVE alias where we have one, so the report has one row per real
        # advisory instead of one per database that happened to publish it.
        advisories: list[dict] = []
        seen: set[str] = set()
        for vid in vuln_ids:
            detail = None
            if lookups < MAX_DETAIL_LOOKUPS:
                try:
                    detail = _get_json(f"{API_BASE}/vulns/{vid}", timeout)
                    lookups += 1
                except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                    detail = None
            detail = detail or {}
            cve = next((a for a in (detail.get("aliases") or []) if a.startswith("CVE-")), None)
            key = cve or vid
            if key in seen:
                continue
            seen.add(key)
            advisories.append({
                "id": vid, "cve": cve,
                "summary": (detail.get("summary") or detail.get("details") or "").strip(),
                "severity": _severity_of(detail),
            })
        findings.append(_to_finding(dep, advisories))
    diag.detail_lookups = lookups
    return findings, vars(diag)


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _to_finding(dep: dict, advisories: list[dict]) -> Finding:
    n = len(advisories)
    plural = "y" if n == 1 else "ies"
    worst = max((a["severity"] for a in advisories), key=lambda s: _SEV_RANK.get(s, 2))
    label = lambda a: a["cve"] or a["id"]
    preview = ", ".join(label(a) for a in advisories[:3]) + (f", +{n - 3} more" if n > 3 else "")
    return Finding(
        rule_id=f"osv:{dep['name']}",
        title=f"{n} known vulnerabilit{plural}: {dep['name']} {dep.get('version') or ''}".strip(),
        severity=worst,
        confidence=0.9,   # this is a database match, not a heuristic — high but not 1.0
        cwe=None, owasp=None, category="vulnerable-dependency",
        file=dep.get("manifest", ""), line=dep.get("line", 0) or 0, language="",
        message=(f"{dep['name']} {dep.get('version') or '?'} ({dep.get('ecosystem')}) has "
                 f"{n} known vulnerabilit{plural} (osv.dev): {preview}"),
        evidence=[f"{a['id']}" + (f" ({a['cve']})" if a["cve"] else "")
                  + (f" — {a['summary'][:160]}" if a["summary"] else "")
                  for a in advisories],
        source=dep["name"],   # lets UIs match this finding back to its dependency row
        reasoning=f"OSV.dev database match on {dep.get('ecosystem')} package "
                 f"{dep['name']}=={dep.get('version')} — {n} distinct advisor{plural} "
                 f"after de-duplicating by CVE alias.",
        remediation="Upgrade to a version outside the affected range(s) — see the "
                   "advisory ids in evidence; re-run to confirm it clears.",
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
