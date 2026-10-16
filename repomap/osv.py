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
import re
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
DETAIL_WORKERS = 8
MAX_DETAIL_LOOKUPS = 1000      # distinct advisory ids fetched per scan (each id once, however many packages share it)
BATCH_SIZE = 1000


@dataclass
class OsvDiagnostic:
    requested: bool = True
    queried: int = 0
    skipped_no_version: int = 0            # packages whose exact version could not be established (a range, or nothing declared)
    unresolved: list = field(default_factory=list)    # their names (first 25), so "no vulnerabilities" is never mistaken for "checked"
    from_lockfile: int = 0                 # queried at a version taken from a lockfile
    from_manifest_pin: int = 0             # queried at an exact pin in a manifest
    details_missing: int = 0               # advisories whose detail (severity, CVE alias) could not be fetched; their severity is a default, not a rating
    not_checked: int = 0                   # packages with an exact version that were NOT checked because osv.dev failed part-way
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
        # Only an EXACT version can be matched against an advisory: one resolved from a lockfile, or pinned exactly in the manifest. A range
        # (">=2.0", "^4.17") is not "the installed version", and sending it would be a guess. Dicts from before the lockfile work carry
        # no `version_kind`; they are classified from their declared text the same way.
        if "version_kind" in d:
            version, kind = d.get("resolved_version"), d.get("version_kind")
        else:
            from .lockfiles import classify
            raw = (d.get("version") or "").strip()
            kind, version = classify(d.get("ecosystem", ""), raw)
            if not version and raw and re.fullmatch(r"v?\d[\w.+!\-]*", raw):        # a bare version number is what such callers meant by "version"
                kind, version = "exact", raw
        if eco is None:
            diag.skipped_unmapped_ecosystem += 1
            continue
        if not version:
            diag.skipped_no_version += 1
            if len(diag.unresolved) < 25:
                diag.unresolved.append(f"{d.get('name')} ({d.get('ecosystem')}) {d.get('declared') or d.get('version') or 'no version'}")
            continue
        if kind == "resolved":
            diag.from_lockfile += 1
        else:
            diag.from_manifest_pin += 1
        queries.append({"package": {"name": d["name"], "ecosystem": eco}, "version": version})
        query_deps.append({**d, "version": version})                     # downstream text shows the version that was actually queried

    if not queries:
        return [], vars(diag)

    results: list = []
    try:
        for i in range(0, len(queries), BATCH_SIZE):                 # a lockfile makes thousands of packages; osv.dev takes at most 1000 queries per call
            chunk = _post_json(f"{API_BASE}/querybatch", {"queries": queries[i:i + BATCH_SIZE]}, timeout).get("results", [])
            if len(chunk) != len(queries[i:i + BATCH_SIZE]):         # a short answer cannot be aligned with the packages asked about: do not guess
                raise ValueError(f"osv.dev answered {len(chunk)} results for {len(queries[i:i + BATCH_SIZE])} queries")
            results.extend(chunk)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        diag.error = f"{type(exc).__name__}: {exc}"[:300]
        if not results:
            return [], vars(diag)
        # Earlier batches did answer. Keep them, and say exactly how many packages were never checked: a partial answer is not a clean one.
    diag.not_checked = len(queries) - len(results)
    query_deps = query_deps[:len(results)]
    diag.queried = len(results)
    findings: list[Finding] = []
    # Every distinct advisory id is fetched ONCE, concurrently (a large lockfile names hundreds), before any finding is built. An id beyond
    # MAX_DETAIL_LOOKUPS or one whose fetch failed has no detail: its severity then reads "medium" and it cannot be de-duplicated by CVE alias,
    # and the diagnostic says how many were affected, so that "medium" is never mistaken for a rating.
    wanted: list[str] = []
    for result in results:
        for v in result.get("vulns") or []:
            if v.get("id") and v["id"] not in wanted:
                wanted.append(v["id"])
    details: dict[str, dict] = {}

    def fetch(vid: str):
        try:
            return vid, _get_json(f"{API_BASE}/vulns/{vid}", timeout)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return vid, None
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as ex:
        for vid, detail in ex.map(fetch, wanted[:MAX_DETAIL_LOOKUPS]):
            if detail is not None:
                details[vid] = detail
    lookups = len(details)
    diag.details_missing = len(wanted) - len(details)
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
            detail = details.get(vid) or {}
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
    src = dep.get("version_source") or dep.get("manifest", "")
    how = (f"declared {dep['declared']!r}, resolved to {dep.get('version')} by {src}" if dep.get("declared") and dep.get("version_kind") == "resolved"
           else f"{dep.get('version')} from {src}" + ("" if dep.get("direct", True) else " (transitive dependency)"))
    return Finding(
        rule_id=f"osv:{dep['name']}",
        title=f"{n} known vulnerabilit{plural}: {dep['name']} {dep.get('version') or ''}".strip(),
        severity=worst,
        confidence=0.9 if dep.get("version_kind") == "resolved" else 0.8,   # a database match at an exact version, not a heuristic; lower when only a manifest pin
        cwe=None, owasp=None, category="vulnerable-dependency",
        file=dep.get("manifest", ""), line=dep.get("line", 0) or 0, language="",
        message=(f"{dep['name']} {dep.get('version') or '?'} ({dep.get('ecosystem')}; {how}) has "
                 f"{n} known vulnerabilit{plural} (osv.dev): {preview}. Whether the vulnerable code is reachable from this project is not assessed."),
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


_DB_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def _severity_of(detail: dict) -> str:
    # GitHub advisories (and many others) carry a plain rating in database_specific.severity; CVSS vector strings are not scored here.
    rated = _DB_SEVERITY.get(str((detail.get("database_specific") or {}).get("severity", "")).upper())
    if rated:
        return rated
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
