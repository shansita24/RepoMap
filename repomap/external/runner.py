"""Orchestrates the external scanners: pick which run, run each with a
timeout, collect diagnostics, never let one engine's failure affect another's
or abort the scan."""
from __future__ import annotations

from pathlib import Path

from ..model import Finding
from .bandit import BanditScanner
from .base import ExternalScanner, ScanDiagnostic
from .checkov import CheckovScanner
from .shellcheck import ShellCheckScanner
from .gitleaks import GitleaksScanner
from .semgrep import SemgrepScanner

ENGINES: dict[str, ExternalScanner] = {
    "semgrep": SemgrepScanner(),
    "bandit": BanditScanner(),
    "gitleaks": GitleaksScanner(),
    "checkov": CheckovScanner(),
    "shellcheck": ShellCheckScanner(),
}

DEFAULT_TIMEOUT = 120


def resolve_engines(spec: str | None) -> tuple[list[str], list[str]]:
    """`spec` is None/"all"/"" -> every known engine; else a comma list.
    Returns (known_engine_names, unknown_names_for_a_diagnostic)."""
    if not spec or spec.lower() == "all":
        return list(ENGINES), []
    wanted = [s.strip() for s in spec.split(",") if s.strip()]
    known = [w for w in wanted if w in ENGINES]
    unknown = [w for w in wanted if w not in ENGINES]
    return known, unknown


def run_external(repo: Path, spec: str | None = None, *, timeout: int = DEFAULT_TIMEOUT,
                 semgrep_config: str | None = None,
                 progress=lambda *_: None) -> tuple[list[Finding], list[ScanDiagnostic]]:
    names, unknown = resolve_engines(spec)
    findings: list[Finding] = []
    diagnostics: list[ScanDiagnostic] = []
    for name in unknown:
        diagnostics.append(ScanDiagnostic(engine=name, binary=None, available=False,
                                          error=f"unknown engine '{name}' — known: "
                                                f"{', '.join(sorted(ENGINES))}"))
    for name in names:
        scanner = ENGINES[name]
        progress("external", name)
        cfg = semgrep_config if name == "semgrep" else None
        fs, diag = scanner.run(repo, timeout=timeout, config=cfg)
        findings.extend(fs)
        diagnostics.append(diag)
    return findings, diagnostics
