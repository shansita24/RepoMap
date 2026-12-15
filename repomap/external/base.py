"""The external-scanner interface — every adapter implements this."""
from __future__ import annotations

import shutil
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..model import Finding


@dataclass
class ScanDiagnostic:
    """What happened when one engine was asked to run — always recorded,
    success or not, so `repomap security` can report which engines actually
    contributed evidence."""
    engine: str
    binary: str | None
    available: bool
    ran: bool = False
    duration_sec: float = 0.0
    exit_code: int | None = None
    findings: int = 0
    error: str | None = None
    #: tool-confirmed count of files/resources the engine says it actually
    #: touched (from the engine's own output, not RepoMap's input file
    #: list) -- None when the engine's output doesn't expose one (gitleaks
    #: today). See ExternalScanner.run()'s `suspicious` computation.
    resources_scanned: int | None = None
    #: ran, found nothing, AND confirmed it touched nothing -- exactly the
    #: shape of a silent failure (found by hand once: checkov's `-d
    #: <absolute path>` + matching `cwd=` bug returned this signature with
    #: no error at all). None-valued resources_scanned never trips this.
    suspicious: bool = False
    #: what the engine ran with when that is not obvious (Semgrep: which rule packs, from the registry, the cache or the bundled pack)
    rulesets: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class ExternalScanner(ABC):
    #: short id used in CLI selection (`--external semgrep,bandit`), in
    #: Finding.engines, and as the `rule_id` namespace (`"<name>:<rule>"`).
    name: str = "base"
    #: executable looked up on PATH via `shutil.which`.
    binary: str = ""

    def available(self) -> bool:
        return bool(shutil.which(self.binary))

    def run(self, repo: Path, *, timeout: int = 120,
            config: str | None = None) -> tuple[list[Finding], ScanDiagnostic]:
        """Run the scanner over *repo* and return normalized findings plus a
        diagnostic. MUST NOT raise — every failure mode (missing binary,
        timeout, bad JSON, non-zero exit with no output) is captured in the
        returned :class:`ScanDiagnostic` instead."""
        diag = ScanDiagnostic(engine=self.name, binary=self.binary or None,
                              available=self.available())
        if not diag.available:
            diag.error = f"'{self.binary}' not found on PATH"
            return [], diag
        started = time.time()
        self.rulesets, self.notes = [], []
        try:
            findings, diag.exit_code, diag.resources_scanned = self._invoke(
                repo, timeout=timeout, config=config)
            diag.ran = True
            diag.findings = len(findings)
            diag.suspicious = diag.resources_scanned == 0 and diag.findings == 0
            return findings, diag
        except Exception as exc:                      # never crash the scan
            diag.error = f"{type(exc).__name__}: {exc}"[:400]
            return [], diag
        finally:
            diag.duration_sec = round(time.time() - started, 3)
            diag.rulesets, diag.notes = list(self.rulesets), list(self.notes)

    @abstractmethod
    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None, int | None]:
        """Run the subprocess and parse its output. May raise — the public
        `run()` wraps this. Returns (findings, exit_code, resources_scanned)
        -- the third value is a tool-confirmed count when the engine's own
        output provides one, None when it doesn't (never guess/estimate
        one from RepoMap's own input file list -- that would just echo
        back what we asked for, not confirm what the tool actually did)."""


def rel(repo: Path, path: str) -> str:
    """Best-effort repo-relative posix path from whatever an external tool
    printed (absolute, mixed-slash, etc.)."""
    p = Path(path)
    try:
        p = p.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        pass
    return str(p).replace("\\", "/")
