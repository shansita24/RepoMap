"""Gitleaks adapter — dedicated secret-pattern scanner.

Scoped to the working tree only (``--no-git``), matching every other adapter's
"current files, not history" contract — Gitleaks' default git-log scan is a
different (also useful, but out of scope here) question. The secret value
itself is never read into a Finding — only kind, location and entropy, exactly
like :mod:`repomap.secrets`.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from ..model import Finding
from .base import ExternalScanner, rel
from .normalize import make_finding


class GitleaksScanner(ExternalScanner):
    name = "gitleaks"
    binary = "gitleaks"

    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None]:
        with tempfile.TemporaryDirectory(prefix="repomap-gitleaks-") as td:
            report = Path(td) / "report.json"
            cmd = [self.binary, "detect", "--source", str(repo), "--no-git",
                  "--report-format", "json", "--report-path", str(report),
                  "--exit-code", "0"]
            if config:
                cmd += ["--config", config]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if not report.exists():
                if proc.returncode != 0:
                    raise RuntimeError((proc.stderr or proc.stdout or "no output")[:300])
                return [], proc.returncode          # no leaks -> gitleaks writes nothing
            try:
                data = json.loads(report.read_text("utf-8", "replace") or "[]")
            except ValueError:
                raise RuntimeError("gitleaks produced a non-JSON report")
        return [_to_finding(repo, r) for r in data], proc.returncode


def _to_finding(repo: Path, r: dict) -> Finding:
    file = rel(repo, r.get("File", ""))
    line = int(r.get("StartLine") or 1)
    rule_id = r.get("RuleID", "generic-secret")
    entropy = float(r.get("Entropy") or 0.0)
    return make_finding(
        engine="gitleaks", rule_id=rule_id, category="hardcoded-secret",
        title="Hardcoded secret", severity="high",
        confidence=min(0.95, 0.5 + entropy / 12),
        file=file, line=line, language="",
        message=f"Possible hardcoded secret ({r.get('Description') or rule_id}).",
        cwe="CWE-798",
        # never the secret value itself — kind + location only
        evidence=[f"{file}:{line} — {rule_id} (entropy {entropy:.1f}, REDACTED)"],
        reasoning="Gitleaks rule match on the working tree (not git history).",
        remediation="Move the secret to a secrets manager / env var; rotate the exposed value.",
    )
