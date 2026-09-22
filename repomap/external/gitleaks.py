"""Gitleaks adapter — dedicated secret-pattern scanner.

Scoped to the working tree only (``--no-git``), matching every other adapter's
"current files, not history" contract — Gitleaks' default git-log scan is a
different (also useful, but out of scope here) question. The secret value
itself is never read into a Finding — only kind, location and entropy, exactly
like :mod:`repomap.secrets`.

``--no-git`` mode walks the raw filesystem and — unlike Bandit — Gitleaks has
no "scan exactly these files" mode to route around it with, so a committed-but-
gitignored virtualenv or `node_modules` is exactly as slow/noisy here as it was
for Bandit before that adapter was scoped down (see bandit.py's docstring for
the concrete case this guards against: a repo with a 30k-file `env/`). Unless
the caller supplies their own ``config``, generate a small Gitleaks config that
extends the built-in ruleset (``[extend] useDefault = true`` — otherwise a
custom config *replaces* the ~150 built-in rules) with a path allowlist over
the same vendor/venv/build directory names RepoMap's own discovery skips.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

from ..discovery import _SKIP_DIRS
from ..model import Finding
from ..plan import VENDOR_DIRS
from .base import ExternalScanner, rel
from .normalize import make_finding

_EXCLUDE_DIR_NAMES = sorted(_SKIP_DIRS | VENDOR_DIRS)


def _default_allowlist_config() -> str:
    alt = "|".join(re.escape(d) for d in _EXCLUDE_DIR_NAMES)
    pattern = rf'(^|[/\\])({alt})([/\\]|$)'
    toml_escaped = pattern.replace("\\", "\\\\").replace('"', '\\"')
    return (
        "[extend]\nuseDefault = true\n\n"
        "[allowlist]\n"
        'description = "repomap: skip vendor/venv/build directories"\n'
        f'paths = ["{toml_escaped}"]\n'
    )


class GitleaksScanner(ExternalScanner):
    name = "gitleaks"
    binary = "gitleaks"

    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None, int | None]:
        # gitleaks' JSON report is a bare findings array -- confirmed live,
        # no structured "files/resources scanned" count anywhere in its
        # output (only a human-readable byte count on stderr, e.g. "scanned
        # ~50 bytes (50 bytes) in 175ms"). Always None here rather than
        # parsing that log text, which would be fragile across versions --
        # an honest gap, not a guessed-at number. See docs/external-scanners.md.
        with tempfile.TemporaryDirectory(prefix="repomap-gitleaks-") as td:
            report = Path(td) / "report.json"
            cfg = config
            if cfg is None:
                cfg = str(Path(td) / "repomap-allowlist.toml")
                Path(cfg).write_text(_default_allowlist_config(), encoding="utf-8")
            cmd = [self.binary, "detect", "--source", str(repo), "--no-git",
                  "--report-format", "json", "--report-path", str(report),
                  "--exit-code", "0", "--config", cfg]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if not report.exists():
                if proc.returncode != 0:
                    raise RuntimeError((proc.stderr or proc.stdout or "no output")[:300])
                return [], proc.returncode, None    # no leaks -> gitleaks writes nothing
            try:
                data = json.loads(report.read_text("utf-8", "replace") or "[]")
            except ValueError:
                raise RuntimeError("gitleaks produced a non-JSON report")
        return [_to_finding(repo, r) for r in data], proc.returncode, None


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
