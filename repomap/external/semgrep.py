"""Semgrep adapter: multi-language pattern-based static analysis.

`config` is a `semgrep-config` value (external/semgrep_packs.py): "registry" (the default) uses the public registry packs for the
repository's languages, downloaded and cached by RepoMap; "local" uses the small bundled pack in ``external/rules/local.yml`` with no network;
anything else is a rule file, directory or list of them. Semgrep is always given local files and ``--metrics=off``: it never contacts the
registry itself and never sends telemetry.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ..model import Finding
from .base import ExternalScanner, rel
from .normalize import confidence_of, make_finding, severity_of

DEFAULT_RULES = Path(__file__).parent / "rules" / "local.yml"


class SemgrepScanner(ExternalScanner):
    name = "semgrep"
    binary = "semgrep"

    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None, int | None]:
        from . import semgrep_packs
        resolved = semgrep_packs.resolve(config or "registry", languages=semgrep_packs.repo_languages(repo))
        self.rulesets, self.notes = resolved.names, list(resolved.notes)
        cmd = [self.binary]
        for c in resolved.configs:
            cmd += ["--config", c]
        cmd += ["--json", "--metrics=off", "--quiet", "--timeout", str(max(1, timeout - 5)), str(repo)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            # Semgrep always prints a JSON document, even with no findings. Anything else (a crash on import, a broken install) is a scan that
            # did not happen, and must never read as "ran, found nothing".
            raise RuntimeError(f"semgrep produced no JSON (exit {proc.returncode}): {(proc.stderr or 'no output').strip()[-300:]}")
        # data["paths"]["scanned"] is semgrep's own confirmed file list --
        # confirmed live, this is real per-file output, not an estimate.
        scanned = len(data.get("paths", {}).get("scanned", []))
        return ([_to_finding(repo, r) for r in data.get("results", [])],
               proc.returncode, scanned)


def _to_finding(repo: Path, r: dict) -> Finding:
    extra = r.get("extra", {})
    meta = extra.get("metadata", {})
    check_id = r.get("check_id", "unknown")
    short_id = check_id.rsplit(".", 1)[-1]
    file = rel(repo, r.get("path", ""))
    line = int((r.get("start") or {}).get("line", 1))
    cwe = meta.get("cwe")
    owasp = meta.get("owasp")
    return make_finding(
        engine="semgrep", rule_id=short_id, category=meta.get("category", "other"),
        title=short_id.replace("-", " "),
        severity=severity_of(extra.get("severity")),
        confidence=confidence_of(meta.get("confidence"),
                                 default=confidence_of(extra.get("severity"))),
        file=file, line=line, language=_lang_of(file),
        message=extra.get("message", ""),
        cwe=(cwe[0] if isinstance(cwe, list) and cwe else cwe),
        owasp=(owasp[0] if isinstance(owasp, list) and owasp else owasp),
        evidence=[f"{file}:{line} — {_source_line(repo, file, line) or check_id}"],
        reasoning=f"Semgrep rule `{check_id}` matched.",
    )


def _source_line(repo: Path, file: str, line: int) -> str | None:
    try:
        lines = (repo / file).read_text("utf-8", "replace").splitlines()
        return lines[line - 1].strip()[:160] if 0 < line <= len(lines) else None
    except OSError:
        return None


def _lang_of(path: str) -> str:
    from ..languages import detect_language
    return detect_language(path) or ""
