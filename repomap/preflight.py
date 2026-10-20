"""Scanner preflight: does each scanner actually RUN here, before a review depends on it?

A scanner that is installed is not a scanner that works: Semgrep once answered `--version` fine and then crashed on import the moment it scanned, which the adapter used to
report as "ran, found nothing". The preflight runs every scanner on a tiny file that is known to contain a finding (or, for a scanner with no cheap local probe, runs its
version command) and requires a parseable answer. A scanner that fails is reported with the reason, so a quiet review can never be mistaken for a clean one.

`repomap preflight` exits 1 when a required scanner is unhealthy; `repomap pr-check` runs it first, never fails because of it, and states every gap in the comment."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

PROBE_PY = "import os\nx = input()\neval(x)\nos.system('ls ' + x)\n"
PROBE_SECRET = "aws_access_key_id = \"" + "AKIA" + "ZXCVBNMLKJHGFDSQ" + "\"\naws_secret_access_key = \"" + "q8W3e" + "R5tY7uI9oP1aS3dF5gH7jK9lZ2xC4vB6nM8" + "\"\n"
PROBE_RULE = ("rules:\n  - id: preflight-eval\n    languages: [python]\n    severity: ERROR\n    message: eval of input\n    pattern: eval(...)\n")

#: scanners whose absence or failure is a coverage gap worth failing the preflight for, and those that are optional (only used when the repo has the files they read)
REQUIRED = ("semgrep", "bandit", "gitleaks")
OPTIONAL = ("checkov",)
ALL = REQUIRED + OPTIONAL


@dataclass
class Health:
    name: str
    ok: bool
    required: bool
    version: str = ""
    detail: str = ""
    seconds: float = 0.0
    how: str = ""                 # "probe" (ran on a file with a known finding) or "version" (only proved it starts)

    def line(self) -> str:
        state = "ok" if self.ok else ("MISSING/BROKEN" if self.required else "unavailable (optional)")
        return f"{self.name:<9} {state:<22} {self.version or '-':<12} {self.how or '-':<8} {self.detail}"


def _run(argv: list[str], timeout: int, cwd: Path | None = None) -> tuple[int, str, str]:
    p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=str(cwd) if cwd else None)
    return p.returncode, p.stdout, p.stderr


def _tail(s: str, n: int = 160) -> str:
    return " ".join((s or "").split())[-n:]


def _version(name: str, exe: str, runner, timeout: int) -> str:
    cmd = [exe, "version"] if name == "gitleaks" else [exe, "--version"]
    rc, out, err = runner(cmd, timeout)
    return (out or err).strip().splitlines()[0].split()[-1][:40] if rc == 0 and (out or err).strip() else ""


def check_scanner(name: str, runner=_run, which=shutil.which, timeout: int = 90) -> Health:
    required = name in REQUIRED
    t0 = time.time()
    h = Health(name, False, required)
    exe = which(name)                                             # the resolved path: on Windows a `.CMD` shim cannot be started by its bare name
    if exe is None:
        h.detail = "not installed (not on PATH)"
        return h
    try:
        h.version = _version(name, exe, runner, timeout)
        if not h.version:
            h.detail = "starts but gives no version"
            return h
        with tempfile.TemporaryDirectory(prefix="repomap-preflight-") as d:
            root = Path(d)
            (root / "probe.py").write_text(PROBE_PY, encoding="utf-8")
            if name == "semgrep":
                (root / "rule.yaml").write_text(PROBE_RULE, encoding="utf-8")
                rc, out, err = runner([exe, "scan", "--json", "--quiet", "--metrics", "off", "--disable-version-check", "--config", str(root / "rule.yaml"),
                                       str(root / "probe.py")], timeout)
                doc = json.loads(out)                                     # a crash on import prints a traceback, not JSON
                h.how, h.ok = "probe", bool(doc.get("results"))
                h.detail = "scanned a probe file and found the planted eval" if h.ok else "ran but did not find the planted eval"
            elif name == "bandit":
                rc, out, err = runner([exe, "-f", "json", "-q", "--exit-zero", str(root / "probe.py")], timeout)
                doc = json.loads(out)
                h.how, h.ok = "probe", bool(doc.get("results"))
                h.detail = "scanned a probe file and found the planted eval" if h.ok else "ran but did not find the planted eval"
            elif name == "gitleaks":
                (root / "leak.py").write_text(PROBE_SECRET, encoding="utf-8")
                report = root / "r.json"
                rc, out, err = runner([exe, "dir", str(root), "--report-format", "json", "--report-path", str(report), "--redact=100", "--exit-code", "0", "--no-banner"], timeout)
                found = json.loads(report.read_text(encoding="utf-8")) if report.is_file() else []
                h.how, h.ok = "probe", bool(found)
                h.detail = "scanned a probe file and found the planted key" if h.ok else f"ran but did not find the planted key (exit {rc}): {_tail(err)}"
            else:                                                         # checkov: the version command is the cheap proof
                h.how, h.ok, h.detail = "version", True, "starts (probe skipped: checkov only reads IaC files)"
    except json.JSONDecodeError:
        h.detail = f"ran but printed no JSON: {_tail(locals().get('err', '') or locals().get('out', ''))}"
    except subprocess.TimeoutExpired:
        h.detail = f"timed out after {timeout}s"
    except (OSError, ValueError) as e:
        h.detail = f"{type(e).__name__}: {str(e)[:120]}"
    finally:
        h.seconds = round(time.time() - t0, 2)
    return h


def run_preflight(names=ALL, runner=_run, which=shutil.which, timeout: int = 90) -> list[Health]:
    return [check_scanner(n, runner, which, timeout) for n in names]


def failing(results: list[Health]) -> list[Health]:
    """Required scanners that do not work. An unavailable optional scanner is only a note."""
    return [h for h in results if h.required and not h.ok]


def format_report(results: list[Health]) -> str:
    bad = failing(results)
    rows = [h.line() for h in results]
    rows.append("")
    rows.append("PREFLIGHT FAILED: " + ", ".join(h.name for h in bad) + " cannot run here; a review would silently miss what they find." if bad
                else "preflight ok: every required scanner ran on a probe file.")
    return "\n".join(rows)


def to_json(results: list[Health]) -> str:
    return json.dumps({"ok": not failing(results), "scanners": [asdict(h) for h in results]}, indent=1)
