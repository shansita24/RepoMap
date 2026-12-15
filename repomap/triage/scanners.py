"""Step 1: run the deterministic scanners locally and normalize what they report.

Each scanner is a subprocess behind a small adapter. An adapter builds the command, parses the scanner's own JSON
and returns `Finding`s in the one canonical schema, keeping the scanner's identity, rule id, severity, file, line,
message, snippet and its own metadata. Raw scanner output is never sent to a model.

Secrets: Gitleaks is run with `--redact`, so secret values never reach the report file; the adapter then measures the
secret's shape from the source line locally (length, entropy, character classes) and stores only those numbers.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .redact import redact_span, redact_text, secret_shape, span_text
from .schema import Finding

SCANNERS = ("semgrep", "bandit", "gitleaks", "checkov", "shellcheck", "repomap", "osv")      # osv is opt-in (network): not in TriageConfig.scanners
#: `semgrep-config` default: registry packs picked by the repository's languages, downloaded and cached by RepoMap (external/semgrep_packs.py)
DEFAULT_SEMGREP_CONFIG = ("registry",)

#: runner(argv, timeout, cwd) -> (returncode, stdout, stderr); injectable so tests never spawn a scanner
Runner = Callable[[list[str], int, "Path | None"], tuple[int, str, str]]


def subprocess_runner(argv: list[str], timeout: int, cwd: Path | None = None) -> tuple[int, str, str]:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                       cwd=str(cwd) if cwd else None, env=env)
    return p.returncode, p.stdout, p.stderr


class ScannerError(RuntimeError):
    pass


@dataclass
class ScannerDiagnostic:
    """What happened when one scanner was asked to run. Always recorded, whether it succeeded or not: a scanner that failed must never be
    indistinguishable from a scanner that found nothing."""
    scanner: str
    status: str = "not_run"            # ok | failed | not_installed | timed_out | not_run
    mode: str = ""                     # e.g. "working-tree", "git-history"
    rulesets: list = field(default_factory=list)
    packs: dict = field(default_factory=dict)        # semgrep: how each rule pack was obtained (registry, cache, stale cache, local, path)
    exit_code: int | None = None
    seconds: float = 0.0
    findings_raw: int = 0              # what the engine itself reported
    findings_normalized: int = 0       # what survived normalization into the canonical Finding (equal to raw unless something was lost)
    files_scanned: int | None = None   # the engine's own count when it exposes one, else None (never guessed)
    error: str = ""
    notes: list = field(default_factory=list)       # problems the engine reported INSIDE a successful run (parse errors, rule errors)
    stderr_tail: str = ""
    suspicious: bool = False           # ran, reported nothing, and says it looked at no files: the shape of a silent failure

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    raw_counts: dict = field(default_factory=dict)          # scanner -> findings it reported
    unique: dict = field(default_factory=dict)              # scanner -> after exact-duplicate removal
    duplicates_removed: int = 0
    errors: dict = field(default_factory=dict)              # scanner -> why it did not run / failed (kept for compatibility)
    versions: dict = field(default_factory=dict)
    seconds: dict = field(default_factory=dict)
    skipped: list = field(default_factory=list)
    diagnostics: dict = field(default_factory=dict)         # scanner -> ScannerDiagnostic
    raw: dict = field(default_factory=dict)                 # scanner -> its raw output (results and errors), for tracing a loss

    def as_dict(self) -> dict:
        return {"raw_counts": self.raw_counts, "unique": self.unique, "duplicates_removed": self.duplicates_removed,
                "errors": self.errors, "versions": self.versions, "seconds": self.seconds, "skipped": self.skipped,
                "total": len(self.findings), "diagnostics": {k: v.as_dict() for k, v in self.diagnostics.items()}}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_CATEGORY_RULES = [
    (r"bind[-_ ]?all|0\.0\.0\.0|all[-_ ]interfaces|debug[-_ ]?(mode|true)|flask[-_ ]debug|cwe-489|wildcard[-_ ]cors|\bcors\b|"
     r"cwe-942|cwe-346|cwe-1021|dockerfile|docker[-_ ]compose|missing[-_ ]user|cwe-250|cwe-16\b|privileged|run[-_ ]as[-_ ]root", "configuration"),
    (r"github[-_ ]actions|mutable[-_ ]action|unpinned|pin[-_ ]to[-_ ]sha|cwe-1357|cwe-353|supply[-_ ]chain|lockfile|curl[-_ ]pipe", "dependency"),
    (r"csrf|xsrf|cross-site[-_ ]request|cwe-352", "authentication"),          # before "secret": the rule id says "csrf-token"
    (r"secret|credential|api[-_ ]?key|token|private[-_ ]?key|password|hardcoded[-_ ]?(pass|secret|key|token|cred)|gitleaks", "secret"),
    (r"sql|sqli|cwe-89", "sql-injection"),
    (r"command|shell|subprocess|os-?system|\bexec\b|popen|cwe-78|cwe-77", "command-injection"),
    (r"xss|cross-site|innerhtml|dangerouslysetinnerhtml|cwe-79|autoescape", "xss"),
    (r"path[-_ ]?traversal|directory[-_ ]?traversal|cwe-22\b|zip[-_ ]?slip|tarfile", "path-traversal"),
    (r"ssrf|cwe-918|request-?forgery", "ssrf"),
    (r"deserial|pickle|yaml\.load|marshal|cwe-502", "deserialization"),
    (r"crypto|md5|sha1|weak[-_ ]?hash|\brandom\b|cipher|\btls\b|\bssl\b|cwe-327|cwe-328|cwe-330", "crypto"),
    (r"authoriz|idor|access[-_ ]?control|cwe-285|cwe-639|cwe-862|cwe-863", "authorization"),
    (r"\bauth\b|jwt|session|login|csrf|cwe-287|cwe-306", "authentication"),
    (r"non[-_ ]literal[-_ ]import|dynamic[-_ ]import|inject|\beval\b|template|ldap|xpath|cwe-94|cwe-95|cwe-706|cwe-470", "injection"),
    (r"exception|try[-_ ]?except[-_ ]?pass|except-pass|cwe-703|cwe-390", "error-handling"),
    (r"\bdos\b|redos|regex|cwe-400|cwe-1333", "dos"),
]


def categorize(*strong, weak: str = "") -> str:
    """Category from the rule id, test name, CWE and tool category first; the free-text message only breaks the tie when
    those say nothing (messages mention too many unrelated words: "...executes a shell... CORS...")."""
    for text in (" ".join(str(p) for p in strong if p).lower(), " ".join(str(p) for p in (*strong, weak) if p).lower()):
        for pat, cat in _CATEGORY_RULES:
            if re.search(pat, text):
                return cat
    return "other"


def _read_lines(repo: Path, rel: str) -> list[str]:
    try:
        p = (repo / rel).resolve()
        p.relative_to(repo.resolve())                      # a scanner path outside the repo is never read
        return p.read_text("utf-8", "replace").splitlines()
    except (OSError, ValueError):
        return []


def _snippet(repo: Path, rel: str, start: int, end: int, cap: int = 12) -> str:
    lines = _read_lines(repo, rel)
    if not lines or start < 1:
        return ""
    chunk = lines[start - 1: min(max(end, start), start - 1 + cap)]
    return redact_text("\n".join(chunk))                   # code can contain secrets next to the finding


def _repo_relative(repo: Path, path: str) -> str:
    """A scanner reports a path relative to its cwd, relative to the target, or absolute; the schema wants relative."""
    p = Path(path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    s = p.as_posix()
    return s[2:] if s.startswith("./") else s


def _json(text: str, scanner: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError) as e:
        raise ScannerError(f"{scanner} produced output that is not JSON: {e}") from e


# ---------------------------------------------------------------------------
# adapters
# ---------------------------------------------------------------------------

def semgrep_command(repo: Path, configs: tuple[str, ...]) -> list[str]:
    argv = ["semgrep", "scan", "--json", "--quiet", "--metrics", "off", "--disable-version-check", "--no-git-ignore"]
    for c in configs:
        argv += ["--config", c]
    return argv + [str(repo)]


def parse_semgrep(repo: Path, doc: dict) -> list[Finding]:
    out = []
    for r in doc.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        start, end = (r.get("start") or {}).get("line", 0), (r.get("end") or {}).get("line", 0)
        rel = _repo_relative(repo, r.get("path", ""))
        cwe = meta.get("cwe")
        cwe = cwe if isinstance(cwe, list) else ([cwe] if cwe else [])
        rule = r.get("check_id", "")
        out.append(Finding(
            scanner="semgrep", rule_id=rule, title=rule.rsplit(".", 1)[-1].replace("-", " ").replace("_", " "),
            category=categorize(rule, " ".join(map(str, cwe)), meta.get("category"), weak=extra.get("message", "")),
            severity=extra.get("severity", "medium"), confidence=meta.get("confidence"),
            file=rel, line_start=start, line_end=end, message=redact_text(str(extra.get("message", ""))),
            snippet=_snippet(repo, rel, start, end),
            metadata={"cwe": cwe, "owasp": meta.get("owasp"), "likelihood": meta.get("likelihood"), "impact": meta.get("impact"),
                      "technology": meta.get("technology"), "references": (meta.get("references") or [])[:3],
                      "fingerprint": extra.get("fingerprint"), "shortlink": meta.get("shortlink")}))
    return out


def bandit_command(repo: Path) -> list[str]:
    return ["bandit", "-r", str(repo), "-f", "json", "-q", "--exit-zero"]


def parse_bandit(repo: Path, doc: dict) -> list[Finding]:
    out = []
    for r in doc.get("results", []):
        rel = _repo_relative(repo, r.get("filename", ""))
        rng = r.get("line_range") or [r.get("line_number", 0)]
        start, end = (min(rng), max(rng)) if rng else (r.get("line_number", 0),) * 2
        cwe = (r.get("issue_cwe") or {}).get("id")
        rule = r.get("test_id", "")
        out.append(Finding(
            scanner="bandit", rule_id=rule, title=str(r.get("test_name", rule)).replace("_", " "),
            category=categorize(r.get("test_name"), f"cwe-{cwe}" if cwe else "", weak=r.get("issue_text", "")),
            severity=r.get("issue_severity", "medium"), confidence=r.get("issue_confidence"),
            file=rel, line_start=start, line_end=end, message=redact_text(str(r.get("issue_text", ""))),
            snippet=_snippet(repo, rel, start, end),
            metadata={"cwe": [f"CWE-{cwe}"] if cwe else [], "more_info": r.get("more_info"), "test_name": r.get("test_name")}))
    return out


def gitleaks_command(repo: Path, report_path: Path, history: bool = False) -> list[str]:
    """Working-tree mode (`gitleaks dir`) sees what is in the files NOW. History mode (`gitleaks git`) walks every commit, so a secret that was
    committed and later deleted is found too. History is slower and is only run when asked for."""
    mode = ["git"] if history else ["dir"]
    return ["gitleaks", *mode, str(repo), "--report-format", "json", "--report-path", str(report_path), "--redact=100",
            "--exit-code", "0", "--no-banner"]


def _git_show_line(repo: Path, commit: str, rel: str, line: int, timeout: int = 20) -> str:
    """One line of a file as it was in `commit` (local git only). Empty when the blob or line cannot be read."""
    if not commit or not rel or line < 1:
        return ""
    try:
        p = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{rel}"], capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if p.returncode != 0:
        return ""
    lines = p.stdout.decode("utf-8", "replace").splitlines()
    return lines[line - 1] if line <= len(lines) else ""


def parse_gitleaks(repo: Path, items: list, history: bool = False) -> list[Finding]:
    out = []
    for r in items or []:
        rel = _repo_relative(repo, r.get("File", ""))
        start, end = int(r.get("StartLine") or 0), int(r.get("EndLine") or r.get("StartLine") or 0)
        if history:
            src = _git_show_line(repo, str(r.get("Commit") or ""), str(r.get("File") or rel).replace("\\", "/"), start)
        else:
            lines = _read_lines(repo, rel)
            src = lines[start - 1] if 0 < start <= len(lines) else ""
        sc, ec = int(r.get("StartColumn") or 0), int(r.get("EndColumn") or 0)
        value = span_text(src, sc, ec)
        shape = secret_shape(value) if value else {}
        rule = r.get("RuleID", "")
        out.append(Finding(
            scanner="gitleaks", rule_id=rule, title=str(r.get("Description") or rule),
            category="secret", severity="high", confidence="high" if (r.get("Entropy") or 0) >= 3.5 else "medium",
            file=rel, line_start=start, line_end=end,
            message=(f"Possible secret ({rule}) found in git history (commit {str(r.get('Commit') or '')[:7]})" if history
                     else f"Possible secret ({rule}) committed in source"),
            snippet=redact_span(src, sc, ec) if src else "",
            metadata={"secret_type": rule, "entropy": r.get("Entropy"), "secret_shape": shape, "tags": r.get("Tags"),
                      "fingerprint": str(r.get("Fingerprint", "")).replace(str(repo).replace("\\", "/") + "/", ""),
                      "commit": r.get("Commit") or None, "history": history,
                      "present_at_head": (repo / rel).exists() if history else True}))
    return out


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------

def available(which: tuple[str, ...] = SCANNERS) -> dict[str, bool]:
    return {s: shutil.which(s) is not None for s in which}


def _dedupe_exact(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Drop only exact repeats (same scanner, rule and location). Two scanners at one line are NOT merged here."""
    seen: dict[str, Finding] = {}
    for f in findings:
        seen.setdefault(f.id, f)
    return list(seen.values()), len(findings) - len(seen)


def _tail(text: str, n: int = 300) -> str:
    return (text or "").strip()[-n:]


def _bandit_files(doc: dict) -> int | None:
    m = doc.get("metrics")
    return (len([k for k in m if k != "_totals"]) if isinstance(m, dict) and m else None)


def run_scanners(repo: Path, which: tuple[str, ...] = SCANNERS, *, semgrep_config: tuple[str, ...] | None = None,
                 timeout: int = 900, runner: Runner = subprocess_runner, repository: str = "", history: bool = False,
                 native_model: dict | None = None, languages=None, semgrep_fetcher=None) -> ScanReport:
    """Run each scanner, normalize its output, and record a diagnostic for every one. `history=True` also scans git history with Gitleaks.

    Semgrep's rules come from `semgrep_config` (then REPOMAP_SEMGREP_CONFIG, then the registry default): see external/semgrep_packs.py.
    `languages` picks the registry packs; when not given they are read from `native_model` or the file names."""
    repo = Path(repo).resolve()
    rep = ScanReport()
    cfg = tuple(semgrep_config or [c.strip() for c in os.environ.get("REPOMAP_SEMGREP_CONFIG", "").split(",") if c.strip()]
                or DEFAULT_SEMGREP_CONFIG)
    all_found: list[Finding] = []
    for name in which:
        if name in ("checkov", "repomap", "osv"):                       # RepoMap's existing engines, converted to the canonical finding
            from . import native
            if name == "checkov":
                found, diag = native.checkov_findings(repo, timeout=min(timeout, 300))
            elif name == "osv":
                if native_model is None:
                    import tempfile as _tf2

                    from ..core import analyze_repo as _ar
                    native_model = _ar(repo, Path(_tf2.mkdtemp(prefix="repomap-osv-")), security=True)
                found, diag = native.osv_findings(native_model, repo, timeout=min(timeout, 60))
            else:
                model = native_model
                if model is None:                                # standalone use: the pipeline passes the model it already built
                    import tempfile as _tf

                    from ..core import analyze_repo
                    model = analyze_repo(repo, Path(_tf.mkdtemp(prefix="repomap-native-")), security=True, history=history)
                found, diag = native.native_findings(model, repo)
                rep.raw[name] = [{k: f.get(k) for k in ("rule_id", "file", "line", "severity", "confidence", "category", "engines", "status")}
                                 for f in ((model.get("security") or {}).get("findings") or [])]
            rep.diagnostics[name] = diag
            if diag.status != "ok":
                rep.errors[name] = diag.error
                continue
            for f in found:
                f.repository = repository or repo.name
            rep.raw_counts[name] = len(found)
            rep.seconds[name] = diag.seconds
            all_found.extend(found)
            continue
        diag = ScannerDiagnostic(scanner=name)
        rep.diagnostics[name] = diag
        t0 = time.time()
        found: list[Finding] = []
        try:
            if name == "semgrep":
                from ..external import semgrep_packs
                langs = languages if languages is not None else semgrep_packs.repo_languages(repo, native_model)
                resolved = semgrep_packs.resolve(cfg, languages=langs, fetcher=semgrep_fetcher)
                diag.mode, diag.rulesets, diag.packs = "working-tree", resolved.names, resolved.as_dict()
                rc, out, err = runner(semgrep_command(repo, tuple(resolved.configs)), timeout, None)
                diag.exit_code, diag.stderr_tail = rc, _tail(err)
                if rc not in (0, 1) and not out.strip():
                    raise ScannerError(f"semgrep exited {rc}: {_tail(err)}")
                doc = _json(out, name)
                diag.files_scanned = len((doc.get("paths") or {}).get("scanned") or []) or None
                diag.notes = list(resolved.notes) + [str(e.get("message") or e)[:200] for e in (doc.get("errors") or [])][:10]
                rep.raw[name] = {"results": doc.get("results", []), "errors": doc.get("errors", []), "files_scanned": diag.files_scanned}
                diag.findings_raw = len(doc.get("results", []))
                found = parse_semgrep(repo, doc)
            elif name == "bandit":
                diag.mode = "working-tree"
                rc, out, err = runner(bandit_command(repo), timeout, None)
                diag.exit_code, diag.stderr_tail = rc, _tail(err)
                if rc not in (0, 1) or not out.strip():
                    raise ScannerError(f"bandit exited {rc}: {_tail(err) or 'no output'}")
                doc = _json(out, name)
                diag.files_scanned = _bandit_files(doc)
                diag.notes = [f"{e.get('filename')}: {e.get('reason')}"[:200] for e in (doc.get("errors") or [])][:10]
                rep.raw[name] = {"results": doc.get("results", []), "errors": doc.get("errors", []), "files_scanned": diag.files_scanned}
                diag.findings_raw = len(doc.get("results", []))
                found = parse_bandit(repo, doc)
            elif name == "shellcheck":
                from ..external.shellcheck import CODES, parse_shellcheck, shell_files, shellcheck_command
                files = shell_files(repo)
                diag.mode, diag.files_scanned = "working-tree", len(files)
                items: list = []
                for i in range(0, len(files), 300):
                    rc, out, err = runner(shellcheck_command(files[i:i + 300]), timeout, repo)
                    diag.exit_code, diag.stderr_tail = rc, _tail(err)
                    if rc not in (0, 1) or not (out or "").strip():
                        raise ScannerError(f"shellcheck exited {rc}: {_tail(err) or 'no output'}")
                    items += parse_shellcheck(_json(out, name))
                rep.raw[name] = {"results": items, "files_scanned": len(files)}
                diag.findings_raw = len(items)
                for c in items:
                    cat, cwe = CODES.get(int(c.get("code") or 0), ("shell", None))
                    rel = _repo_relative(repo, str(c.get("file", "")))
                    ln = int(c.get("line") or 1)
                    found.append(Finding(
                        scanner="shellcheck", rule_id=f"SC{c.get('code')}", title=f"ShellCheck SC{c.get('code')}",
                        category=cat if cat != "shell" else categorize(str(c.get("message", ""))), severity="medium" if c.get("level") == "error" else "low",
                        confidence="medium" if c.get("level") == "error" else "low", file=rel, line_start=ln,
                        line_end=int(c.get("endLine") or ln), message=redact_text(str(c.get("message", ""))[:300]),
                        snippet=_snippet(repo, rel, ln, ln), metadata={"cwe": [cwe] if cwe else [], "level": c.get("level")}))
            elif name == "gitleaks":
                modes = ["working-tree"] + (["git-history"] if history else [])
                diag.mode = "+".join(modes)
                raw_items: list = []
                for mode in modes:
                    with tempfile.TemporaryDirectory() as td:
                        report = Path(td) / "gitleaks.json"
                        rc, out, err = runner(gitleaks_command(repo, report, history=(mode == "git-history")), timeout, None)
                        diag.exit_code, diag.stderr_tail = rc, _tail(err)
                        if rc != 0:
                            raise ScannerError(f"gitleaks ({mode}) exited {rc}: {_tail(err)}")
                        text = report.read_text("utf-8") if report.is_file() else "[]"
                    items = _json(text or "[]", name)
                    raw_items += [{**i, "_mode": mode} for i in items]
                    found += parse_gitleaks(repo, items, history=(mode == "git-history"))
                rep.raw[name] = raw_items
                diag.findings_raw = len(raw_items)
            else:
                raise ScannerError(f"unknown scanner {name!r}")
            diag.status = "ok"
        except FileNotFoundError:
            diag.status, diag.error = "not_installed", f"{name} is not installed or not on PATH"
        except subprocess.TimeoutExpired:
            diag.status, diag.error = "timed_out", f"{name} timed out after {timeout}s"
        except ScannerError as e:
            diag.status, diag.error = "failed", str(e)
        diag.seconds = round(time.time() - t0, 1)
        if diag.status != "ok":
            rep.errors[name] = diag.error
            continue
        for f in found:
            f.repository = repository or repo.name
        diag.findings_normalized = len(found)
        diag.suspicious = bool(diag.findings_raw == 0 and diag.files_scanned == 0)
        if diag.findings_normalized != diag.findings_raw:
            diag.notes.append(f"normalization changed the count: {diag.findings_raw} raw -> {diag.findings_normalized} normalized")
        rep.raw_counts[name] = len(found)
        rep.seconds[name] = diag.seconds
        all_found.extend(found)
    rep.findings, rep.duplicates_removed = _dedupe_exact(all_found)
    for f in rep.findings:
        rep.unique[f.scanner] = rep.unique.get(f.scanner, 0) + 1
    return rep


def enrich_with_repomap(findings: list[Finding], ctx) -> None:
    """RepoMap's own intelligence names the enclosing function (and later stages get its structure): scanners do not."""
    for f in findings:
        sym = ctx.symbol_at(f.file, f.line_start)
        if sym:
            f.function_name = sym.get("qualified_name") or sym.get("name") or ""
            f.metadata.setdefault("function_span", [sym.get("line"), sym.get("end_line")])
