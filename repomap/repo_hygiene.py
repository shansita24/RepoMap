"""Repository hygiene — files that shouldn't be tracked at all, as opposed
to a vulnerability *in* tracked source.

Distinct from every other module in `security*.py`: this isn't a code-
pattern or data-flow question, it's "what does `git ls-files` say is
committed." A manual review of a real repo (OWASP PromptMe) flagged exactly
this class of problem twice, independent of any code-level finding:

- **Compiled bytecode committed** (`.pyc`/`__pycache__`, `.class`, `.pyo`):
  GitHub renders it as an unreadable binary diff, so a reviewer can't
  meaningfully inspect a change to it — a real review-evasion channel in
  a repo whose subject is security review. `.gitignore` listing these
  patterns makes the tree *look* clean without untracking files already
  committed, which actively disguises the problem rather than fixing it.
- **A populated database file committed** (`.db`/`.sqlite`/`.sqlite3`):
  unreviewable in a pull request the same way, and — separately — a schema
  drift trap: most ORM setups only create *missing* tables, never
  reconcile an existing tracked file against a changed schema.
- **OS-metadata noise** (`.DS_Store`, `Thumbs.db`): near-zero risk on its
  own, but trivial to also catch here and it's the same "shouldn't be
  tracked" question.

Also covered, by FILE NAME / TYPE (generic, never by a specific repository's
paths): committed environment files, private-key files, credential/state
files (`.htpasswd`, `.netrc`, `terraform.tfstate`, ...), backup and dump
files, committed dependency trees (`node_modules/`) and log files. These are
*potential* exposures -- whether the content is a live secret is a different
question -- so each is reported as a hygiene finding for review, never as a
confirmed vulnerability.

Content is read only where the name alone is ambiguous (is this `.pem` a
private key or a certificate? does this `.env` assign real values?) and only
to classify it: no content ever reaches a finding. Content-aware secret
detection stays with `secrets.py`, Gitleaks and `history_secrets.py`.

Allowlists: a conventional template name (`.env.example`, `.env.sample`,
`.env.template`) is skipped; a file under a test/fixture/example path is kept
but demoted to `info`, so the reviewer still sees it.

Each rule carries a catalog id (`RM-HYG-nnn`) in its evidence.
"""
from __future__ import annotations

import posixpath
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .model import Finding

_COMPILED_EXT = (".pyc", ".pyo", ".class")
_DB_EXT = (".db", ".sqlite", ".sqlite3")
_OS_NOISE = ("Thumbs.db",)   # .DS_Store handled by suffix-free name match below

_TIMEOUT = 30

# --- generic catalog (no repository-specific names) ---------------------------------------------------------------------------
_ENV_TEMPLATE_SUFFIX = (".example", ".sample", ".template", ".dist", ".tpl", ".defaults", ".schema")
_KEY_BINARY_EXT = (".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ppk")
_KEY_TEXT_EXT = (".pem", ".key", ".asc", ".gpg")
_KEY_BARE_NAMES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "identity")
_PRIVATE_KEY_MARK = b"PRIVATE KEY"
_CREDENTIAL_NAMES = {".htpasswd": "htpasswd credential file", ".netrc": "netrc credential file", ".pgpass": "PostgreSQL password file",
                     ".git-credentials": "git credential store", ".dockercfg": "Docker registry credentials",
                     "credentials.json": "credentials file", "client_secret.json": "OAuth client secret file",
                     "secrets.json": "secrets file", "secrets.yml": "secrets file", "secrets.yaml": "secrets file",
                     "service-account.json": "cloud service-account key", "serviceaccount.json": "cloud service-account key",
                     "terraform.tfstate": "Terraform state (holds resource secrets in clear text)",
                     "terraform.tfstate.backup": "Terraform state (holds resource secrets in clear text)"}
_BACKUP_SUFFIX = (".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".sqlbak")
_DUMP_WORDS = ("dump", "backup", "export", "snapshot")
_DUMP_EXT = (".sql", ".dump", ".tar", ".tgz", ".zip", ".gz", ".7z")
_LOG_EXT = (".log",)
_VENDOR_DIRS = ("node_modules", "bower_components", ".venv", "venv", "site-packages", ".gradle")
_FIXTURE_DIRS = {"test", "tests", "__tests__", "spec", "fixtures", "fixture", "testdata", "examples", "example", "samples", "sample", "mocks", "docs"}
_ASSIGNS_SECRET = (b"SECRET", b"PASSWORD", b"PASSWD", b"TOKEN", b"API_KEY", b"APIKEY", b"PRIVATE", b"DATABASE_URL", b"CREDENTIAL", b"ACCESS_KEY")
_CONTENT_LIMIT = 8192


@dataclass
class HygieneScanDiagnostic:
    ran: bool = False
    error: str | None = None
    files_scanned: int = 0
    findings: int = 0


def scan(repo: Path) -> tuple[list[Finding], HygieneScanDiagnostic]:
    diag = HygieneScanDiagnostic()
    if not (repo / ".git").exists():
        diag.error = "not a git repository — hygiene scanning needs a real .git directory"
        return [], diag

    try:
        proc = subprocess.run(["git", "ls-files"], cwd=str(repo), capture_output=True,
                              text=True, timeout=_TIMEOUT)
    except (subprocess.SubprocessError, OSError) as e:
        diag.error = f"git ls-files failed: {e}"
        return [], diag
    if proc.returncode != 0:
        diag.error = (proc.stderr or "git ls-files failed")[:300]
        return [], diag

    diag.ran = True
    tracked = [p for p in proc.stdout.splitlines() if p]
    diag.files_scanned = len(tracked)

    findings: list[Finding] = []
    pycache_dirs_seen: set[str] = set()
    vendor_dirs_seen: set[str] = set()
    for path in tracked:
        name = posixpath.basename(path)
        generic = _generic_finding(repo, path, name, vendor_dirs_seen)
        if generic is _SKIP:
            continue
        if generic is not None:
            findings.append(generic)
            continue
        if name.endswith(_COMPILED_EXT):
            parent = posixpath.dirname(path)
            in_pycache = "__pycache__" in path.split("/")
            if in_pycache and parent in pycache_dirs_seen:
                continue   # one finding per __pycache__ directory, not per file
            if in_pycache:
                pycache_dirs_seen.add(parent)
            findings.append(_bytecode_finding(path))
        elif name.endswith(_DB_EXT):
            findings.append(_db_finding(path))
        elif name in _OS_NOISE or name == ".DS_Store":
            findings.append(_os_noise_finding(path))

    diag.findings = len(findings)
    return findings, diag


def _bytecode_finding(path: str) -> Finding:
    in_pycache = "__pycache__" in path.split("/")
    location = posixpath.dirname(path) if in_pycache else path
    return Finding(
        rule_id="compiled-bytecode-committed", category="repo-hygiene",
        title="Compiled bytecode committed to the repository",
        severity="medium", confidence=0.7, cwe="CWE-1104",
        owasp="A08:2021-Software and Data Integrity Failures",
        file=location, line=1, language="",
        message=f"{'A __pycache__ directory' if in_pycache else 'A compiled file'} "
               f"is tracked in git ({location}).",
        reasoning="`git ls-files` lists this as tracked. GitHub renders a change to "
                 "compiled bytecode as an unreadable binary diff, so a reviewer can't "
                 "meaningfully inspect it — an unreviewable code-change channel.",
        remediation="`git rm -r --cached` this path and commit the removal; add "
                   "`__pycache__/`, `*.pyc`, `*.class` to `.gitignore` (a `.gitignore` "
                   "entry alone does not untrack an already-committed file).",
        impact="A change to this file merges without any reviewer being able to see "
              "what it actually does — in a security-sensitive repository, that's an "
              "unreviewable code-injection channel, not just clutter.",
        nist="PS.1", mitre=None,
        evidence=[f"{path} — tracked by git, compiled/binary"],
    ).finalize()


def _db_finding(path: str) -> Finding:
    return Finding(
        rule_id="database-file-committed", category="repo-hygiene",
        title="Database file committed to the repository",
        severity="low", confidence=0.6, cwe="CWE-1188",
        owasp="A05:2021-Security Misconfiguration",
        file=path, line=1, language="",
        message=f"A database file is tracked in git ({path}).",
        reasoning="`git ls-files` lists this as tracked. A binary `.db`/`.sqlite` file "
                 "renders as an unreadable diff in a pull request, and most ORM setups "
                 "only create *missing* tables at startup — an existing tracked file "
                 "with a changed schema silently drifts out of sync rather than failing "
                 "loudly.",
        remediation="Delete the tracked database file, add its extension to "
                   "`.gitignore`, and seed it from a small, reviewable script or fixture "
                   "invoked at first start instead.",
        impact="Any data baked into the committed file (accounts, fixture rows, "
              "whatever seeded it) ships to everyone who clones the repository and is "
              "unreviewable in a diff the same way compiled bytecode is.",
        nist="PS.1", mitre=None,
        evidence=[f"{path} — tracked by git, binary database file"],
    ).finalize()


def _os_noise_finding(path: str) -> Finding:
    return Finding(
        rule_id="os-metadata-committed", category="repo-hygiene",
        title="OS metadata file committed to the repository",
        severity="info", confidence=0.5, cwe=None, owasp=None,
        file=path, line=1, language="",
        message=f"An OS-generated metadata file is tracked in git ({path}).",
        reasoning="`git ls-files` lists this as tracked — near-zero risk on its own, "
                 "but the same 'shouldn't be tracked' question as the other findings "
                 "in this category.",
        remediation="`git rm --cached` this file and add it to `.gitignore`.",
        impact="Repository noise; no direct security impact.",
        nist=None, mitre=None,
        evidence=[f"{path} — tracked by git"],
    ).finalize()


# ---------------------------------------------------------------------------------------------------------------------------
# generic file-type rules
# ---------------------------------------------------------------------------------------------------------------------------

def _head(repo: Path, path: str) -> bytes:
    try:
        with open(repo / path, "rb") as fh:
            return fh.read(_CONTENT_LIMIT)
    except OSError:
        return b""


def _in_fixture_dir(path: str) -> bool:
    return any(part.lower() in _FIXTURE_DIRS for part in path.split("/")[:-1])


def _generic_finding(repo: Path, path: str, name: str, vendor_dirs_seen: set[str]) -> Finding | None:
    """One finding for a tracked file by NAME/TYPE, or None. Generic: nothing here knows any particular repository."""
    low = name.lower()
    parts = path.split("/")
    for i, part in enumerate(parts[:-1]):                          # a committed dependency tree: one finding per tree
        if part in _VENDOR_DIRS:
            root = "/".join(parts[:i + 1])
            if root in vendor_dirs_seen:
                return _SKIP
            vendor_dirs_seen.add(root)
            return _hyg(root, "vendored-dependencies-committed", "RM-HYG-009", "Dependency directory committed to the repository", "low", 0.7,
                        "CWE-1104", f"A dependency tree ({root}) is tracked in git.",
                        "Installed dependencies in git are unreviewable bulk code that diverges from the lockfile and hides tampering.",
                        "`git rm -r --cached` the directory and add it to `.gitignore`; restore it from the lockfile at build time.")
    # environment files
    if (low == ".env" or low.startswith(".env.") or low.endswith(".env")) and not low.endswith(_ENV_TEMPLATE_SUFFIX):
        head = _head(repo, path).upper()
        assigns = any(k in head for k in _ASSIGNS_SECRET)
        return _hyg(path, "env-file-committed", "RM-HYG-004", "Environment file committed to the repository",
                    "high" if assigns else "medium", 0.75 if assigns else 0.55, "CWE-538",
                    f"An environment file ({path}) is tracked in git" + (" and assigns secret-looking variables." if assigns else "."),
                    "Environment files normally hold credentials and connection strings; once committed they are in every clone and in history.",
                    "Remove the file from git (`git rm --cached`), rotate anything it held, ignore it, and commit a value-free `.env.example` instead.",
                    fixture=_in_fixture_dir(path))
    # private keys / keystores
    if low.endswith(_KEY_BINARY_EXT):
        return _hyg(path, "private-key-file-committed", "RM-HYG-005", "Key store committed to the repository", "high", 0.6, "CWE-321",
                    f"A key/keystore container ({path}) is tracked in git.",
                    "Key stores hold private keys; a committed one exposes them to everyone with read access to the repository.",
                    "Remove it from git, treat the key as compromised and rotate it, and load key material from a secret store.",
                    fixture=_in_fixture_dir(path))
    if low.endswith(_KEY_TEXT_EXT) or low in _KEY_BARE_NAMES or (low.startswith("id_") and "." not in low):
        head = _head(repo, path)
        if _PRIVATE_KEY_MARK in head and b"BEGIN" in head:
            return _hyg(path, "private-key-file-committed", "RM-HYG-005", "Private key committed to the repository", "high", 0.85, "CWE-321",
                        f"A private key file ({path}) is tracked in git.",
                        "Anyone with read access can impersonate the key's owner or decrypt what it protects.",
                        "Remove it from git, treat the key as compromised and rotate it, and load key material from a secret store.",
                        fixture=_in_fixture_dir(path))
        return _SKIP                                                 # a certificate or public key: not a finding
    # credential / state files
    if low in _CREDENTIAL_NAMES:
        what = _CREDENTIAL_NAMES[low]
        return _hyg(path, "credential-file-committed", "RM-HYG-007", f"Credential-bearing file committed ({what})",
                    "high" if ("state" in what or "key" in what) else "medium", 0.6, "CWE-522",
                    f"A {what} ({path}) is tracked in git.",
                    "This file type routinely contains credentials or secrets in clear text.",
                    "Remove it from git, rotate any credential it held, and keep such files out of the repository.", fixture=_in_fixture_dir(path))
    # backup / dump files
    if low.endswith("~") or low.endswith(_BACKUP_SUFFIX) or (low.endswith(_DUMP_EXT) and any(w in low for w in _DUMP_WORDS)):
        return _hyg(path, "backup-file-committed", "RM-HYG-006", "Backup or dump file committed to the repository", "medium", 0.6, "CWE-530",
                    f"A backup or dump file ({path}) is tracked in git.",
                    "Backups and database dumps carry source, configuration or real data that was never meant to be published, and are often served as-is.",
                    "Remove it from git, check what it contained, and add the pattern to `.gitignore`.", fixture=_in_fixture_dir(path))
    if low.endswith(_LOG_EXT) and not _in_fixture_dir(path):
        return _hyg(path, "log-file-committed", "RM-HYG-008", "Log file committed to the repository", "low", 0.5, "CWE-532",
                    f"A log file ({path}) is tracked in git.", "Logs frequently contain tokens, session ids, internal paths and personal data.",
                    "Remove it from git and ignore `*.log`.")
    return None


_SKIP = object()      # "this path was looked at and is deliberately not a finding" (distinct from "no generic rule applies")


def _hyg(path: str, rule: str, catalog: str, title: str, severity: str, confidence: float, cwe: str, message: str, impact: str, remediation: str,
         *, fixture: bool = False) -> Finding:
    """A *potential* exposure, reported by file type. The wording never claims the content is a live secret."""
    if fixture:
        severity, confidence = "info", min(confidence, 0.3)
        message += " It sits under a test/fixture/example path, so it is probably sample data."
    return Finding(
        rule_id=rule, category="repo-hygiene", title=title, severity=severity, confidence=confidence, cwe=cwe,
        owasp="A05:2021-Security Misconfiguration", file=path, line=1, language="", message=message,
        reasoning="`git ls-files` lists this path as tracked and its name/type matches a class of file that should not be committed. "
                  "This is a potential exposure for review; the content has not been judged.",
        remediation=remediation, impact=impact, nist="CM-6", mitre=None,
        evidence=[f"{path} — tracked by git ({catalog})"],
    ).finalize()
