"""Deterministic checks for security conditions that can be read straight from the repository: objective evidence a model must reckon with.

A model assesses CONTEXT and EXPLOITABILITY. It does not get to wave away something the files plainly show. For four conditions that matter a lot and
that a regular expression plus the file's own text can establish, this module reads the evidence itself:

  * an exposed debug console            `app.run(..., debug=True)`, and whether the same call binds every interface
  * a bind-all listener                 `host="0.0.0.0"`, `--host 0.0.0.0`, `bind = "0.0.0.0:..."`, unless the host is taken from configuration
  * a remote script executed at build   `curl ... | bash` in a Dockerfile or script, unless a checksum or signature is verified in the same command
  * a credential in git history         asked of git itself (`git log --diff-filter`, `git cat-file`), because the agents' tools read only the working tree

A `Fact` is established or not, carries the exact lines (or commits) it rests on, and a plain-English statement of the risk. A fact does NOT confirm
anything: it is not a verdict, and it says nothing about whether the thing is reachable in a given deployment. What it changes is how a REFUTATION
is judged: to dismiss an established exposure a verifier must point at code that actually controls it (see `verifier._refutation_problems`),
not at the repository's purpose or at documentation. Nothing here marks every occurrence of a pattern as a vulnerability: each check looks at its
surrounding context first (the host argument, the environment lookup, the checksum on the same command).
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .families import rule_family
from .schema import Finding

#: families a deterministic check exists for
FACT_FAMILIES = {"flask-debug-enabled", "flask-bind-all-interfaces", "curl-pipe-shell", "secret-in-history"}

#: families whose finding is "this file is tracked by git". `.gitignore` cannot untrack a file that was already committed, so a refutation that cites it is wrong by construction.
TRACKED_FAMILIES = {"committed-bytecode", "committed-database", "committed-os-metadata", "committed-env-file", "committed-private-key", "committed-backup",
                    "committed-credential-file", "committed-log-file", "committed-vendored-dependencies"}
#: technical-exposure families: a repository's purpose or its documentation is never a control for these
EXPOSURE_FAMILIES = {"flask-debug-enabled", "flask-bind-all-interfaces", "curl-pipe-shell", "secret-in-history", "container-root-user", "container-dev-server",
                     "unpinned-ci-action", "unpinned-container-image", "ci-permissions", "committed-env-file", "committed-private-key",
                     "committed-credential-file"}
_DOC_EXT = (".md", ".rst", ".txt", ".adoc", ".markdown")
_BIND_ALL = re.compile(r"""(?x)(['"])(?:0\.0\.0\.0|::|\[::\])\1 | \b0\.0\.0\.0\b""")
_HOST_FROM_CONFIG = re.compile(r"""(?i)host\s*=\s*(?:os\.(?:getenv|environ\.get)|getenv|config|settings|env\()|process\.env""")
_DEBUG_TRUE = re.compile(r"""\bdebug\s*=\s*True\b|\.debug\s*=\s*True\b|use_debugger\s*=\s*True""")
_REMOTE_EXEC = re.compile(r"""(?ix)
    (?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k)?sh\b
  | (?:ba|z|da)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b
  | (?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)\b""")
_INTEGRITY = re.compile(r"(?i)sha(?:1|224|256|384|512)sum|shasum\b|\bgpg\b[^\n]*--verify|--verify\b|cosign\s+verify|minisign|b3sum|openssl\s+dgst|checksum")


@dataclass
class Fact:
    kind: str                       # debug-console-exposed | bind-all | remote-script-executed | history-secret
    established: bool               # the condition is plainly there in the files / in git
    summary: str                    # one sentence a person can check
    evidence: list = field(default_factory=list)       # {file, start_line, end_line, quote, reason} (or {commit, path} for history)
    risk: str = ""                  # what this means, in plain English; not a verdict
    caveats: list = field(default_factory=list)        # what the check cannot say (reachability, liveness, deployment)

    def as_dict(self) -> dict:
        return asdict(self)


def _lines(repo: Path, rel: str) -> list[str]:
    try:
        return (repo / rel).read_text("utf-8", "replace").splitlines()
    except OSError:
        return []


def _call_span(lines: list[str], i: int, limit: int = 12) -> tuple[int, int]:
    """Lines of the call that starts at line index i (balanced parentheses, bounded)."""
    depth, j = 0, i
    while j < min(len(lines), i + limit):
        depth += lines[j].count("(") - lines[j].count(")")
        if depth <= 0 and (lines[j].count("(") or j > i):
            break
        j += 1
    return i, min(j, len(lines) - 1)


def _ev(rel: str, lines: list[str], a: int, b: int, why: str) -> dict:
    return {"file": rel, "start_line": a + 1, "end_line": b + 1, "quote": " ".join(x.strip() for x in lines[a:b + 1])[:300], "reason": why}


def debug_console(f: Finding, repo: Path) -> Fact | None:
    lines = _lines(repo, f.file)
    lo, hi = max(f.line_start - 1 - 6, 0), min(max(f.line_end, f.line_start) + 6, len(lines))
    for i in range(lo, hi):
        if not _DEBUG_TRUE.search(lines[i]):
            continue
        start = next((k for k in range(i, max(i - 9, -1), -1) if re.search(r"\.run\(|run_simple\(|serve\(", lines[k])), i)      # the call that owns this argument
        a, b = _call_span(lines, start)
        b = max(b, i)
        call = "\n".join(lines[a:b + 1])
        bind_all = bool(_BIND_ALL.search(call))
        ev = [_ev(f.file, lines, a, b, "the call that starts the server with the debugger enabled")]
        guarded = bool(re.search(r"(?i)debug\s*=\s*(?:os\.|getenv|config|settings|not\s)", call))
        if guarded:
            return Fact("debug-console-exposed", False, "debug is switched by configuration here, not hard-coded", ev, "", ["read the configuration that sets it"])
        return Fact("debug-console-exposed", True,
                    f"`{lines[i].strip()[:80]}` starts the development server with its interactive debugger enabled" + (" and the same call listens on every network interface" if bind_all else ""),
                    ev, "The Werkzeug debugger serves an interactive Python console to anyone who can reach the port (it is protected only by a PIN derived from host details)."
                        + (" Because the server listens on all interfaces, that is every host on the network." if bind_all else " The server does not bind all interfaces in this call, so exposure depends on the host setting."),
                    ["does not say whether the PIN can be guessed", "does not say how the port is reached in a deployment"])
    return None


def bind_all(f: Finding, repo: Path) -> Fact | None:
    lines = _lines(repo, f.file)
    lo, hi = max(f.line_start - 1 - 6, 0), min(max(f.line_end, f.line_start) + 6, len(lines))
    for i in range(lo, hi):
        if _BIND_ALL.search(lines[i]) and not lines[i].lstrip().startswith(("#", "//")):
            a, b = _call_span(lines, i) if "(" in lines[i] else (i, i)
            call = "\n".join(lines[min(a, i):b + 1])
            if _HOST_FROM_CONFIG.search(call) and not re.search(r"""host\s*=\s*['"]0\.0\.0\.0['"]""", call):
                return Fact("bind-all", False, "the host comes from configuration with a non-literal value", [_ev(f.file, lines, min(a, i), b, "host taken from configuration")], "",
                            ["read the default and the deployment's value"])
            return Fact("bind-all", True, f"`{lines[i].strip()[:80]}` makes the service listen on every network interface",
                        [_ev(f.file, lines, min(a, i), b, "the listener's bind address")],
                        "Anything that can reach the machine on this port can connect, not only the local user. Whether that matters depends on the network the host is on.",
                        ["does not say whether a firewall, container network or proxy restricts access", "a bind-all inside a container is usual: the question is what is published"])
    return None


def remote_script(f: Finding, repo: Path) -> Fact | None:
    lines = _lines(repo, f.file)
    # join Dockerfile line continuations so `RUN curl ... \` + `| bash` is one command
    joined, start = [], 0
    buf = ""
    for n, raw in enumerate(lines):
        if not buf:
            start = n
        buf += (" " if buf else "") + raw.rstrip("\\").strip()
        if raw.rstrip().endswith("\\"):
            continue
        joined.append((start, n, buf))
        buf = ""
    if buf:
        joined.append((start, len(lines) - 1, buf))
    near = [j for j in joined if j[0] - 3 <= f.line_start - 1 <= j[1] + 3] or joined
    for a, b, cmd in near:
        if _REMOTE_EXEC.search(cmd):
            verified = bool(_INTEGRITY.search(cmd))
            ev = [_ev(f.file, lines, a, b, "the command that downloads a script and runs it")]
            if verified:
                return Fact("remote-script-executed", False, "a remote script is run, but a checksum or signature is verified in the same command", ev, "",
                            ["check that the verification really gates the execution"])
            return Fact("remote-script-executed", True, "a script is downloaded and executed in one step with no checksum or signature check in the command", ev,
                        "Whatever the remote server returns at build time runs with the build's privileges (root unless a USER is set). A compromised or impersonated "
                        "server, or a tampered response, therefore runs arbitrary code inside the image and on every machine that builds or runs it.",
                        ["TLS protects the transfer but not the content the server chooses to send", "does not say whether the image is built from an untrusted network"])
    return None


def _git(repo: Path, *args: str, timeout: int = 30) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def history_secret(f: Finding, repo: Path) -> Fact | None:
    """Ask git whether this path ever existed. `--diff-filter=A/D` finds the commits that added and removed it; `cat-file -e` checks the commit the
    scanner named. (`git log -S` needs the secret's literal text, which every report here has redacted, so it is not used.)"""
    rel = f.file.replace("\\", "/")
    added = (_git(repo, "log", "--all", "--diff-filter=A", "--format=%h%x09%ad%x09%s", "--date=short", "--", rel) or "").strip().splitlines()
    deleted = (_git(repo, "log", "--all", "--diff-filter=D", "--format=%h%x09%ad%x09%s", "--date=short", "--", rel) or "").strip().splitlines()
    named = str(f.metadata.get("commit") or "")
    in_named = bool(named) and _git(repo, "cat-file", "-e", f"{named}:{rel}") is not None
    if not added and not in_named:
        return Fact("history-secret", False, "git shows no commit that ever contained this path", [], "",
                    ["the scanner reported a history finding but git could not confirm the path: a person should look"])
    present = (repo / rel).exists()
    ev = []
    for row in added[:3]:
        h, d, s = (row.split("\t") + ["", "", ""])[:3]
        ev.append({"kind": "history", "commit": h, "path": rel, "date": d, "reason": f"added in {h} ({d}): {s[:70]}"})
    for row in deleted[:2]:
        h, d, s = (row.split("\t") + ["", "", ""])[:3]
        ev.append({"kind": "history", "commit": h, "path": rel, "date": d, "reason": f"removed in {h} ({d}): {s[:70]}"})
    return Fact("history-secret", True,
                f"git history contains `{rel}`: " + ("still present at HEAD" if present else "removed from the working tree but still reachable in earlier commits"),
                ev, "Anyone who can clone the repository, or who already holds a clone or fork, can read the earlier commit. Deleting the file did not remove it from history.",
                ["liveness of the credential is NOT assessed: it may have been rotated", "whether the repository is public is not established here"])


def tracked_in_git(f: Finding, repo: Path) -> Fact | None:
    """Ask git whether the flagged path (a file, or a directory such as `__pycache__`) is tracked. A tracked file is in the repository whatever `.gitignore`
    says: ignore rules only keep NEW files out, they never remove a file that is already committed."""
    rel = f.file.replace("\\", "/")
    out = _git(repo, "ls-files", "--", rel)
    if out is None:
        return None
    tracked = [x for x in out.splitlines() if x.strip()]
    if not tracked:
        return Fact("tracked-in-git", False, f"git does not track `{rel}` (it may be ignored or untracked)", [], "",
                    ["the scanner reported a committed path but git does not list it as tracked: a person should look"])
    shown = ", ".join(tracked[:3]) + (" ..." if len(tracked) > 3 else "")
    return Fact("tracked-in-git", True, f"git tracks {len(tracked)} file(s) at `{rel}`: {shown}",
                [{"kind": "git-ls-files", "file": rel, "start_line": 0, "end_line": 0, "path": rel, "quote": f"git ls-files -- {rel}: {len(tracked)} tracked file(s)",
                  "reason": f"`git ls-files -- {rel}` lists {len(tracked)} tracked file(s)"}],
                "Anyone who clones the repository gets these files, and they stay in its history even if they are deleted later; `.gitignore` does not remove a file "
                "that is already committed.",
                ["says nothing about whether the files contain anything sensitive", "says nothing about whether they are used at run time"])


def facts_for(f: Finding, repo: Path) -> list[Fact]:
    fam = rule_family(f.scanner, f.rule_id, f.category)
    out = None
    try:
        if fam == "flask-debug-enabled":
            out = debug_console(f, repo)
        elif fam == "flask-bind-all-interfaces":
            out = bind_all(f, repo)
        elif fam == "curl-pipe-shell":
            out = remote_script(f, repo)
        elif fam == "secret-in-history" or f.metadata.get("history"):
            out = history_secret(f, repo)
        elif fam in TRACKED_FAMILIES:
            out = tracked_in_git(f, repo)
    except (OSError, ValueError):
        out = None
    return [out] if out else []


def addresses(fact: dict, counter: dict) -> bool:
    """Does a piece of counter-evidence bear on an established fact? Only code (or configuration) that reads like a CONTROL of that condition does: a loopback host
    or an allow-list, a value read from the environment, a checksum or signature check, a firewall rule. Being nearby, or in the same file, is not enough; neither is
    documentation, and neither is a sentence about what the project is for."""
    if fact.get("kind") == "tracked-in-git":
        return False                       # nothing in the repository can un-track a tracked file: no counter-evidence addresses it
    if str(counter.get("file", "")).lower().endswith(_DOC_EXT):
        return False
    return bool(re.search(r"(?i)allowed_hosts|127\.0\.0\.1|localhost|loopback|getenv|environ|FLASK_ENV|sha256|sha512|checksum|\bgpg\b|--verify|cosign|firewall|iptables|\bufw\b",
                          (counter.get("quote") or "") + " " + (counter.get("reason") or "")))
