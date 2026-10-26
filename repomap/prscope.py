"""Pull-request scoping by baseline comparison: which findings did THIS change introduce?

`repomap ci` used to keep every finding whose primary file the PR touched. That shows a PR author old issues in
code they never edited (they may not own it), and hides issues the PR causes in a file it did not edit (a deleted
sanitizer makes an untouched sink exploitable). This module classifies each finding at the PR head instead:

* ``new``      -- not present at the merge base: the PR introduced it, wherever its line is;
* ``worsened`` -- present at the merge base but suppressed there (e.g. sanitised) and reported now, or reported
                  at a higher severity: the PR made an existing issue more exploitable;
* ``touched``  -- present at the merge base, and the PR edited its line, its source-to-sink path, or the function
                  that contains it: worth an FYI to someone already working there, never a blocker;
* ``backlog``  -- present at the merge base and untouched: not this PR's business.

Base findings that were reported and have no head counterpart are ``fixed``. ``inconclusive`` lists where the
analysis of the change itself was incomplete (see `coverage_gaps`): with any of those, "no new findings" is not a
clean result and the summary says so.

The merge base (not the base branch tip) is what the branch actually started from, so commits that landed on the
base branch after the branch point are never attributed to the PR. Both sides are scanned by the same
deterministic engine with the same options; the base side runs in a temporary `git worktree` that is always
removed. Matching never uses line numbers (`Finding.id` includes the line, so an edit above an old finding would
make it look new): see `match`.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

TIERS = ("new", "worsened", "touched", "backlog")
SEV_ORDER = ["info", "low", "medium", "high", "critical"]

#: symbol kinds whose range counts as "the function that contains it"
_SCOPE_KINDS = {"function", "method", "constructor"}

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_EVIDENCE_LOC = re.compile(r"^(.+?):(\d+)\b")


def _git(repo: Path, *args: str, timeout: int = 60) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=timeout)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def merge_base(repo: Path, base: str) -> str | None:
    out = _git(repo, "merge-base", base, "HEAD")
    return out.strip() if out and out.strip() else None


@dataclass
class Diff:
    """What changed between the merge base and the working tree (committed, staged, unstaged and untracked --
    the same set `core.changed_since` reports, so a local run before committing behaves like CI)."""
    #: path at head -> changed line ranges at head, inclusive. A pure deletion between lines n and n+1 is (n, n).
    hunks: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    #: path at head -> path at the merge base, for renamed files
    renamed_from: dict[str, str] = field(default_factory=dict)
    #: files that exist at head and not at the merge base (every line counts as changed)
    added: set[str] = field(default_factory=set)

    def touches(self, path: str, line: int) -> bool:
        if path in self.added:
            return True
        return any(a <= line <= b for a, b in self.hunks.get(path, ()))

    def touches_range(self, path: str, start: int, end: int) -> bool:
        if path in self.added:
            return True
        return any(a <= end and start <= b for a, b in self.hunks.get(path, ()))

    def base_path(self, head_path: str) -> str:
        return self.renamed_from.get(head_path, head_path)

    def changed_paths(self) -> set[str]:
        return set(self.hunks) | self.added | set(self.renamed_from)


def own_dirs(repo: Path, *dirs) -> tuple[str, ...]:
    """Repository-relative prefixes of RepoMap's own output/cache directories that sit inside the checkout (to pass as
    `read_diff(ignore=...)`). Directories outside the repository are not returned."""
    out = []
    root = Path(repo).resolve()
    for d in dirs:
        if d is None:
            continue
        try:
            rel = Path(d).resolve().relative_to(root).as_posix()
        except ValueError:
            continue
        if rel and rel != ".":
            out.append(rel.rstrip("/"))
    return tuple(out)


def read_diff(repo: Path, mb: str, ignore: tuple[str, ...] = ()) -> Diff:
    """`ignore`: repository-relative directories whose untracked files are not part of the change -- RepoMap's own
    output and cache directories when they sit inside the checkout (found on a real pull request: the review's own
    cache database, `repomap-pr/slice-cache/repomap.db`, was reported as "database file committed")."""
    d = Diff()
    status = _git(repo, "diff", "--name-status", "-M", mb) or ""
    for line in status.splitlines():
        parts = line.split("\t")
        if parts[0].startswith("R") and len(parts) == 3:
            d.renamed_from[parts[2]] = parts[1]
        elif parts[0] == "A" and len(parts) == 2:
            d.added.add(parts[1])
    for path in (_git(repo, "ls-files", "--others", "--exclude-standard") or "").splitlines():
        path = path.strip()
        if path and not any(path == p or path.startswith(p + "/") for p in ignore):
            d.added.add(path)
    current = None
    for line in (_git(repo, "diff", "-U0", "--no-color", "--no-ext-diff", "-M", mb) or "").splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            continue
        m = _HUNK.match(line)
        if m and current:
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            d.hunks.setdefault(current, []).append((start, start + count - 1) if count else (start, start))
    return d


def _line_text(root: Path, rel: str, line: int, cache: dict) -> str:
    if rel not in cache:
        try:
            cache[rel] = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[rel] = []
    lines = cache[rel]
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    return " ".join(text.split())


def _loose_key(f: dict, path: str) -> tuple:
    return (f.get("rule_id"), path, f.get("source") or "", f.get("sink") or "")


def _reported(model: dict) -> list[dict]:
    return [f for f in model.get("findings", []) if f.get("status", "reported") == "reported"]


@dataclass
class Match:
    #: head finding id -> ("exact" | "loose" | "moved", the base finding it was paired with)
    matched: dict[str, tuple[str, dict]]
    #: base findings with no head counterpart (reported or not; `classify` keeps the reported ones as fixed)
    fixed: list[dict]


def match(head_findings: list[dict], head_root: Path, base_findings: list[dict], diff: Diff) -> Match:
    """Pair head findings with base findings without using line numbers.

    Pass 1 keys on (rule, base-side path, source kind, sink kind, normalised text of the flagged line), so a
    finding that only moved matches. Pass 2 drops the text, for a finding whose own line the PR edited (the same
    defect, reworded): it still counts as pre-existing. Within a key, findings pair up in line order, so two
    identical-looking hits in one file are counted, not merged, and a reported base finding is paired before a
    suppressed one (so only a finding with no reported counterpart can come out worsened). Base findings carry their
    line text in `line_text` (set by `scan_base`, whose checkout no longer exists by now)."""
    head_txt: dict = {}

    def head_key(f, loose):
        k = _loose_key(f, diff.base_path(f["file"]))
        return k if loose else (*k, _line_text(head_root, f["file"], int(f.get("line") or 0), head_txt))

    def base_key(f, loose):
        k = _loose_key(f, f["file"])
        return k if loose else (*k, f.get("line_text", ""))

    matched: dict[str, tuple[str, dict]] = {}
    head_left = sorted(head_findings, key=lambda f: (f["file"], int(f.get("line") or 0)))
    base_left = sorted(base_findings, key=lambda f: (f.get("status", "reported") != "reported", f["file"], int(f.get("line") or 0)))
    for loose, label in ((False, "exact"), (True, "loose")):
        pool: dict[tuple, list[dict]] = defaultdict(list)
        for f in base_left:
            pool[base_key(f, loose)].append(f)
        still: list[dict] = []
        for f in head_left:
            if loose and not diff.touches(f["file"], int(f.get("line") or 0)):
                still.append(f)                      # only a finding on an edited line may match without its text
                continue
            bucket = pool.get(head_key(f, loose))
            if bucket:
                matched[f["id"]] = (label, bucket.pop(0))
            else:
                still.append(f)
        head_left = still
        base_left = [f for bucket in pool.values() for f in bucket]

    # Pass 3, anchor moved: a finding that aggregates many locations (e.g. "62 routes and none has authentication")
    # is anchored at one of them, so adding a location that sorts first moves the anchor without changing the
    # defect. Same rule, and the base finding's own flagged line is still among the head finding's evidence.
    def evidence_keys(f):
        return {(diff.base_path(p), _line_text(head_root, p, ln, head_txt)) for p, ln in _evidence_locations(f)}

    still = []
    for f in head_left:
        keys = evidence_keys(f)
        hit = next((b for b in base_left if b.get("rule_id") == f.get("rule_id")
                    and (b["file"], b.get("line_text", "")) in keys), None)
        if hit is not None:
            base_left.remove(hit)
            matched[f["id"]] = ("moved", hit)
        else:
            still.append(f)
    return Match(matched=matched, fixed=base_left)


def _evidence_locations(f: dict):
    for ev in f.get("evidence") or []:
        m = _EVIDENCE_LOC.match(str(ev))
        if m:
            yield m.group(1).replace("\\", "/"), int(m.group(2))


def _enclosing_function(symbols_by_file: dict[str, list[dict]], path: str, line: int) -> dict | None:
    best = None
    for s in symbols_by_file.get(path, ()):
        if s.get("kind") in _SCOPE_KINDS and s["line"] <= line <= (s.get("end_line") or s["line"]):
            if best is None or (s["end_line"] - s["line"]) < (best["end_line"] - best["line"]):
                best = s
    return best


def touch_reason(f: dict, diff: Diff, symbols_by_file: dict[str, list[dict]], label: str) -> str | None:
    """Why a pre-existing finding counts as touched by this PR, or None if it does not. `label` is how `match`
    paired it: exact, loose (its own line was edited) or moved (its anchor moved to a location the PR added)."""
    line = int(f.get("line") or 0)
    if label == "moved":
        return f"this pull request adds to what it covers (now anchored at {f['file']}:{line})"
    if label == "loose" or diff.touches(f["file"], line):
        return "this pull request edits the flagged line"
    for path, ln in _evidence_locations(f):
        if diff.touches(path, ln):
            return f"this pull request edits its source-to-sink path ({path}:{ln})"
    for path, ln in _evidence_locations(f):                 # a function the path runs through, edited elsewhere in its body
        ev_fn = _enclosing_function(symbols_by_file, path, ln)
        if ev_fn and diff.touches_range(path, ev_fn["line"], ev_fn.get("end_line") or ev_fn["line"]):
            return f"this pull request edits `{ev_fn['qualified_name']}`, which its source-to-sink path runs through ({path}:{ln})"
    fn = _enclosing_function(symbols_by_file, f["file"], line)
    if fn and diff.touches_range(f["file"], fn["line"], fn.get("end_line") or fn["line"]):
        return f"this pull request edits the enclosing function `{fn['qualified_name']}`"
    return None


def worsened_reason(head: dict, base: dict) -> str | None:
    """Why a finding present at the merge base is worse now, or None. A confidence change alone is not worse
    unless it crosses the reporting threshold, which is exactly a suppressed finding becoming reported."""
    if base.get("status", "reported") != "reported":
        return (f"at the merge base this was {base.get('status')} ({base.get('severity')}, confidence "
                f"{float(base.get('confidence') or 0):.0%}); this pull request makes it reportable")
    hs, bs = head.get("severity"), base.get("severity")
    if hs in SEV_ORDER and bs in SEV_ORDER and SEV_ORDER.index(hs) > SEV_ORDER.index(bs):
        return f"severity rose from {bs} at the merge base to {hs}"
    # reachability: at the merge base the sink was flagged but no remote input reached it; now one does. The same
    # unsafe line, made exploitable by this change (a new route into an old helper) -- found by the PR-scope demo.
    if head.get("source") in REMOTE_SOURCES and base.get("source") not in REMOTE_SOURCES:
        entry = next((e for e in head.get("evidence") or [] if "source:" in str(e) or "param:" in str(e)), "")
        return (f"at the merge base no remote input reached this sink; now {head.get('source')} does"
                + (f" ({str(entry).split(' — ')[0].split(' � ')[0]})" if entry else "") + ": this change makes it reachable")
    return None


#: taint sources a remote attacker controls; command-line arguments and the environment belong to whoever runs the code
REMOTE_SOURCES = {"http-parameter", "http-request", "file-upload", "deserialized-input"}
#: source patterns too broad to count as remote input on their own: the catalog compiles every pattern
#: case-insensitively and does not enforce `Pattern.framework`, so `src.http.fastapi` matches any `Path(`/`path(`
#: call (pathlib) and `src.file-upload` any `.file` attribute. A real FastAPI route's parameters are seeded from the
#: detected endpoint instead (`framework:fastapi`), so nothing remote is lost by not trusting these two here.
_BROAD_SOURCE_RULES = {"src.http.fastapi", "src.file-upload"}
#: container / string helpers: data passed to them stays in the function, nothing new is reached
_PASSTHROUGH = {"append", "extend", "insert", "add", "update", "setdefault", "get", "pop", "remove", "discard",
                "join", "split", "rsplit", "strip", "lstrip", "rstrip", "replace", "format", "startswith", "endswith",
                "lower", "upper", "encode", "decode", "items", "keys", "values", "copy", "count", "index", "sort",
                # a regular expression only tests or transforms text: `ALLOWED.match(user_input)` is validation, not a call that
                # reaches a sink (a real allow-list fix was reported as incomplete analysis on the PR-scope fix demo)
                "match", "fullmatch", "search", "findall", "finditer", "sub", "subn"}


def coverage_gaps(head_model: dict, base_model: dict | None, diff: Diff) -> list[dict]:
    """Where the analysis of this change was incomplete, so that "no new finding" there is not evidence of safety.

    * a changed source file that was not analysed (parse error, a language without an analyser, over the size
      limit); docs, config and lockfiles are not gaps, their absence from parsing is by design;
    (tests, fixtures, examples and docs paths -- `rulekit.is_non_prod` -- are never gaps: what they leave unanalysed
    does not make the shipped code less safe.)
    * the taint engine stopped early (its visit or path budget), or more functions were too large for it than at
      the merge base (so the change added or grew one);
    * remotely controlled data, unsanitised, passed on a changed line into a call RepoMap could not resolve: a sink
      behind that call would not be seen."""
    from .rulekit import is_non_prod
    gaps: list[dict] = []
    changed = diff.changed_paths()
    for f in head_model.get("files", []):
        if f["path"] not in changed or is_non_prod(f["path"]):
            continue
        status, lang = f.get("status"), f.get("language")
        if status == "error":
            gaps.append({"kind": "not-analysed", "where": f["path"], "detail": f"could not be parsed ({(f.get('error') or '')[:120]})"})
        elif status == "unsupported":
            gaps.append({"kind": "not-analysed", "where": f["path"], "detail": f"{lang} has no analyser, so this file was not read for flows"})
        elif status == "skipped" and lang:
            gaps.append({"kind": "not-analysed", "where": f["path"], "detail": "over the size limit (--max-file-kb), so it was not parsed"})
    sides = [("head", head_model)] + ([("merge base", base_model)] if base_model else [])
    for side, m in sides:
        trunc = (m.get("security", {}).get("taint_stats") or {}).get("truncated") or []
        if trunc:
            gaps.append({"kind": "budget", "where": side, "detail": f"taint analysis stopped early ({', '.join(trunc)}); "
                                                                     "flows past that point were not followed"})
    hs = (head_model.get("security", {}).get("taint_stats") or {}).get("skipped_large_functions", 0)
    bs = ((base_model or {}).get("security", {}).get("taint_stats") or {}).get("skipped_large_functions", 0)
    if hs > bs:
        gaps.append({"kind": "budget", "where": "head", "detail": f"{hs} function(s) too large for taint analysis (merge base: {bs}): "
                                                                  "one this change added or grew is not analysed"})
    for d in head_model.get("security", {}).get("unresolved_tainted_calls", []):
        callee = d.get("callee") or ""
        if (d.get("source") in REMOTE_SOURCES and d.get("source_rule") not in _BROAD_SOURCE_RULES and not is_non_prod(d["file"])
                and not d.get("sanitized") and diff.touches(d["file"], d["line"])
                and callee.rsplit(".", 1)[-1] not in _PASSTHROUGH):
            gaps.append({"kind": "unresolved-call", "where": f"{d['file']}:{d['line']}",
                         "detail": f"{d['source']} data reaches `{callee}`, which RepoMap could not resolve ({d.get('status')}); "
                                   "a sink behind it would not be seen"})
    return gaps


_CONTROL_CWE = {"authentication": ("CWE-306", "A07:2021-Identification and Authentication Failures"),
                "authorization": ("CWE-862", "A01:2021-Broken Access Control")}


def removed_controls(head_model: dict, base_model: dict) -> list[dict]:
    """Endpoints that had an authentication/authorization guard at the merge base and have none of that kind now.

    A comparison of security facts, not of findings: removing `@login_required` from a route usually makes no rule
    fire at all (a single unguarded route in a service is not, by itself, evidence of a missing check), but "this route
    was guarded and is not any more" is close to certain. Endpoints are matched by method and path."""
    from dataclasses import asdict

    from .model import Finding
    hsec, bsec = head_model.get("security") or {}, base_model.get("security") or {}
    head_eps = {f"{e.get('method')} {e.get('path')}": e for e in hsec.get("endpoints", []) or head_model.get("endpoints", [])}
    head_guard = {(a.get("endpoint"), a.get("kind")) for a in hsec.get("auth_points", []) if a.get("endpoint")}
    out, seen = [], set()
    for a in bsec.get("auth_points", []):
        ep, kind = a.get("endpoint"), a.get("kind")
        if not ep or ep not in head_eps or (ep, kind) in head_guard or (ep, kind) in seen:
            continue
        seen.add((ep, kind))
        e = head_eps[ep]
        cwe, owasp = _CONTROL_CWE.get(kind, ("CWE-284", "A01:2021-Broken Access Control"))
        f = Finding(rule_id="security-control-removed", title=f"{kind.capitalize() if kind else 'Access'} check removed from {ep}",
                    severity="high", confidence=0.8, cwe=cwe, owasp=owasp, file=e["file"], line=int(e.get("line") or 1),
                    language=e.get("language") or "", endpoint=ep,
                    message=f"{ep} was protected by `{a.get('evidence')}` ({a.get('mechanism')}) at the merge base; no {kind} guard is "
                            "detected on it now.",
                    evidence=[f"{a.get('file')}:{a.get('line')} — at the merge base: {a.get('evidence')}",
                              f"{e['file']}:{e.get('line')} — now: {ep} with no {kind} guard detected"],
                    reasoning="Compared the guards RepoMap recognises on each endpoint at the merge base and at the head. A guard moved to a "
                              "form RepoMap does not recognise would also look removed: check the route before treating it as exposed.",
                    remediation=f"Restore the {kind} check on {ep}, or confirm the route is meant to be public and protected elsewhere.",
                    impact=f"Callers who could not reach {ep} before this change can now.").finalize()
        d = asdict(f)
        d["band"] = f.band
        d["worsened_reason"] = (f"at the merge base {ep} was protected by `{a.get('evidence')}` ({a.get('mechanism')}); "
                                f"this pull request leaves it with no {kind} guard")
        out.append(d)
    return out


def classify(head_model: dict, head_root: Path, base_model: dict, diff: Diff) -> dict[str, Any]:
    """`head_model` / `base_model` are full `analyze_repo` models (the base one from `scan_base`). Returns the tiers
    as lists of head findings, `fixed` (reported base findings with no head counterpart) and `inconclusive`
    (`coverage_gaps`)."""
    head = _reported(head_model["security"])
    m = match(head, head_root, list(base_model["security"].get("findings", [])), diff)
    symbols_by_file: dict[str, list[dict]] = defaultdict(list)
    for s in head_model.get("symbols", []):
        symbols_by_file[s["file"]].append(s)
    tiers: dict[str, list[dict]] = {t: [] for t in TIERS}
    for f in head:
        pair = m.matched.get(f["id"])
        if pair is None:
            tiers["new"].append(f)
            continue
        label, base = pair
        worse = worsened_reason(f, base)
        if worse:
            tiers["worsened"].append({**f, "worsened_reason": worse})
            continue
        reason = touch_reason(f, diff, symbols_by_file, label)
        if reason:
            tiers["touched"].append({**f, "touch_reason": reason})
        else:
            tiers["backlog"].append(f)
    fixed = [b for b in m.fixed if b.get("status", "reported") == "reported"]
    # A base finding that disappears because a worse one took its place is not fixed: removing an auth guard turns
    # "no ownership check" into "no authorization at all" on the same route (the PR-scope demo reported it as fixed).
    # Same endpoint, or the same line of code, as a new or worsened finding -> superseded, and said so.
    worse_now = tiers["new"] + tiers["worsened"]
    texts: dict = {}
    superseded = []
    for b in list(fixed):
        by = next((h for h in worse_now
                   if diff.base_path(h["file"]) == b["file"] and (
                       (h.get("endpoint") and h.get("endpoint") == b.get("endpoint"))
                       or (b.get("line_text") and _line_text(head_root, h["file"], int(h.get("line") or 0), texts) == b["line_text"]))), None)
        if by is not None:
            fixed.remove(b)
            superseded.append({**b, "superseded_by": by.get("rule_id")})
    # a guard present at the merge base and gone now is worse whether or not a rule fires; it joins the head's findings
    # (so reports and ci.json carry it like any other) unless a rule already reports that endpoint for the same reason
    removed = removed_controls(head_model, base_model)
    reported_eps = {(f.get("endpoint"), f.get("cwe")) for f in head}
    removed = [r for r in removed if (r["endpoint"], r["cwe"]) not in reported_eps]
    if removed:
        head_model.setdefault("security", {}).setdefault("findings", []).extend(removed)
        tiers["worsened"].extend(removed)
    return {**tiers, "fixed": fixed, "superseded": superseded, "inconclusive": coverage_gaps(head_model, base_model, diff)}


def _mirror_unchanged(repo: Path, mb: str, tree: Path) -> int:
    """Copy every file git reports unchanged since `mb` from the head checkout into the base worktree.

    Their content is the same blob on both sides, but the bytes on disk need not be: line-ending conversion
    (core.autocrlf, .gitattributes) and a working tree whose files were written with other endings than a fresh
    checkout would produce both change them. With byte-identical copies, the parse cache (keyed by path and
    content hash, `Store.get_cached_by_content`) reuses the head's results exactly, and the base scan can never
    differ from the head on these files because of line endings alone."""
    tracked = set((_git(repo, "ls-files", "-z") or "").split("\0"))
    changed = set((_git(repo, "diff", "--name-only", "-z", "--no-renames", mb) or "").split("\0"))
    n = 0
    for rel in sorted(tracked - changed - {""}):
        src, dst = repo / rel, tree / rel
        if src.is_file() and dst.is_file() and not src.is_symlink():
            shutil.copyfile(src, dst)
            n += 1
    return n


def scan_base(repo: Path, mb: str, analyze: Callable[[Path, Path], dict],
              forget: Callable[[Path], None] | None = None) -> dict:
    """Run `analyze(tree, scratch_dir)` on a temporary worktree checked out at `mb`; always removes the worktree.

    `analyze` may ignore `scratch_dir` and use the head's own cache directory instead: files whose path and
    content are unchanged since the merge base (usually nearly all of them) then reuse the head's parse results
    (`Store.get_cached_by_content`). `forget(tree)` runs afterwards so that cache does not keep rows for a
    checkout that no longer exists."""
    tmp = Path(tempfile.mkdtemp(prefix="repomap-base-"))
    tree = tmp / "tree"
    if _git(repo, "worktree", "add", "--detach", "--force", str(tree), mb, timeout=300) is None:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"could not check out the merge base {mb[:12]} into a worktree")
    try:
        _mirror_unchanged(repo, mb, tree)
        model = analyze(tree, tmp / "cache")
        texts: dict = {}
        for f in model.get("security", {}).get("findings", []):   # the tree is gone after this, so read lines now
            f["line_text"] = _line_text(tree, f["file"], int(f.get("line") or 0), texts)
        return model
    finally:
        if forget is not None:
            try:
                forget(tree)
            except Exception:  # noqa: BLE001 -- cache housekeeping must never fail the run
                pass
        _git(repo, "worktree", "remove", "--force", str(tree))
        shutil.rmtree(tmp, ignore_errors=True)
        _git(repo, "worktree", "prune")
