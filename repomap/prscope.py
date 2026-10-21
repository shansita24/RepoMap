"""Pull-request scoping by baseline comparison: which findings did THIS change introduce?

`repomap ci` used to keep every finding whose primary file the PR touched. That shows a PR author old issues in
code they never edited (they may not own it), and hides issues the PR causes in a file it did not edit (a deleted
sanitizer makes an untouched sink exploitable). This module classifies each finding at the PR head instead:

* ``new``      -- not present at the merge base: the PR introduced it, wherever its line is;
* ``touched``  -- present at the merge base, and the PR edited its line, its source-to-sink path, or the function
                  that contains it: worth an FYI to someone already working there, never a blocker;
* ``backlog``  -- present at the merge base and untouched: not this PR's business.

Base findings with no head counterpart are ``fixed``.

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

TIERS = ("new", "touched", "backlog")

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


def read_diff(repo: Path, mb: str) -> Diff:
    d = Diff()
    status = _git(repo, "diff", "--name-status", "-M", mb) or ""
    for line in status.splitlines():
        parts = line.split("\t")
        if parts[0].startswith("R") and len(parts) == 3:
            d.renamed_from[parts[2]] = parts[1]
        elif parts[0] == "A" and len(parts) == 2:
            d.added.add(parts[1])
    for path in (_git(repo, "ls-files", "--others", "--exclude-standard") or "").splitlines():
        if path.strip():
            d.added.add(path.strip())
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
    #: head finding id -> "exact" | "loose" | "moved" for findings that also exist at the merge base
    matched: dict[str, str]
    #: base findings with no head counterpart
    fixed: list[dict]


def match(head_findings: list[dict], head_root: Path, base_findings: list[dict], diff: Diff) -> Match:
    """Pair head findings with base findings without using line numbers.

    Pass 1 keys on (rule, base-side path, source kind, sink kind, normalised text of the flagged line), so a
    finding that only moved matches. Pass 2 drops the text, for a finding whose own line the PR edited (the same
    defect, reworded): it still counts as pre-existing. Within a key, findings pair up in line order, so two
    identical-looking hits in one file are counted, not merged. Base findings carry their line text in
    `line_text` (set by `scan_base`, whose checkout no longer exists by now)."""
    head_txt: dict = {}

    def head_key(f, loose):
        k = _loose_key(f, diff.base_path(f["file"]))
        return k if loose else (*k, _line_text(head_root, f["file"], int(f.get("line") or 0), head_txt))

    def base_key(f, loose):
        k = _loose_key(f, f["file"])
        return k if loose else (*k, f.get("line_text", ""))

    matched: dict[str, str] = {}
    head_left = sorted(head_findings, key=lambda f: (f["file"], int(f.get("line") or 0)))
    base_left = sorted(base_findings, key=lambda f: (f["file"], int(f.get("line") or 0)))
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
                bucket.pop(0)
                matched[f["id"]] = label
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
            matched[f["id"]] = "moved"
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
    fn = _enclosing_function(symbols_by_file, f["file"], line)
    if fn and diff.touches_range(f["file"], fn["line"], fn.get("end_line") or fn["line"]):
        return f"this pull request edits the enclosing function `{fn['qualified_name']}`"
    return None


def classify(head_model: dict, head_root: Path, base_model: dict, diff: Diff) -> dict[str, Any]:
    """`head_model` / `base_model` are full `analyze_repo` models (the base one from `scan_base`). Returns the tiers
    as lists of head findings, plus `fixed`: base findings with no head counterpart."""
    head = _reported(head_model["security"])
    m = match(head, head_root, _reported(base_model["security"]), diff)
    symbols_by_file: dict[str, list[dict]] = defaultdict(list)
    for s in head_model.get("symbols", []):
        symbols_by_file[s["file"]].append(s)
    tiers: dict[str, list[dict]] = {t: [] for t in TIERS}
    for f in head:
        label = m.matched.get(f["id"])
        if label is None:
            tiers["new"].append(f)
            continue
        reason = touch_reason(f, diff, symbols_by_file, label)
        if reason:
            tiers["touched"].append({**f, "touch_reason": reason})
        else:
            tiers["backlog"].append(f)
    return {**tiers, "fixed": m.fixed}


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
