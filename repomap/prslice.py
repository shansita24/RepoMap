"""Pull-request review by impact slice: analyse only the code a change can affect, at the head and at the merge base.

`repomap ci --scope new` scans the whole repository twice per pull request (head and merge base). With a scheduled
full scan owning the backlog, a pull request only has to answer "what did this change introduce or make worse?",
and that only depends on the code the change can reach or be reached from. This module:

1. builds the structural index of the head (symbols + resolved call graph, no security pass; parse results cached),
2. computes the impact slice from the diff (`compute_slice`): the functions the change touches, everything that calls
   them up to the entry points, everything they call down to the sinks, and every function decorated by a changed
   function (an auth decorator protects what it decorates); capped, so a change to a core module cannot turn into a
   whole-repository scan,
3. writes the slice's files, as they are at the head and as they were at the merge base, into two small temporary
   trees and runs the normal security analysis on each,
4. classifies with the same matcher as `--scope new` (`prscope.classify`).

Anything outside the slice is not analysed, and cannot have changed because of this pull request. Rules about a
service or the repository as a whole (they count routes, read git history, look at every tracked file) are left to
the scheduled full scan: in a partial tree they would be wrong. What the slice cannot follow (a change to a config or
data file, a cap reached) is reported as INCONCLUSIVE, never as clean."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import prscope

#: rules whose verdict depends on the whole repository, not on the code a change touches: the scheduled full scan
#: owns them. In a partial tree they would misfire (a service "with 3 routes", files "missing" from git, ...).
WHOLE_REPO_RULES = frozenset({
    "service-without-authentication", "missing-rate-limiting", "missing-security-headers", "sqli-credential-exposure",
    "compiled-bytecode-committed", "database-file-committed", "os-metadata-committed", "secret-in-history",
    "sibling-route-missing-guard", "sibling-guard-inconsistency", "unpinned-git-dependency", "gha-missing-permissions",
    "gha-tests-not-on-publish-branch", "k8s-no-networkpolicy",
})

_FUNC_KINDS = {"function", "method", "constructor"}
#: file kinds whose readers the slice does not trace yet: a change there is reported, not silently ignored
_CONFIG_SUFFIXES = (".env", ".ini", ".cfg", ".toml", ".yaml", ".yml", ".json", ".properties", ".conf")


@dataclass
class Slice:
    files: list[str]                                    # head paths, in the order they were reached
    functions: int = 0
    seeds: int = 0
    capped: bool = False
    reasons: dict[str, str] = field(default_factory=dict)   # file -> why it is in the slice (first reason found)
    gaps: list[dict] = field(default_factory=list)


def _functions_by_file(model: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = defaultdict(list)
    for s in model.get("symbols", []):
        if s.get("kind") in _FUNC_KINDS:
            out[s["file"]].append(s)
    return out


def compute_slice(model: dict, diff: prscope.Diff, *, max_files: int = 200, max_depth: int = 12) -> Slice:
    """The files a change can affect. Graph nodes are (file, qualified_name) functions."""
    funcs = _functions_by_file(model)
    known = {(s["file"], s["qualified_name"]) for fs in funcs.values() for s in fs}
    callers: dict[tuple, set] = defaultdict(set)
    callees: dict[tuple, set] = defaultdict(set)
    unresolved: dict[tuple, list] = defaultdict(list)          # caller -> calls the graph could not resolve
    by_name: dict[str, list] = defaultdict(list)                # simple name -> repository functions with it
    for fs in funcs.values():
        for s in fs:
            by_name[s["name"]].append((s["file"], s["qualified_name"]))
    aliases: dict[str, dict[str, str]] = defaultdict(dict)    # file -> {name a module is imported as: its file}
    for imp in model.get("imports", []):
        tgt = imp.get("resolved_file")
        if not tgt:
            continue
        raw = str(imp.get("raw") or "")
        for n in imp.get("names") or []:
            aliases[imp["file"]][str(n).split(" as ")[-1].strip()] = tgt
        if " as " in raw and not imp.get("names"):
            aliases[imp["file"]][raw.rsplit(" as ", 1)[1].strip()] = tgt
        aliases[imp["file"]].setdefault(str(imp.get("module") or "").rsplit(".", 1)[-1], tgt)
    for c in model.get("calls", []):
        if c.get("caller") and c.get("status") in ("unresolved", "ambiguous"):
            unresolved[(c["file"], c["caller"])].append(c)
        if c.get("status") != "resolved" or not c.get("callee_file") or not c.get("callee_symbol") or not c.get("caller"):
            continue
        a, b = (c["file"], c["caller"]), (c["callee_file"], c["callee_symbol"])
        callees[a].add(b)
        callers[b].add(a)
    decorated: dict[str, set] = defaultdict(set)            # decorator name -> functions it decorates
    for fs in funcs.values():
        for s in fs:
            for d in s.get("decorators") or []:
                decorated[str(d).split("(")[0].rsplit(".", 1)[-1]].add((s["file"], s["qualified_name"]))

    seeds: list[tuple] = []
    gaps: list[dict] = []
    # what exists at the head: the analysed file list, and the checkout itself (discovery leaves some files out, e.g. a `.env`)
    root = Path((model.get("repository") or {}).get("root") or ".")
    at_head = {f["path"] for f in model.get("files", [])} | {p for p in diff.changed_paths() if (root / p).is_file()}
    reasons: dict[str, str] = {}
    from .rulekit import is_non_prod
    for path in sorted(diff.changed_paths()):
        fs = funcs.get(path, [])
        if path.lower().endswith(_CONFIG_SUFFIXES) and not is_non_prod(path):
            gaps.append({"kind": "config-change", "where": path,
                         "detail": "a configuration or data file changed; the slice does not trace which code reads it, so its effect is "
                                   "left to the scheduled full scan"})
        if not fs:
            # every changed file is in the slice, code or not: a Dockerfile, a workflow, a .env or a JSON config has its own
            # file-level checks (secrets, infrastructure, committed artefacts). The replay of a real history missed exactly
            # those when only files with functions were taken.
            if path in at_head:
                reasons.setdefault(path, "changed" if path.lower().endswith(_CONFIG_SUFFIXES) or "." not in path.rsplit("/", 1)[-1]
                                   else "changed (no functions)")
            continue
        hit = [s for s in fs if diff.touches_range(path, s["line"], s.get("end_line") or s["line"])]
        outside = any(not any(s["line"] <= a and b <= (s.get("end_line") or s["line"]) for s in fs)
                      for a, b in diff.hunks.get(path, []))
        if outside or path in diff.added:                   # module-level code changed (imports, constants, registration)
            hit = fs
        for s in hit:
            seeds.append((s["file"], s["qualified_name"]))
        reasons.setdefault(path, "changed")

    # A path that matters runs entry -> ... -> changed code -> ... -> sink, so the slice is the changed functions'
    # ancestors (callers, and what a changed decorator wraps) plus their descendants (callees). Each search keeps its
    # direction: going down from an ancestor would pull in every other thing that caller does, which is how a change to
    # a hub such as a CLI entry point grew to the whole repository.
    order: list[str] = list(reasons)
    seen = {(n, d) for n in seeds for d in ("up", "down")}
    queue = deque((n, 0, d) for n in seeds for d in ("up", "down"))
    capped = False

    def add_file(f: str, why: str) -> bool:
        nonlocal capped
        if f in reasons:
            return True
        if len(order) >= max_files:
            capped = True
            return False
        reasons[f] = why
        order.append(f)
        return True

    while queue:
        node, depth, direction = queue.popleft()
        name = node[1].rsplit(".", 1)[-1]
        if direction == "up":
            nxt = [(n, f"calls {node[1]} ({node[0]})") for n in callers.get(node, ())]
            nxt += [(n, f"decorated by {node[1]} ({node[0]})") for n in decorated.get(name, ()) if n in known]
        else:
            nxt = [(n, f"called from {node[1]} ({node[0]})") for n in callees.get(node, ())]
            # a call the graph could not resolve (a module alias such as `repo.query(...)`, a method on an untyped object)
            # must not silently end the slice: include every repository function with that name when there are few,
            # otherwise say the slice may be incomplete there
            for c in unresolved.get(node, ()):
                expr = (c.get("callee_expr") or "").split("(")[0]
                name = c.get("callee_name") or expr.rsplit(".", 1)[-1]
                parts = expr.split(".")
                if len(parts) >= 2:
                    # `mod.f(...)` where `mod` is a module this file imports: follow exactly that module's `f`. A method on
                    # an object of unknown type is not guessed at; if attacker data reaches it, the taint engine's dead-end
                    # check reports that during the slice's analysis.
                    target = aliases.get(c["file"], {}).get(parts[0])
                    cands = [n for n in by_name.get(name, ()) if n[0] == target] if target else []
                else:
                    # a bare name: the module this file imported it from, else up to three same-named functions; beyond that
                    # (a callback parameter, a helper many modules define) it is not guessed at, for the same reason as above
                    target = aliases.get(c["file"], {}).get(name)
                    cands = [n for n in by_name.get(name, ()) if n != node and (target is None or n[0] == target)]
                    if len(cands) > 3:
                        cands = []
                nxt += [(n, f"may be called from {node[1]} ({node[0]}:{c.get('line')}, `{expr}`, unresolved)") for n in cands]
        if depth >= max_depth:
            if nxt:
                capped = True
            continue
        for n, why in nxt:
            if (n, direction) in seen:
                continue
            if not add_file(n[0], why):
                continue
            seen.add((n, direction))
            queue.append((n, depth + 1, direction))
    if capped:
        gaps.append({"kind": "slice-capped", "where": "head",
                     "detail": f"the change reaches more code than the slice limit ({max_files} files / {max_depth} calls deep); "
                               "what lies beyond it is left to the scheduled full scan"})
    return Slice(files=order, functions=len({n for n, _ in seen}), seeds=len(seeds), capped=capped, reasons=reasons, gaps=gaps)


def _git_bytes(repo: Path, *args: str) -> bytes | None:
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=60)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def materialise(repo: Path, files: list[str], diff: prscope.Diff, merge_base: str, root: Path) -> tuple[Path, Path, int]:
    """Two small trees: the slice's files as they are now (copied from the checkout, so the parse cache matches) and as
    they were at the merge base (from git; files the change added are simply absent there)."""
    head, base = root / "head", root / "base"
    n_base = 0
    for rel in files:
        src = repo / rel
        if src.is_file():
            (head / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, head / rel)
        if rel in diff.added:
            continue
        old = diff.base_path(rel)
        blob = (repo / rel).read_bytes() if rel not in diff.changed_paths() and src.is_file() else _git_bytes(repo, "show", f"{merge_base}:{old}")
        if blob is not None:
            (base / old).parent.mkdir(parents=True, exist_ok=True)
            (base / old).write_bytes(blob)
            n_base += 1
    head.mkdir(parents=True, exist_ok=True)
    base.mkdir(parents=True, exist_ok=True)
    # each tree is a git repository with its files staged: checks about what is committed (a `.env`, a log, a database)
    # read git's tracked list, and without one they would see nothing in the slice
    for t in (head, base):
        _git_bytes(t, "init", "-q")
        _git_bytes(t, "add", "-A", "-f")
    return head, base, n_base


def _drop_whole_repo_rules(model: dict) -> int:
    sec = model.get("security") or {}
    before = len(sec.get("findings", []))
    sec["findings"] = [f for f in sec.get("findings", []) if f.get("rule_id") not in WHOLE_REPO_RULES]
    return before - len(sec["findings"])


def run(repo: Path, merge_base: str, analyze: Callable[..., dict], *, max_files: int = 200, max_depth: int = 12,
        forget: Callable[[Path], None] | None = None, ignore: tuple[str, ...] = ()) -> dict[str, Any]:
    """`analyze(tree, security)` runs `analyze_repo` on a tree with the caller's options. Returns prscope's tiers plus
    `slice`, `head_model` (the slice's analysis at the head) and timing."""
    import time
    t0 = time.time()
    index = analyze(repo, False)                           # structural only: symbols + resolved calls
    diff = prscope.read_diff(repo, merge_base, ignore=ignore)
    sl = compute_slice(index, diff, max_files=max_files, max_depth=max_depth)
    t1 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="repomap-slice-"))
    try:
        head_tree, base_tree, _ = materialise(repo, sl.files, diff, merge_base, tmp)
        head = analyze(head_tree, True)
        base = analyze(base_tree, True)
        texts: dict = {}
        for f in base.get("security", {}).get("findings", []):
            f["line_text"] = prscope._line_text(base_tree, f["file"], int(f.get("line") or 0), texts)
        dropped = _drop_whole_repo_rules(head) + _drop_whole_repo_rules(base)
        tiers = prscope.classify(head, head_tree, base, diff)
    finally:
        if forget is not None:
            for t in (tmp / "head", tmp / "base"):
                try:
                    forget(t)
                except Exception:  # noqa: BLE001 -- cache housekeeping never fails the run
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
    tiers["inconclusive"] = sl.gaps + tiers["inconclusive"]
    return {**tiers, "head_model": head, "diff": diff,
            "slice": {"files": len(sl.files), "functions": sl.functions, "seeds": sl.seeds, "capped": sl.capped,
                      "max_files": max_files, "max_depth": max_depth, "whole_repo_rule_findings_left_out": dropped,
                      "reasons": dict(list(sl.reasons.items())[:200]),
                      "seconds_index": round(t1 - t0, 1), "seconds_analysis": round(time.time() - t1, 1)}}
