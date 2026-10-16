"""Which version of each dependency does the repository actually use?

A manifest says what the project *asks for* (`flask>=2.0`, `^4.17.0`); a lockfile says what it *gets* (`flask 2.3.2`). Only the second
can be matched against a vulnerability database, so this module keeps them apart and never conflates them:

  * `declared`          the requirement text exactly as written in the manifest
  * `resolved_version`  an exact version, taken from a lockfile (`version_kind="resolved"`) or from an exact pin in the manifest
                        (`"exact"`). `None` when it cannot be established: a range or an unspecified version is NEVER guessed
  * `version_source`    the file the resolved version came from

Everything is static parsing of files already in the repository. Nothing is installed or executed, so an untrusted repository's install
scripts never run. Lockfile formats: package-lock.json (v1-v3), yarn.lock (v1), pnpm-lock.yaml, poetry.lock, uv.lock, Pipfile.lock,
Cargo.lock, composer.lock, packages.lock.json (NuGet). `go.mod` already lists the exact selected versions; `go.sum` is a superset of every
version ever needed, so it is deliberately not used to resolve anything.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

from .model import Dependency

LOCKFILES = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "poetry.lock": "pypi", "uv.lock": "pypi", "Pipfile.lock": "pypi",
    "Cargo.lock": "cargo", "composer.lock": "composer", "packages.lock.json": "nuget",
}
MAX_LOCK_BYTES = 30_000_000


def is_lockfile(rel_path: str) -> str | None:
    return LOCKFILES.get(PurePosixPath(rel_path).name)


@dataclass
class Locked:
    ecosystem: str
    name: str
    version: str
    lockfile: str
    direct: bool | None = None            # None: the lockfile does not say
    scope: str | None = None


def norm(eco: str, name: str) -> str:
    """The key under which a manifest entry and a lockfile entry for the same package meet."""
    n = name.strip().lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "pypi" else n


# ---------------------------------------------------------------------------------------------------------------------------
# declared version -> exact?
# ---------------------------------------------------------------------------------------------------------------------------

_EXACT = {
    "pypi": re.compile(r"^={2,3}\s*(\d[\w.+!\-]*)$"),
    "npm": re.compile(r"^=?\s*v?(\d+\.\d+\.\d+(?:[-+][\w.\-+]+)?)$"),
    "cargo": re.compile(r"^=\s*(\d+\.\d+\.\d+(?:[-+][\w.\-+]+)?)$"),
    "composer": re.compile(r"^=?\s*v?(\d+\.\d+(?:\.\d+)*(?:-[\w.]+)?)$"),
    "go": re.compile(r"^(v\d+\.\d+\.\d+(?:[-+][\w.\-+]+)?)$"),
    "maven": re.compile(r"^(\d[\w.\-]*)$"),
    "nuget": re.compile(r"^(\d+(?:\.\d+){1,3}(?:-[\w.]+)?)$"),
}


def classify(eco: str, declared: str | None) -> tuple[str, str | None]:
    """(kind, exact version or None). kind is 'exact', 'range' or 'unspecified'. A wildcard, an operator range or a variable is a range."""
    d = (declared or "").strip()
    if not d:
        return "unspecified", None
    if "*" in d or "${" in d or d.lower() in ("latest", "next", "x"):
        return "range", None
    m = _EXACT.get(eco, re.compile(r"$^")).match(d)
    return ("exact", m.group(1)) if m else ("range", None)


# ---------------------------------------------------------------------------------------------------------------------------
# lockfile parsers
# ---------------------------------------------------------------------------------------------------------------------------

def _package_lock(rel: str, text: str) -> list[Locked]:
    d = json.loads(text)
    out: list[Locked] = []
    pk = d.get("packages")
    if isinstance(pk, dict):                                       # lockfileVersion 2 and 3
        root = pk.get("") or {}
        direct = set((root.get("dependencies") or {})) | set((root.get("devDependencies") or {})) | set((root.get("optionalDependencies") or {}))
        dev_roots = set((root.get("devDependencies") or {}))
        for path, info in pk.items():
            if not path or "node_modules/" not in path or not isinstance(info, dict) or not info.get("version"):
                continue
            name = path.rsplit("node_modules/", 1)[-1]
            top = path.count("node_modules/") == 1
            out.append(Locked("npm", name, str(info["version"]), rel, top and name in direct,
                              "dev" if info.get("dev") or (top and name in dev_roots) else "runtime"))
        return out

    def walk(deps: dict, top: bool) -> None:                      # lockfileVersion 1
        for name, info in (deps or {}).items():
            if isinstance(info, dict) and info.get("version"):
                out.append(Locked("npm", name, str(info["version"]), rel, None if not top else True, "dev" if info.get("dev") else "runtime"))
                walk(info.get("dependencies") or {}, False)
    walk(d.get("dependencies") or {}, True)
    return out


def _toml_packages(rel: str, text: str, eco: str) -> list[Locked]:
    """`[[package]]` blocks with `name = "x"` and `version = "y"` (poetry.lock, uv.lock, Cargo.lock)."""
    out = []
    for block in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
        head = re.split(r"(?m)^\[", block, maxsplit=1)[0]
        n = re.search(r'(?m)^name\s*=\s*"([^"]+)"', head)
        v = re.search(r'(?m)^version\s*=\s*"([^"]+)"', head)
        if n and v:
            out.append(Locked(eco, n.group(1), v.group(1), rel))
    return out


def _pipfile_lock(rel: str, text: str) -> list[Locked]:
    d = json.loads(text)
    out = []
    for section, scope in (("default", "runtime"), ("develop", "dev")):
        for name, info in (d.get(section) or {}).items():
            v = (info or {}).get("version") or ""
            m = re.match(r"^==\s*(.+)$", v)
            if m:
                out.append(Locked("pypi", name, m.group(1).strip(), rel, None, scope))
    return out


def _composer_lock(rel: str, text: str) -> list[Locked]:
    d = json.loads(text)
    out = []
    for key, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        for p in d.get(key) or []:
            if p.get("name") and p.get("version"):
                out.append(Locked("composer", p["name"], str(p["version"]).lstrip("v"), rel, None, scope))
    return out


def _yarn_lock(rel: str, text: str) -> list[Locked]:
    out = []
    for block in re.split(r"\n(?=\S)", text):
        head = block.splitlines()[0] if block else ""
        if not head or head.startswith("#") or not head.rstrip().endswith(":"):
            continue
        first = head.rstrip(":").split(",")[0].strip().strip('"')
        name = first.rsplit("@", 1)[0] if "@" in first[1:] else first
        v = re.search(r'(?m)^\s+version:?\s+"?([^"\s]+)"?', block)
        if name and v:
            out.append(Locked("npm", name, v.group(1), rel))
    return out


def _pnpm_lock(rel: str, text: str) -> list[Locked]:
    out, seen = [], set()
    for m in re.finditer(r"(?m)^\s{2}['\"]?/?((?:@[\w.\-]+/)?[\w.\-]+)[@/](\d[\w.\-+]*)", text):
        key = (m.group(1), m.group(2))
        if key not in seen:
            seen.add(key)
            out.append(Locked("npm", m.group(1), m.group(2), rel))
    return out


def _nuget_lock(rel: str, text: str) -> list[Locked]:
    d = json.loads(text)
    out, seen = [], set()
    for deps in (d.get("dependencies") or {}).values():
        for name, info in (deps or {}).items():
            v = (info or {}).get("resolved")
            if v and (name, v) not in seen:
                seen.add((name, v))
                out.append(Locked("nuget", name, v, rel, (info or {}).get("type") == "Direct"))
    return out


def parse_lockfile(rel_path: str, data: bytes) -> list[Locked]:
    name = PurePosixPath(rel_path).name
    if name not in LOCKFILES or len(data) > MAX_LOCK_BYTES:
        return []
    text = data.decode("utf-8", "replace")
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            return _package_lock(rel_path, text)
        if name == "yarn.lock":
            return _yarn_lock(rel_path, text)
        if name == "pnpm-lock.yaml":
            return _pnpm_lock(rel_path, text)
        if name in ("poetry.lock", "uv.lock"):
            return _toml_packages(rel_path, text, "pypi")
        if name == "Cargo.lock":
            return _toml_packages(rel_path, text, "cargo")
        if name == "Pipfile.lock":
            return _pipfile_lock(rel_path, text)
        if name == "composer.lock":
            return _composer_lock(rel_path, text)
        if name == "packages.lock.json":
            return _nuget_lock(rel_path, text)
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    return []


# ---------------------------------------------------------------------------------------------------------------------------
# resolving
# ---------------------------------------------------------------------------------------------------------------------------

def _dir(p: str) -> str:
    d = str(PurePosixPath(p.replace("\\", "/")).parent)
    return "" if d == "." else d


def _ancestors(d: str):
    parts = [x for x in d.split("/") if x]
    for i in range(len(parts), -1, -1):
        yield "/".join(parts[:i])


def resolve(manifest_deps: list[Dependency], locked: list[Locked]) -> list[Dependency]:
    """Fill `declared` / `resolved_version` / `version_source` / `version_kind` on every manifest dependency, add the lockfile's other packages
    as transitive dependencies, and return the whole inventory. A lockfile applies to manifests in its directory and below (a monorepo root)."""
    by_dir: dict[tuple[str, str], dict[str, Locked]] = defaultdict(dict)
    for lk in locked:
        by_dir[(_dir(lk.lockfile), lk.ecosystem)].setdefault(norm(lk.ecosystem, lk.name), lk)
    out: list[Dependency] = []
    claimed: set[tuple] = set()
    for d in manifest_deps:
        d.declared = d.declared if d.declared is not None else d.version
        kind, exact = classify(d.ecosystem, d.declared)
        hit = None
        for anc in _ancestors(_dir(d.manifest)):
            hit = by_dir.get((anc, d.ecosystem), {}).get(norm(d.ecosystem, d.name))
            if hit:
                break
        if hit:
            d.resolved_version, d.version_source, d.version_kind = hit.version, hit.lockfile, "resolved"
            if exact and norm_version(exact) != norm_version(hit.version):
                # The lockfile is what an install uses, so it wins; but the disagreement is a finding about the repository in itself.
                d.version_note = f"{d.manifest} pins {exact} but {hit.lockfile} resolves {hit.version}"
            claimed.add((hit.lockfile, d.ecosystem, norm(d.ecosystem, d.name)))
        elif exact:
            d.resolved_version, d.version_source, d.version_kind = exact, d.manifest, "exact"
        else:
            d.resolved_version, d.version_source, d.version_kind = None, None, kind
        out.append(d)
    for lk in locked:                                              # what the lockfile adds beyond the manifest: transitive packages
        if (lk.lockfile, lk.ecosystem, norm(lk.ecosystem, lk.name)) in claimed:
            continue
        if lk.direct:
            continue
        t = Dependency(ecosystem=lk.ecosystem, name=lk.name, version=lk.version, manifest=lk.lockfile, line=0, direct=False, scope=lk.scope).finalize()
        t.declared, t.resolved_version, t.version_source, t.version_kind = None, lk.version, lk.lockfile, "resolved"
        out.append(t)
    return out


def norm_version(v: str) -> str:
    return v.strip().lstrip("vV=")


def inventory_summary(deps: list[Dependency], manifests: list[str], lockfiles: list[str]) -> dict:
    """The package inventory in numbers, including what could NOT be resolved (so a quiet vulnerability scan is not mistaken for a clean one)."""
    kinds: dict[str, int] = defaultdict(int)
    eco: dict[str, int] = defaultdict(int)
    for d in deps:
        kinds[d.version_kind or "unspecified"] += 1
        eco[d.ecosystem] += 1
    def covered(m: str) -> bool:
        eco_m = is_manifest_eco(m)
        if eco_m == "go":                                   # go.mod already lists the exact selected versions
            return True
        return any(is_lockfile(lf) == eco_m and (_dir(lf) == "" or _dir(m) == _dir(lf) or _dir(m).startswith(_dir(lf) + "/")) for lf in lockfiles)
    no_lock = sorted(m for m in manifests if not covered(m))
    return {"packages": len(deps), "direct": sum(1 for d in deps if d.direct), "transitive": sum(1 for d in deps if not d.direct),
            "by_ecosystem": dict(eco), "by_version_kind": dict(kinds), "resolved_exactly": kinds["resolved"] + kinds["exact"],
            "unresolved": kinds["range"] + kinds["unspecified"], "manifests": sorted(manifests), "lockfiles": sorted(lockfiles),
            "manifests_without_lockfile": no_lock,
            "version_conflicts": [f"{d.name}: {d.version_note}" for d in deps if d.version_note][:20]}


def is_manifest_eco(rel: str) -> str | None:
    from .deps import is_manifest
    return is_manifest(rel)
