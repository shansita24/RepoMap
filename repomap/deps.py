"""Dependency-manifest parsing across ecosystems.

Deterministic, offline. Produces :class:`~repomap.model.Dependency` records and a
simple direct-dependency graph. Architecturally ready for OSV/CVE lookup — that
data stays external and is never embedded here.
"""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from .model import Dependency

MANIFESTS = {
    "requirements.txt": "pypi", "requirements-dev.txt": "pypi",
    "pyproject.toml": "pypi", "Pipfile": "pypi", "setup.cfg": "pypi",
    "package.json": "npm",
    "go.mod": "go",
    "Cargo.toml": "cargo",
    "pom.xml": "maven", "build.gradle": "maven", "build.gradle.kts": "maven",
    "composer.json": "composer",
}


def is_manifest(rel_path: str) -> str | None:
    name = PurePosixPath(rel_path).name
    if name in MANIFESTS:
        return MANIFESTS[name]
    if name.endswith(".csproj"):
        return "nuget"
    return None


def parse(rel_path: str, data: bytes) -> list[Dependency]:
    eco = is_manifest(rel_path)
    if eco is None:
        return []
    text = data.decode("utf-8", "replace")
    name = PurePosixPath(rel_path).name
    try:
        if name == "package.json":
            return _package_json(rel_path, text)
        if name == "go.mod":
            return _go_mod(rel_path, text)
        if name == "Cargo.toml":
            return _cargo(rel_path, text)
        if name in ("pyproject.toml", "Pipfile"):
            return _toml_deps(rel_path, text, "pypi")
        if name in ("requirements.txt", "requirements-dev.txt"):
            return _requirements(rel_path, text)
        if name == "composer.json":
            return _composer(rel_path, text)
        if name in ("pom.xml",) or name.endswith(".csproj"):
            return _xml_deps(rel_path, text, eco)
        if name.startswith("build.gradle"):
            return _gradle(rel_path, text)
    except Exception:
        return []
    return []


def _mk(rel, eco, n, v, line=0, direct=True, scope=None):
    return Dependency(ecosystem=eco, name=n.strip(), version=(v or "").strip() or None,
                      manifest=rel, line=line, direct=direct, scope=scope).finalize()


def _requirements(rel, text):
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        ln = ln.split("#")[0].strip()
        if not ln or ln.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9._\-]+)\s*(?:\[[^\]]+\])?\s*([<>=!~]=?.*)?$", ln)
        if m:
            out.append(_mk(rel, "pypi", m.group(1), (m.group(2) or "").strip(" ,"), i))
    return out


def _package_json(rel, text):
    d = json.loads(text)
    out = []
    for key, scope in (("dependencies", "runtime"), ("devDependencies", "dev"),
                       ("peerDependencies", "runtime"), ("optionalDependencies", "runtime")):
        for n, v in (d.get(key) or {}).items():
            out.append(_mk(rel, "npm", n, v, direct=True, scope=scope))
    return out


def _go_mod(rel, text):
    out, in_block = [], False
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        m = re.match(r"(?:require\s+)?([\w./\-]+)\s+(v[\w.\-+]+)(\s+// indirect)?", s)
        if m and ("/" in m.group(1)):
            out.append(_mk(rel, "go", m.group(1), m.group(2), i,
                           direct=not bool(m.group(3))))
    return out


def _cargo(rel, text):
    out, sect = [], ""
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s.startswith("["):
            sect = s.strip("[]")
            continue
        if sect.endswith("dependencies"):
            m = re.match(r'([\w\-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")', s)
            if m:
                out.append(_mk(rel, "cargo", m.group(1), m.group(2) or m.group(3), i,
                               scope="dev" if "dev" in sect else "runtime"))
    return out


def _toml_deps(rel, text, eco):
    out, sect = [], ""
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s.startswith("["):
            sect = s.strip("[]")
            continue
        if "dependencies" in sect and "=" in s and not s.startswith("#"):
            m = re.match(r'"?([\w\-.]+)"?\s*=\s*"?([^"\n]+)"?', s)
            if m and m.group(1) not in ("python",):
                out.append(_mk(rel, eco, m.group(1), m.group(2).strip('"{} '), i))
        # PEP 621 array form:  dependencies = ["flask>=2", ...]
        for dm in re.finditer(r'"([A-Za-z0-9._\-]+)\s*([<>=!~][^"]*)?"', s):
            if "dependencies" in ln or "dependencies" in sect:
                out.append(_mk(rel, eco, dm.group(1), (dm.group(2) or "").strip(), i))
    # de-dupe
    seen, uniq = set(), []
    for d in out:
        if d.name not in seen:
            seen.add(d.name)
            uniq.append(d)
    return uniq


def _composer(rel, text):
    d = json.loads(text)
    out = []
    for key, scope in (("require", "runtime"), ("require-dev", "dev")):
        for n, v in (d.get(key) or {}).items():
            if "/" in n:
                out.append(_mk(rel, "composer", n, v, scope=scope))
    return out


def _xml_deps(rel, text, eco):
    out = []
    for m in re.finditer(
        r"<(?:dependency|PackageReference)[^>]*?"
        r"(?:<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*"
        r"(?:<version>([^<]+)</version>)?|Include=\"([^\"]+)\"[^>]*?Version=\"([^\"]+)\")",
        text, re.S,
    ):
        g, a, v, inc, iv = m.groups()
        name = f"{g}:{a}" if a else inc
        if name:
            out.append(_mk(rel, eco, name, v or iv))
    return out


def _gradle(rel, text):
    out = []
    for m in re.finditer(
        r"(implementation|api|compile|testImplementation|runtimeOnly)"
        r"[\s(]+['\"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['\"]", text):
        out.append(_mk(rel, "maven", f"{m.group(2)}:{m.group(3)}", m.group(4),
                       scope="test" if m.group(1).startswith("test") else "runtime"))
    return out
