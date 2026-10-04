"""A *workspace*: the set of repositories (or monorepo packages) that make up one
system, and how to analyse them together.

Context for cross-repo analysis is fed through a manifest — `repomap.workspace.json`
(or `.yaml` when PyYAML is installed) — rather than guessed from directory layout:

    {
      "name": "platform",
      "members": [
        {"name": "web",      "path": "monorepo/apps/web", "role": "frontend", "tier": "prod"},
        {"name": "api",      "path": "monorepo/apps/api", "role": "backend",  "tier": "prod"},
        {"name": "superset", "path": "../superset",       "aliases": ["analytics"], "tier": "prod"},
        {"name": "ai-poc",   "path": "../ai-poc",         "tier": "experimental"}
      ],
      "manifests": ["deploy/values.yaml"],      # where env var -> service bindings live
      "domains": ["example.com"],               # public domains that are yours: api.example.com -> `api`
      "env": {"SUPERSET_URL": "https://analytics.example.com"}
    }

* **Members** are analysed independently (each with its own cache), so a monorepo's
  frontend and backend are simply two members whose paths share a git root.
* **Tiers** decide what is analysed (`prod` by default). A prod service that calls an
  experimental one is still *reported* — as a dependency on an unanalysed tier —
  because resolving names needs every member, not only the analysed ones.
* **Env bindings** are read from deployment files (helm `values.yaml`, compose, k8s,
  `.env`) so `USER_AUTH_SERVICE_ADDRESS` resolves to the service the deployment says it is.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .linker import LinkResult, ServiceFacts, link
from .openapi import merge_spec_endpoints

DEFAULT_TIER = "prod"
_SKIP_DIRS = {".git", "node_modules", "dist", "build", "target", "venv", ".venv", "__pycache__",
              ".idea", ".vscode", "vendor", "coverage", ".next", ".gradle", "bin", "obj"}
_PROJECT_MARKERS = ("package.json", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod",
                    "pyproject.toml", "setup.py", "requirements.txt", "composer.json",
                    "Cargo.toml", "Gemfile", "Dockerfile")
_PROJECT_SUFFIXES = (".csproj", ".sln", ".fsproj")
_ENV_FILE_NAMES = re.compile(
    r"(?i)^(?:values[\w.-]*\.ya?ml|docker-compose[\w.-]*\.ya?ml|compose[\w.-]*\.ya?ml|"
    r"[\w.-]*configmap[\w.-]*\.ya?ml|\.env(?:\.[\w.-]+)?|[\w.-]+\.env)$")
_MANIFEST_DIR = re.compile(r"(?i)(k8s|kube|deploy|helm|chart|manifest|infra|ops|compose)")


class WorkspaceError(ValueError):
    """The manifest is unusable; `.args[0]` is the list of every problem found."""


@dataclass
class Member:
    name: str
    path: Path
    tier: str = DEFAULT_TIER
    role: str | None = None
    aliases: list[str] = field(default_factory=list)
    base_path: str | None = None


@dataclass
class Workspace:
    name: str
    root: Path
    members: list[Member]
    env: dict[str, list[str]] = field(default_factory=dict)
    manifests: list[Path] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)        # public domains that are this system's own


# ---------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------

def load_workspace(path: Path | str) -> Workspace:
    p = Path(path).resolve()
    if p.is_dir():
        for name in ("repomap.workspace.json", "repomap.workspace.yaml", "repomap.workspace.yml"):
            if (p / name).is_file():
                p = p / name
                break
        else:
            raise WorkspaceError([f"no repomap.workspace.json/.yaml in {p} "
                                  "(create one with `repomap workspace init`)"])
    try:
        text = p.read_text("utf-8")
    except OSError as e:
        raise WorkspaceError([f"cannot read {p}: {e}"])
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise WorkspaceError([f"{p.name} is YAML but PyYAML is not installed; "
                                  "use a .json manifest or `pip install pyyaml`"])
        try:
            data = yaml.safe_load(text)
        except Exception as e:
            raise WorkspaceError([f"{p.name}: invalid YAML: {e}"])
    else:
        try:
            data = json.loads(text)
        except ValueError as e:
            raise WorkspaceError([f"{p.name}: invalid JSON: {e}"])
    return parse_workspace(data, p.parent, p.stem)


def parse_workspace(data: Any, base: Path, default_name: str = "workspace") -> Workspace:
    errors: list[str] = []
    if not isinstance(data, dict):
        raise WorkspaceError(["the manifest must be an object with a `members` list"])
    members: list[Member] = []
    seen: dict[str, int] = {}
    for i, m in enumerate(data.get("members") or []):
        if not isinstance(m, dict) or not m.get("path"):
            errors.append(f"members[{i}]: needs at least a `path`")
            continue
        mp = (base / m["path"]).resolve()
        name = str(m.get("name") or mp.name)
        if name in seen:
            errors.append(f"members[{i}]: duplicate name `{name}` (also members[{seen[name]}])")
            continue
        seen[name] = i
        if not mp.is_dir():
            errors.append(f"members[{i}] `{name}`: path does not exist: {mp}")
            continue
        members.append(Member(
            name=name, path=mp, tier=str(m.get("tier") or DEFAULT_TIER), role=m.get("role"),
            aliases=[str(a) for a in (m.get("aliases") or [])], base_path=m.get("base_path")))
    if not data.get("members"):
        errors.append("`members` is empty")
    if errors:
        raise WorkspaceError(errors)
    return Workspace(
        name=str(data.get("name") or default_name), root=base, members=members,
        env={str(k): ([str(x) for x in v] if isinstance(v, list) else [str(v)])
             for k, v in (data.get("env") or {}).items()},
        manifests=[(base / m).resolve() for m in (data.get("manifests") or [])],
        domains=[str(d) for d in (data.get("domains") or [])])


# ---------------------------------------------------------------------------
# discovery: draft a manifest for a monorepo or a directory of repositories
# ---------------------------------------------------------------------------

def _is_project(d: Path) -> bool:
    try:
        names = os.listdir(d)
    except OSError:
        return False
    return any(n in _PROJECT_MARKERS or n.endswith(_PROJECT_SUFFIXES) or
               (n.startswith("requirements") and n.endswith(".txt")) for n in names) \
        or (d / ".git").exists()


def _guess_role(name: str) -> str | None:
    n = name.lower()
    if re.search(r"(^|[-_])(frontend|front|ui|web|webapp|client|site)([-_]|$)", n):
        return "frontend"
    if re.search(r"(proxy|gateway|envoy|ingress|nginx)", n):
        return "gateway"
    if re.search(r"(^|[-_])(ai|ml|rag|llm|model)([-_]|$)", n):
        return "ai"
    if re.search(r"(analytics|superset|dashboard|bi)([-_]|$)", n):
        return "analytics"
    return None


def discover_members(root: Path, *, depth: int = 1, experimental: tuple[str, ...] = ()) -> list[dict]:
    """Directories under `root` that look like services (a project marker file or a
    `.git`). `depth=1` is a monorepo's `services/*` or a folder of cloned repos."""
    root = root.resolve()
    out: list[dict] = []

    def walk(d: Path, level: int) -> None:
        try:
            kids = sorted(p for p in d.iterdir() if p.is_dir())
        except OSError:
            return
        for k in kids:
            if k.name in _SKIP_DIRS or k.name.startswith("."):
                continue
            if _is_project(k):
                entry: dict[str, Any] = {"name": k.name, "path": k.relative_to(root).as_posix()}
                entry["tier"] = "experimental" if any(
                    fnmatch.fnmatch(k.name, g) for g in experimental) else DEFAULT_TIER
                role = _guess_role(k.name)
                if role:
                    entry["role"] = role
                out.append(entry)
            elif level < depth:
                walk(k, level + 1)

    walk(root, 1)
    return out


def init_manifest(root: Path, *, depth: int = 1, experimental: tuple[str, ...] = (),
                  name: str | None = None) -> dict:
    root = root.resolve()
    members = discover_members(root, depth=depth, experimental=experimental)
    manifests = sorted({p.relative_to(root).as_posix() for p in _env_files(root, [root])})[:20]
    return {"name": name or root.name, "members": members, "manifests": manifests}


# ---------------------------------------------------------------------------
# env bindings from deployment files
# ---------------------------------------------------------------------------

_DOTENV = re.compile(r"^\s*(?:-\s*)?(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$")
_YAML_KV = re.compile(r"^\s*(?:-\s*)?([A-Z][A-Z0-9_]*)\s*:\s*(.+?)\s*$")
_K8S_NAME = re.compile(r"^\s*-\s*name:\s*['\"]?([A-Z][A-Z0-9_]*)['\"]?\s*(?:#.*)?$")
_K8S_VALUE = re.compile(r"^\s*value:\s*(.+?)\s*$")
_COMPOSE_DEFAULT = re.compile(r"^\$\{[A-Za-z_]\w*:?-([^}]*)\}$")


def _clean_value(raw: str) -> str | None:
    v = re.sub(r"\s+#.*$", "", raw.strip())
    if v[:1] in ("'", '"') and v[-1:] == v[:1] and len(v) >= 2:
        v = v[1:-1]
    m = _COMPOSE_DEFAULT.match(v)
    if m:
        v = m.group(1)
    if not v or any(t in v for t in ("{{", "${", "$(", "<%")) or v[:1] in ("|", ">", "&", "*", "[", "{"):
        return None
    return v


def scan_env_text(text: str) -> list[tuple[str, str, int]]:
    """`(NAME, value, line)` for every environment-variable binding in a dotenv,
    docker-compose, helm values or Kubernetes manifest. Templated values (`{{ ... }}`,
    `${VAR}` with no default) are skipped: they bind nothing statically."""
    out: list[tuple[str, str, int]] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        m = _K8S_NAME.match(line)
        if m:
            for j in range(i + 1, min(i + 4, len(lines))):
                vm = _K8S_VALUE.match(lines[j])
                if vm:
                    v = _clean_value(vm.group(1))
                    if v:
                        out.append((m.group(1), v, j + 1))
                    break
            continue
        m = _DOTENV.match(line) or _YAML_KV.match(line)
        if m:
            v = _clean_value(m.group(2))
            if v:
                out.append((m.group(1), v, i + 1))
    return out


def _env_files(root: Path, roots: list[Path], limit: int = 400) -> list[Path]:
    found: dict[Path, None] = {}
    for base in roots:
        for dirpath, dirs, names in os.walk(base):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            depth = len(Path(dirpath).relative_to(base).parts)
            if depth > 5:
                dirs[:] = []
                continue
            in_deploy_dir = bool(_MANIFEST_DIR.search(Path(dirpath).name))
            for n in names:
                p = Path(dirpath) / n
                if _ENV_FILE_NAMES.match(n) or (in_deploy_dir and n.lower().endswith((".yaml", ".yml"))):
                    try:
                        if p.stat().st_size <= 1_000_000:
                            found.setdefault(p.resolve())
                    except OSError:
                        continue
            if len(found) >= limit:
                return list(found)
    return list(found)


def collect_env_bindings(ws: Workspace) -> tuple[dict[str, set[str]], dict[str, list[dict]]]:
    """Env var -> every value a deployment file gives it, plus where each came from."""
    env: dict[str, set[str]] = {}
    src: dict[str, list[dict]] = {}
    files = list(dict.fromkeys([*ws.manifests, *_env_files(ws.root, [ws.root, *[m.path for m in ws.members]])]))
    for f in files:
        try:
            text = f.read_text("utf-8", "replace")
        except OSError:
            continue
        try:
            rel = f.relative_to(ws.root).as_posix()
        except ValueError:
            rel = f.as_posix()
        for name, value, line in scan_env_text(text):
            env.setdefault(name, set()).add(value)
            if len(src.setdefault(name, [])) < 5:
                src[name].append({"file": rel, "line": line, "value": value})
    for name, values in ws.env.items():                       # manual bindings win and are labelled
        env.setdefault(name, set()).update(values)
        src.setdefault(name, []).insert(0, {"file": "<manifest env>", "line": 0, "value": values[0]})
    return env, src


# ---------------------------------------------------------------------------
# analysis + linking
# ---------------------------------------------------------------------------

Progress = Callable[[str, str], None]


def _facts_from_model(m: Member, model: dict | None, *, analyzed: bool) -> ServiceFacts:
    langs = {}
    if model:
        langs = {l["language"]: l["files"] for l in model.get("languages", [])
                 if l.get("language") not in (None, "(unknown)") and l.get("files")}
    endpoints = (model or {}).get("endpoints", [])
    if analyzed:
        endpoints, spec_info = merge_spec_endpoints(endpoints, m.path)      # a shipped OpenAPI contract
        if spec_info["specs"] or spec_info["skipped"]:
            m_info = {"openapi_specs": spec_info["specs"], "openapi_endpoints_added": spec_info["added"],
                      "openapi_yaml_skipped": spec_info["skipped"]}
            (model or {}).setdefault("_openapi", m_info)
    return ServiceFacts(
        name=m.name, aliases=tuple(m.aliases), tier=m.tier, analyzed=analyzed, base_path=m.base_path,
        endpoints=endpoints, imports=(model or {}).get("imports", []),
        http_calls=(model or {}).get("http_calls", []), mounts=(model or {}).get("mounts", []),
        languages=langs)


def analyze_workspace(ws: Workspace, out_dir: Path, *, tiers: tuple[str, ...] | None = (DEFAULT_TIER,),
                      security: bool = False, use_cache: bool = True, jobs: int = 1,
                      progress: Progress = lambda *_: None) -> dict[str, Any]:
    """Analyse every selected member, bind env vars from deployment files, link.
    `tiers=None` analyses every member."""
    from .core import analyze_repo

    started = time.time()
    out_dir.mkdir(parents=True, exist_ok=True)
    facts: list[ServiceFacts] = []
    timing: dict[str, dict[str, Any]] = {}
    findings: dict[str, list[dict]] = {}
    for m in ws.members:
        selected = tiers is None or m.tier in tiers
        if not selected:
            facts.append(_facts_from_model(m, None, analyzed=False))
            timing[m.name] = {"analyzed": False, "tier": m.tier}
            continue
        progress("analyze", m.name)
        t0 = time.time()
        model = analyze_repo(m.path, out_dir / "cache" / m.name, security=security,
                             use_cache=use_cache, jobs=jobs)
        facts.append(_facts_from_model(m, model, analyzed=True))
        timing[m.name] = {
            "analyzed": True, "tier": m.tier, "seconds": round(time.time() - t0, 2),
            "files": model["statistics"]["files"], "loc": model["statistics"]["loc"],
            "endpoints": len(model["endpoints"]), "http_calls": len(model["http_calls"]),
            **model.get("_openapi", {})}
        if security and model.get("security"):
            findings[m.name] = [f for f in model["security"].get("findings", [])
                                if f.get("status") == "reported"]
    env, env_src = collect_env_bindings(ws)
    progress("link", f"{len(facts)} members, {sum(len(f.http_calls) for f in facts)} http calls")
    result = link(facts, env, tuple(ws.domains))
    model_out: dict[str, Any] = {
        "workspace": {"name": ws.name, "root": str(ws.root), "tiers_analyzed": list(tiers) if tiers else "all",
                      "members": [{"name": m.name, "path": str(m.path), "tier": m.tier, "role": m.role,
                                   "aliases": m.aliases} for m in ws.members]},
        "stats": {**result.stats(), "duration_sec": round(time.time() - started, 2)},
        "members": timing,
        "services": result.services,
        "edges": result.edges,
        "links": [asdict(x) for x in result.links],
        "intra": [asdict(x) for x in result.intra],
        "unlinked": [asdict(x) for x in result.unlinked],
        "unreached": result.unreached,
        "env_bindings": {k: sorted(v)[:5] for k, v in sorted(env.items())
                         if any(t in k for t in ("ADDRESS", "URL", "HOST", "ENDPOINT", "BASE_PATH", "PORT"))},
    }
    if security:
        model_out["reachability"] = reachable_findings(result, findings)
    return model_out


def reachable_findings(result: LinkResult, findings: dict[str, list[dict]]) -> list[dict]:
    """Findings in one repo that another repo can reach: a vulnerability on an endpoint
    is a vulnerability for everything that calls it. Joins each finding that is attached
    to an endpoint (`Finding.endpoint` = "METHOD /path") with the links that land there."""
    by_ep: dict[tuple[str, str, str], list] = {}
    for lk in result.links:
        if lk.effective_path:
            by_ep.setdefault((lk.callee, (lk.endpoint_method or "").upper(), lk.effective_path), []).append(lk)
    out: list[dict] = []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for svc, fs in findings.items():
        for f in fs:
            ep = f.get("endpoint") or ""
            m = re.match(r"^([A-Z]+)\s+(\S+)$", ep)
            if not m:
                continue
            from .httpcalls import normalize_path
            key = (svc, m.group(1), normalize_path(m.group(2)) or "/")
            callers = by_ep.get(key) or by_ep.get((svc, "ALL", key[2])) or []
            if not callers:
                continue
            out.append({
                "service": svc, "rule_id": f["rule_id"], "severity": f["severity"], "file": f["file"],
                "line": f["line"], "endpoint": ep, "title": f.get("title", ""),
                "reachable_from": sorted({f"{c.caller}:{c.caller_file}:{c.caller_line}" for c in callers})})
    return sorted(out, key=lambda r: (order.get(r["severity"], 9), r["service"], r["line"]))
