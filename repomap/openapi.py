"""OpenAPI / Swagger documents as endpoint facts.

A service whose framework the extractors do not read (ASP.NET minimal APIs behind codegen, a Rails or
Laravel app, a vendor product) very often ships its contract. A member's `openapi.json` / `swagger.yaml`
is a better description of its public surface than anything inferred from source, so the workspace
reads them and adds their operations as endpoints, *beside* whatever the extractors found:
an operation the source already yields (same method and templated path) is not added twice.

JSON always; YAML when PyYAML is installed (otherwise YAML specs are skipped and counted).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from .httpcalls import normalize_path

_SPEC_NAME = re.compile(r"(?i)^(?:openapi|swagger)(?:[._-][\w.-]*)?\.(json|ya?ml)$")
_SKIP = {".git", "node_modules", "dist", "build", "target", "venv", ".venv", "__pycache__", "vendor"}
_METHODS = ("get", "put", "post", "delete", "patch", "options", "head")


def find_specs(root: Path, *, depth: int = 4, limit: int = 8) -> list[Path]:
    out: list[Path] = []
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP]
        if len(Path(dirpath).relative_to(root).parts) > depth:
            dirs[:] = []
            continue
        for n in sorted(names):
            if _SPEC_NAME.match(n):
                out.append(Path(dirpath) / n)
        if len(out) >= limit:
            break
    return out[:limit]


def _load(path: Path):
    text = path.read_text("utf-8", "replace")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    import yaml                                   # type: ignore  (optional dependency)
    return yaml.safe_load(text)


def _base_path(doc: dict) -> str:
    if isinstance(doc.get("basePath"), str):                       # Swagger 2
        return doc["basePath"]
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url", ""))
        path = urlparse(re.sub(r"\{[^}]*\}", "x", url)).path if "://" in url else url
        return path if path.startswith("/") else ""
    return ""


def spec_endpoints(path: Path, root: Path) -> list[dict]:
    """Endpoint facts for every operation in one spec file ([] when unreadable or not a spec)."""
    try:
        doc = _load(path)
    except Exception:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict) \
            or not ("openapi" in doc or "swagger" in doc):
        return []
    base = _base_path(doc).rstrip("/")
    rel = path.relative_to(root).as_posix()
    out = []
    for p, item in doc["paths"].items():
        if not isinstance(item, dict) or not isinstance(p, str):
            continue
        for method in _METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                out.append({"method": method.upper(), "path": (base + "/" + p.lstrip("/")) or "/",
                            "framework": "openapi", "handler": str(op.get("operationId") or ""),
                            "file": rel, "line": 0, "language": "openapi"})
    return out


def merge_spec_endpoints(existing: list[dict], root: Path) -> tuple[list[dict], dict]:
    """`existing` + the operations of every spec under `root` that the source did not already give.
    Returns (endpoints, info) where info counts specs read, skipped (YAML without PyYAML) and added."""
    info = {"specs": 0, "skipped": 0, "added": 0}
    known = {((e.get("method") or "ALL").upper(), normalize_path(e.get("path", "")) or "/") for e in existing}
    merged = list(existing)
    for spec in find_specs(root):
        if spec.suffix.lower() != ".json":
            try:
                import yaml  # noqa: F401
            except ImportError:
                info["skipped"] += 1
                continue
        eps = spec_endpoints(spec, root)
        if not eps:
            continue
        info["specs"] += 1
        for e in eps:
            key = (e["method"], normalize_path(e["path"]) or "/")
            if key in known:
                continue
            known.add(key)
            merged.append(e)
            info["added"] += 1
    return merged, info
