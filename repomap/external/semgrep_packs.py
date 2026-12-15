"""Semgrep rule packs: which ones a scan uses, where they come from, and what happens when the registry cannot be reached.

`semgrep-config` takes one of three values:

  registry (default)  public Semgrep registry packs chosen by the languages in the repository: p/default, p/secrets and p/security-audit
                      always, plus p/python, p/javascript, p/typescript, p/java and p/go for each of those languages it contains.
  local               the small pack bundled with RepoMap (external/rules/local.yml). No network at all.
  a path, or a list   rule files or directories as given. Registry ids in the list (p/flask, r/...) go through the same cache.

RepoMap downloads each registry pack itself (one HTTPS GET to semgrep.dev/c/<pack>; nothing about the repository is sent), keeps it in
`~/.repomap/semgrep-cache` and gives Semgrep the local file, always with `--metrics=off`. Semgrep itself never contacts the registry and never
sends telemetry. `--config auto` is not offered: Semgrep refuses it with metrics off, because it sends project metadata to choose the rules.

A cached pack younger than the maximum age (24 hours by default) is used as it is. An older one is refreshed. When the registry cannot be
reached, the cached copy is used whatever its age, and the run states how old it is. A pack with no cached copy is missing; when every registry
pack is missing, the bundled pack is used. Either way a smaller rule set is written into the run's notes, so it can never read as full coverage.

Settings (environment): REPOMAP_SEMGREP_CACHE (cache folder), REPOMAP_SEMGREP_MAX_AGE_HOURS, REPOMAP_SEMGREP_OFFLINE=1 (never download; use
the cache), REPOMAP_SEMGREP_REGISTRY (a registry mirror's base URL, ending in /c/).

Registry rules are under the Semgrep Rules License. They are cached for the user's own scans; never commit the cache or ship it with RepoMap.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

REGISTRY_URL = "https://semgrep.dev/c/"
BASE_PACKS = ("p/default", "p/secrets", "p/security-audit")
LANGUAGE_PACKS = {"python": "p/python", "javascript": "p/javascript", "typescript": "p/typescript", "java": "p/java", "go": "p/go"}
LOCAL_PACK = Path(__file__).parent / "rules" / "local.yml"
DEFAULT_MAX_AGE_HOURS = 24.0
MODES = ("registry", "local")

#: fetcher(url, timeout) -> response body; raises on any failure. Injectable so tests never reach the network.
Fetcher = Callable[[str, float], bytes]

_SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".repomap",
              "site-packages", "third_party", ".next", "target"}


def is_registry_id(item: str) -> bool:
    return bool(re.match(r"^(p|r)/[A-Za-z0-9._/-]+$", item or ""))


def cache_dir(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("REPOMAP_SEMGREP_CACHE") or (Path.home() / ".repomap" / "semgrep-cache")).expanduser()


def _offline(env) -> bool:
    return (env.get("REPOMAP_SEMGREP_OFFLINE") or "").strip().lower() in ("1", "true", "yes", "on")


def _max_age_seconds(env) -> float:
    try:
        return float(env.get("REPOMAP_SEMGREP_MAX_AGE_HOURS") or DEFAULT_MAX_AGE_HOURS) * 3600
    except ValueError:
        return DEFAULT_MAX_AGE_HOURS * 3600


def packs_for(languages: Iterable[str]) -> list[str]:
    langs = set(languages or ())
    return list(BASE_PACKS) + [p for lang, p in LANGUAGE_PACKS.items() if lang in langs]


def repo_languages(repo: Path, model: dict | None = None, *, limit: int = 50000) -> set[str]:
    """Languages present in the repository: from RepoMap's file index when one is at hand, otherwise from file names (bounded walk)."""
    if model and model.get("files"):
        return {f.get("language") for f in model["files"] if f.get("language")}
    from ..languages import detect_language
    out: set[str] = set()
    seen = 0
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in files:
            seen += 1
            lang = detect_language(name)
            if lang:
                out.add(lang)
            if seen >= limit:
                return out
    return out


def http_fetch(url: str, timeout: float) -> bytes:
    """One GET with no identifying data. Proxy settings come from the environment (HTTPS_PROXY), the CA bundle from SSL_CERT_FILE or
    REQUESTS_CA_BUNDLE when set."""
    cafile = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or None
    ctx = ssl.create_default_context(cafile=cafile if cafile and Path(cafile).is_file() else None)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "repomap-semgrep-cache"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:          # noqa: S310 - a fixed https URL
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        return resp.read()


def parse_pack(body: bytes) -> dict:
    """The registry answers `{"rules": [...]}` or `{"rule_config": <str or dict>}`. Anything without a non-empty rule list is an error,
    so an error page or an empty answer never replaces a good cached copy."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        try:
            import yaml                                       # a mirror may serve YAML
            doc = yaml.safe_load(body.decode("utf-8", "replace"))
        except Exception as e:                               # noqa: BLE001 - PyYAML missing or unparseable: either way not a pack
            raise ValueError(f"not a rule pack ({type(e).__name__})") from None
    if isinstance(doc, dict) and "rules" not in doc and "rule_config" in doc:
        rc = doc["rule_config"]
        doc = json.loads(rc) if isinstance(rc, str) else rc
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, list) or not rules or not all(isinstance(r, dict) and r.get("id") for r in rules):
        raise ValueError("not a rule pack (no rules)")
    return {"rules": rules}


def _slug(pack: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", pack).strip("_")


@dataclass
class PackStatus:
    pack: str
    source: str                  # registry (downloaded now) | cache (fresh) | stale-cache (registry unreachable) | missing | local | path
    path: str = ""
    rules: int = 0
    fetched_at: float | None = None
    age_hours: float | None = None
    error: str = ""

    @property
    def usable(self) -> bool:
        return self.source != "missing"

    def line(self) -> str:
        age = "" if self.age_hours is None else (f", cached {self.age_hours:.1f} h ago" if self.age_hours < 48 else f", cached {self.age_hours / 24:.1f} days ago")
        rules = f"{self.rules} rules" if self.rules else ""
        bits = ", ".join(b for b in (rules,) if b)
        return f"{self.pack}: {self.source}" + (f" ({bits}{age})" if bits or age else "") + (f" [{self.error}]" if self.error else "")


@dataclass
class Resolved:
    mode: str                                     # registry | local | custom
    configs: list[str] = field(default_factory=list)      # what Semgrep is given: local files and directories only
    packs: list[PackStatus] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reachable: bool | None = None                 # whether the registry answered in this run (None: not asked)
    cache: str = ""

    @property
    def names(self) -> list[str]:
        return [p.pack for p in self.packs if p.usable]

    def as_dict(self) -> dict:
        return {"mode": self.mode, "configs": self.configs, "packs": [asdict(p) for p in self.packs], "notes": self.notes,
                "registry_reachable": self.reachable, "cache": self.cache}


def _read_meta(path: Path) -> dict:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def load_pack(pack: str, *, cache: Path, fetcher: Fetcher, max_age: float, offline: bool, now: float, timeout: float,
              registry: str = REGISTRY_URL) -> tuple[PackStatus, bool | None]:
    """Return the pack's status and whether the registry answered (None when it was not asked)."""
    rules_file, meta_file = cache / f"{_slug(pack)}.json", cache / f"{_slug(pack)}.meta.json"
    meta = _read_meta(meta_file) if rules_file.is_file() else {}
    fetched = meta.get("fetched_at")
    age = (now - fetched) if isinstance(fetched, (int, float)) else None
    if meta and age is not None and age <= max_age:
        return PackStatus(pack, "cache", str(rules_file), int(meta.get("rules") or 0), fetched, round(age / 3600, 2)), None
    err, reachable = "", None
    if not offline:
        try:
            body = fetcher(registry + pack, timeout)
            reachable = True
            doc = parse_pack(body)
            cache.mkdir(parents=True, exist_ok=True)
            data = json.dumps(doc, separators=(",", ":")).encode("utf-8")
            _write_atomic(rules_file, data)
            _write_atomic(meta_file, json.dumps({"pack": pack, "url": registry + pack, "fetched_at": now, "rules": len(doc["rules"]),
                                                 "sha256": hashlib.sha256(data).hexdigest()}, indent=1).encode("utf-8"))
            return PackStatus(pack, "registry", str(rules_file), len(doc["rules"]), now, 0.0), True
        except ValueError as e:                                  # the registry answered with something that is not a pack
            err = str(e)[:160]
        except Exception as e:                                  # noqa: BLE001 - unreachable, refused, timed out, TLS: all mean "use the cache"
            reachable, err = False, f"{type(e).__name__}: {str(e)[:140]}"
    else:
        err = "offline (REPOMAP_SEMGREP_OFFLINE)"
    if meta:
        return PackStatus(pack, "stale-cache", str(rules_file), int(meta.get("rules") or 0), fetched,
                          round(age / 3600, 2) if age is not None else None, err), reachable
    return PackStatus(pack, "missing", error=err), reachable


def resolve(spec: Iterable[str] | str | None = None, *, languages: Iterable[str] = (), cache: Path | None = None, fetcher: Fetcher | None = None,
            env=None, now: float | None = None, timeout: float = 20.0) -> Resolved:
    """Turn a `semgrep-config` value into local rule files for Semgrep, downloading or reusing cached registry packs as needed."""
    env = os.environ if env is None else env
    items = [spec] if isinstance(spec, str) else list(spec or ())
    items = [s.strip() for i in items for s in str(i).split(",") if s.strip()]
    cache = Path(cache) if cache else cache_dir(env)
    fetcher = fetcher or http_fetch
    now = time.time() if now is None else now
    registry = (env.get("REPOMAP_SEMGREP_REGISTRY") or REGISTRY_URL)
    registry = registry if registry.endswith("/") else registry + "/"
    kw = dict(cache=cache, fetcher=fetcher, max_age=_max_age_seconds(env), offline=_offline(env), now=now, timeout=timeout, registry=registry)

    res_notes: list[str] = []
    if "auto" in items:                                       # needs metrics on: never sent, so the registry packs stand in
        items = [i for i in items if i != "auto"] or ["registry"]
        res_notes.append("Semgrep `--config auto` needs metrics on, which RepoMap never enables: used the registry packs for the "
                         "repository's languages instead")
    if items == ["local"]:
        return Resolved("local", [str(LOCAL_PACK)], [PackStatus("local", "local", str(LOCAL_PACK))], cache=str(cache))
    mode = "registry" if not items or items == ["registry"] else "custom"
    wanted = packs_for(languages) if mode == "registry" else items
    res = Resolved(mode, cache=str(cache), notes=res_notes)
    answered: list[bool] = []
    for item in wanted:
        if mode == "custom" and not is_registry_id(item):
            res.packs.append(PackStatus(item, "path", item))
            res.configs.append(item)
            continue
        st, reached = load_pack(item, **kw)
        if reached is not None:
            answered.append(reached)
        res.packs.append(st)
        if st.usable:
            res.configs.append(st.path)
    res.reachable = (any(answered) if answered else None)
    stale = [p for p in res.packs if p.source == "stale-cache"]
    missing = [p for p in res.packs if p.source == "missing"]
    if stale:
        res.notes.append("Semgrep packs not refreshed from the registry (" + (stale[0].error or "unreachable") + "): used cached " + ", ".join(
            f"{p.pack} ({p.age_hours / 24:.1f} days old)" if (p.age_hours or 0) >= 48 else f"{p.pack} ({p.age_hours or 0:.0f} h old)" for p in stale))
    if missing:
        res.notes.append("Semgrep pack(s) not available (registry unreachable and nothing cached): " + ", ".join(p.pack for p in missing)
                         + "; their rules did not run")
    if not res.configs:
        res.configs = [str(LOCAL_PACK)]
        res.packs.append(PackStatus("local", "local", str(LOCAL_PACK)))
        res.notes.append("Semgrep ran with RepoMap's small bundled pack only: no registry pack could be downloaded or found in the cache "
                         f"({cache}). Coverage is far below a normal run")
    return res
