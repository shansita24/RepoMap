"""Cross-repository linking: match each service's outbound `HttpCall`s to the
`Endpoint`s of the services they call.

Runs *above* per-repo analysis. Each member of a workspace is analysed on its
own (and cached on its own), then this module reads their models — so 47
repositories are 47 independent analyses plus one cheap join, and a change in one
repo re-analyses only that repo.

Linking is two questions asked in order, each with its own evidence:

1. **Which service is called?** The target is almost never a literal URL. It is
   an environment variable that a deployment manifest binds to a service. So
   evidence is layered and scored: a literal host, an env var bound by a
   manifest, an env var whose *name* spells the service, and — last resort,
   never for same-origin calls — a host variable or client class name.
2. **Which endpoint on that service?** Method + templated path, after composing
   the server's mount prefixes (Express `app.use('/user', router)`) and the
   client's base path (`MEMBERSHIP_SERVICE_BASE_PATH`).

Nothing is guessed silently: every link carries its evidence, an ambiguous match
is flagged rather than picked, and a call that cannot be linked is reported with
the reason (a dynamic URL, a service in an unanalysed tier, a service whose
endpoints the extractors could not read) instead of disappearing.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from .httpcalls import normalize_path
from .model import CHANNELS
from .servicenames import core_tokens, host_labels, is_public_host, split_words

REASONS = (
    "channel-not-modeled", "dynamic-target", "same-origin", "target-unresolved",
    "target-not-analyzed", "target-has-no-endpoints", "no-matching-endpoint",
    "method-mismatch", "ambiguous-target", "external-service",
)


# ---------------------------------------------------------------------------
# inputs / outputs
# ---------------------------------------------------------------------------

@dataclass(eq=False)          # identity-hashed: services are keys in the index
class ServiceFacts:
    """What the linker needs to know about one workspace member."""
    name: str
    aliases: tuple[str, ...] = ()
    tier: str = "prod"
    analyzed: bool = True
    base_path: str | None = None            # a prefix this service is mounted under
    endpoints: list[dict] = field(default_factory=list)
    imports: list[dict] = field(default_factory=list)
    http_calls: list[dict] = field(default_factory=list)
    mounts: list[dict] = field(default_factory=list)       # route-composition facts (mounts.py)
    languages: dict[str, int] = field(default_factory=dict)


@dataclass
class HttpLink:
    caller: str
    caller_file: str
    caller_line: int
    caller_symbol: str | None
    callee: str
    callee_file: str | None
    callee_line: int | None
    callee_handler: str | None
    method: str | None                      # the request's method
    call_path: str | None
    endpoint_method: str | None
    endpoint_path: str | None               # as declared (router-relative if it is)
    effective_path: str | None              # after mount-prefix composition
    match: str                              # exact | mounted | suffix | service-only
    target_how: str                         # host-literal | manifest-env | env-convention | lexical
    confidence: float
    ambiguous: bool = False
    evidence: list[str] = field(default_factory=list)
    channel: str = "http"                   # http | graphql | websocket | supabase-realtime


@dataclass
class Unlinked:
    caller: str
    file: str
    line: int
    method: str | None
    path: str | None
    reason: str
    detail: str = ""
    channel: str = "http"


@dataclass
class LinkResult:
    services: list[dict]
    links: list[HttpLink]
    intra: list[HttpLink]
    unlinked: list[Unlinked]
    edges: list[dict]
    unreached: dict[str, list[dict]]        # per service: endpoints nobody in the workspace calls

    def stats(self) -> dict:
        reasons: dict[str, int] = defaultdict(int)
        for u in self.unlinked:
            reasons[u.reason] += 1
        return {
            "services": len(self.services),
            "analyzed": sum(1 for s in self.services if s["analyzed"]),
            "http_calls": len(self.links) + len(self.intra) + len(self.unlinked),
            "linked": len(self.links),
            "intra_repo": len(self.intra),
            "unlinked": len(self.unlinked),
            "unlinked_by_reason": dict(sorted(reasons.items(), key=lambda kv: -kv[1])),
            "service_edges": len(self.edges),
            "linked_by_channel": dict(sorted(Counter(l.channel for l in self.links).items())),
        }


# ---------------------------------------------------------------------------
# service resolution
# ---------------------------------------------------------------------------

class ServiceIndex:
    def __init__(self, services: list[ServiceFacts], internal_domains: tuple[str, ...] = ()):
        self.services = services
        self.internal_domains = tuple(d.lower().lstrip(".") for d in internal_domains)
        self.by_key: dict[str, list[ServiceFacts]] = defaultdict(list)
        self.by_alias: dict[str, list[ServiceFacts]] = defaultdict(list)
        for s in services:
            self.by_key[s.name.lower()].append(s)
            for a in s.aliases:
                self.by_key[a.lower()].append(s)
                self.by_alias[a.lower()].append(s)
        # repos named `<org>-<service>` (shopflow-users, shopflow-gateway): the shared word is
        # a namespace, and a deployment calls the service `users`
        self.implicit: dict[str, str] = {}
        firsts: dict[str, int] = defaultdict(int)
        for s in services:
            toks = split_words(s.name)
            if len(toks) > 1:
                firsts[toks[0]] += 1
        shared = {w for w, n in firsts.items() if n >= 3 and n * 2 >= len(services)}
        for s in services:
            toks = split_words(s.name)
            if len(toks) > 1 and toks[0] in shared:
                short = "-".join(toks[1:])
                self.implicit[s.name] = short
                self.by_key[short].append(s)
        self.core: dict[str, tuple[tuple[str, ...], ...]] = {}
        for s in services:
            names = [s.name, *s.aliases, *([self.implicit[s.name]] if s.name in self.implicit else [])]
            self.core[s.name] = tuple(dict.fromkeys(t for t in (core_tokens(n) for n in names) if t))

    def match_host(self, host: str) -> list[ServiceFacts]:
        """A host / DNS name -> the service it names: exact, then `<release>-<name>`
        (a Deployment named `unguard-user-auth-service`), then by core tokens. A *public*
        name (`api.stripe.com`) matches only a full-host alias or a first-label alias the
        user chose: its first label belongs to whoever owns the domain."""
        full, first = host_labels(host)
        if is_public_host(full, self.internal_domains):
            for k, table in ((full, self.by_key), (first, self.by_alias)):
                if k in table:
                    return list(dict.fromkeys(table[k]))
            return []
        for k in (full, first):
            if k in self.by_key:
                return list(dict.fromkeys(self.by_key[k]))
        best: list[ServiceFacts] = []
        best_len = 0
        for key, svcs in self.by_key.items():
            if len(key) < 3:
                continue
            if first.endswith("-" + key) or first.endswith("_" + key):
                if len(key) > best_len:                 # the longest matching suffix wins
                    best, best_len = list(svcs), len(key)
        if best:
            return best
        toks = core_tokens(first)
        if toks:
            return [s for s in self.services if toks in self.core[s.name]]
        return []

    def match_core(self, toks: tuple[str, ...], *, subset: bool = False) -> list[ServiceFacts]:
        if not toks:
            return []
        exact = [s for s in self.services if toks in self.core[s.name]]
        if exact or not subset:
            return exact
        # the name carries extra words (`user-auth-service-v2`): every service token present
        best: list[tuple[int, ServiceFacts]] = []
        for s in self.services:
            fits = [c for c in self.core[s.name] if set(c) <= set(toks)]
            if fits:
                best.append((max(len(c) for c in fits), s))
        if not best:
            return []
        top = max(n for n, _ in best)
        return [s for n, s in best if n == top]


@dataclass
class Target:
    service: ServiceFacts | None
    how: str = ""
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    ambiguous: list[ServiceFacts] = field(default_factory=list)


_HOSTVAR = re.compile(r"(?i)(host|url|uri|address|endpoint|base|svc|server)")
_CLIENT_CLASS = re.compile(r"(?i)(client|gateway|sdk|api|proxy|connector|adapter|integration)")


def resolve_target(call: dict, caller: ServiceFacts, idx: ServiceIndex,
                   env: dict[str, set[str]]) -> Target:
    """Name the service an `HttpCall` addresses, from the strongest evidence available."""
    cands: dict[str, tuple[ServiceFacts, str, float, list[str]]] = {}
    agree: dict[str, int] = defaultdict(int)

    def offer(svc: ServiceFacts, how: str, conf: float, ev: str) -> None:
        agree[svc.name] += 1
        cur = cands.get(svc.name)
        if cur is None or conf > cur[2]:
            cands[svc.name] = (svc, how, conf, [ev] + (cur[3] if cur else []))
        else:
            cur[3].append(ev)

    if call.get("host_literal"):
        for s in idx.match_host(call["host_literal"]):
            offer(s, "host-literal", 0.92, f"literal host `{call['host_literal']}`")
    for e in call.get("host_envs", []):
        for v in sorted(env.get(e, ())):
            for s in idx.match_host(v):
                offer(s, "manifest-env", 0.95, f"{e}={v} (deployment manifest)")
    for e in call.get("host_envs", []):
        toks = core_tokens(e)
        for s in idx.match_core(toks):
            offer(s, "env-convention", 0.8, f"{e} names `{s.name}`")
        if not idx.match_core(toks):
            for s in idx.match_core(toks, subset=True):
                offer(s, "env-convention", 0.6, f"{e} partially names `{s.name}`")
    if not cands:
        # last resort, and only when the URL itself has a host hole (a variable that is
        # *named* for a service) — a bare relative path is same-origin, never a guess
        hostvars = [h for h in call.get("hints", []) if _HOSTVAR.search(h)]
        if hostvars:
            names = list(hostvars) + [h for h in call.get("hints", []) if _CLIENT_CLASS.search(h)]
            for h in names:
                for s in idx.services:
                    if s.name != caller.name and any(set(c) <= set(split_words(h)) for c in idx.core[s.name]):
                        offer(s, "lexical", 0.5, f"`{h}` names `{s.name}`")
    if not cands:
        return Target(None)
    ranked = sorted(cands.values(), key=lambda c: (-c[2], -agree[c[0].name]))
    top = ranked[0]
    ties = [c[0] for c in ranked if abs(c[2] - top[2]) < 0.05 and c[0] is not top[0]]
    conf = min(0.98, top[2] + 0.03 * (agree[top[0].name] - 1))
    return Target(top[0], top[1], round(conf, 2), top[3], ties)


# ---------------------------------------------------------------------------
# endpoints: compose server-side mount prefixes
# ---------------------------------------------------------------------------

@dataclass
class EffEndpoint:
    method: str
    raw_path: str
    paths: list[tuple[str, str]]            # [(normalised path, 'mounted'|'raw'|'base')]
    file: str
    line: int
    handler: str
    framework: str


def _join(prefix: str, path: str) -> str:
    return normalize_path((prefix or "").rstrip("/") + "/" + (path or "").lstrip("/")) or "/"


_DJANGO_GROUP = re.compile(r"\(\?P?<[^>]+>[^)]*\)")


def _django_path(p: str) -> str:
    """`^legacy/(?P<id>[0-9]+)/$` / `quotas/<int:pk>/` -> `/legacy/{}` / `/quotas/{}`."""
    p = _DJANGO_GROUP.sub("{}", (p or "").strip().lstrip("^").rstrip("$"))
    return normalize_path("/" + p.lstrip("/")) or "/"


def compose_endpoints(svc: ServiceFacts) -> list[EffEndpoint]:
    """Endpoint paths a *client* would actually use.

    The extractors record router-relative paths. An Express service records `ALL /user` (the
    mount) and `POST /username` (the route) as two facts; the request is `POST /user/username`.
    Python services carry the same information as `mounts` facts (a router's own prefix and
    `include_router` / `register_blueprint` / Django `include`). Both are folded here."""
    imports: dict[str, dict[str, str]] = defaultdict(dict)
    by_module: dict[str, dict[str, str]] = defaultdict(dict)
    for imp in svc.imports:
        if imp.get("resolved_file"):
            for n in imp.get("names", []):
                imports[imp["file"]][n] = imp["resolved_file"]
            by_module[imp["file"]][imp.get("module", "")] = imp["resolved_file"]
    mounts: list[tuple[str, str, str]] = []                 # (mounting file, prefix, router file)
    mount_ids: set[int] = set()
    own: dict[tuple[str, int], str] = {}
    endpoints = list(svc.endpoints)
    for m in svc.mounts:
        if m.get("kind") == "own":
            own[(m["file"], m["line"])] = m["prefix"]
        elif m.get("kind") == "include" and m.get("target_file"):
            mounts.append((m["file"], normalize_path(m["prefix"]) or "/", m["target_file"]))
        elif m.get("kind") == "route":
            for method in (m.get("methods") or ["ALL"]):
                for suffix in (("", "/{}") if m.get("detail") else ("",)):
                    endpoints.append({"method": method, "path": (m["prefix"] or "") + suffix, "file": m["file"],
                                      "line": m["line"], "handler": m.get("target") or "?",
                                      "framework": m.get("framework") or "route", "_synthetic": True})
    for i, e in enumerate(endpoints):
        if e.get("framework") == "express" and e.get("method") == "ALL":
            h = (e.get("handler") or "").strip()
            target = imports[e["file"]].get(h) if re.fullmatch(r"[A-Za-z_$][\w$]*", h) else None
            inline = re.fullmatch(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", h)       # app.use('/x', require('./x'))
            if inline:
                target = by_module[e["file"]].get(inline.group(1))
            if target:
                mounts.append((e["file"], normalize_path(e["path"]) or "/", target))
                mount_ids.add(i)
        elif e.get("framework") == "django" and (e.get("handler") or "").startswith("include("):
            mount_ids.add(i)                                  # the mount itself is in `svc.mounts`
    file_prefix: dict[str, set[str]] = defaultdict(set)
    for _ in range(6):                                       # mounts of mounts, bounded
        changed = False
        for src, prefix, router in mounts:
            for p in (file_prefix.get(src) or {""}):
                full = _join(p, prefix) if (p or prefix not in ("", "/")) else ""
                full = "" if full == "/" else full
                if full not in file_prefix[router]:
                    file_prefix[router].add(full)
                    changed = True
        if not changed:
            break
    base = normalize_path(svc.base_path) if svc.base_path else ""
    out: list[EffEndpoint] = []
    for i, e in enumerate(endpoints):
        if i in mount_ids:
            continue
        decl = _django_path(e.get("path", "")) if e.get("framework") in ("django", "drf")             else (normalize_path(e.get("path", "")) or "/")
        raw = _join(own[(e["file"], e.get("line", 0))], decl) if (e["file"], e.get("line", 0)) in own else decl
        method = (e.get("method") or "ALL").upper()
        method = "ALL" if method == "*" else method
        paths: list[tuple[str, str]] = []
        for p in sorted(file_prefix.get(e["file"], ())):
            if p:
                paths.append((_join(p, raw), "mounted"))
        paths.append((raw, "raw"))
        if base:
            paths.append((_join(base, raw), "base"))
        seen: set[str] = set()
        paths = [(p, k) for p, k in paths if not (p in seen or seen.add(p))]
        out.append(EffEndpoint(method, decl, paths, e["file"], e.get("line", 0), e.get("handler", ""),
                               e.get("framework", "")))
    return out


# ---------------------------------------------------------------------------
# path matching
# ---------------------------------------------------------------------------

def _segs(p: str) -> list[str]:
    return [s.lower() for s in (p or "").split("/") if s]


def path_match(call_path: str, ep_path: str) -> tuple[float, str] | None:
    """Segment-wise comparison with `{}` as a wildcard on either side. Returns
    (score, kind) or None. `{**}` on the endpoint swallows the rest."""
    c, e = _segs(call_path), _segs(ep_path)

    def seg_ok(a: str, b: str) -> bool:
        return a == b or b == "{}" or (a == "{}" and b == "{}")

    if "{**}" in e:
        k = e.index("{**}")
        if len(c) > k and all(seg_ok(a, b) for a, b in zip(c[:k], e[:k])):
            return 0.7, "catch-all"
        return None
    if len(c) == len(e):
        return (1.0, "exact") if all(seg_ok(a, b) for a, b in zip(c, e)) else None
    # a partial overlap is only evidence when it contains a literal segment: `/{}` is a suffix
    # of every path ever written
    lit = lambda segs: any(x != "{}" for x in segs)                    # noqa: E731
    if len(c) > len(e) and lit(e) and all(seg_ok(a, b) for a, b in zip(c[-len(e):], e)):
        return 0.75, "suffix"            # the client path carries a prefix the server did not declare
    if len(e) > len(c) and lit(c) and lit(e[-len(c):]) and all(seg_ok(a, b) for a, b in zip(c, e[-len(c):])):
        return 0.6, "suffix"             # the server declared a prefix the client did not state
    return None


def _call_variants(call: dict, env: dict[str, set[str]]) -> list[tuple[str, str]]:
    rel = call.get("path")
    if not rel:
        return []
    out: list[tuple[str, str]] = []
    bases = []
    for e in call.get("base_path_envs", []):
        for v in sorted(env.get(e, ())):
            if v.startswith("/") or re.fullmatch(r"[\w./-]+", v):
                bases.append(normalize_path(v))
    for b in bases:
        out.append((_join(b, rel), "base+path"))
    out.append((rel, "path"))
    seen: set[str] = set()
    return [(p, k) for p, k in out if not (p in seen or seen.add(p))]


_CHANNEL_METHODS = {"websocket": ("WEBSOCKET", "WS", "ALL", "ANY", "GET", "*", ""),
                    "graphql": ("POST", "GET", "ALL", "ANY", "*", "")}


def _method_ok(call_m: str | None, ep_m: str, channel: str = "http") -> bool:
    if channel in _CHANNEL_METHODS:
        return ep_m in _CHANNEL_METHODS[channel]
    return not call_m or ep_m in ("ALL", "ANY", "*", "") or call_m.upper() == ep_m.upper()


def match_endpoint(call: dict, eps: list[EffEndpoint], env: dict[str, set[str]]
                   ) -> tuple[list[tuple[EffEndpoint, float, str, str]], bool]:
    """Best endpoint(s) for a call. Returns ([(endpoint, score, kind, effective_path)], method_conflict)."""
    variants = _call_variants(call, env)
    hits: list[tuple[EffEndpoint, float, str, str]] = []
    method_conflict = False
    for e in eps:
        best: tuple[float, str, str] | None = None
        has_mounted = any(k == "mounted" for _, k in e.paths)
        for cp, ckind in variants:
            for ep, ekind in e.paths:
                m = path_match(cp, ep)
                if not m:
                    continue
                score, kind = m
                if ekind == "raw" and has_mounted and (
                        kind == "suffix" or not any(x not in ("", "{}") for x in ep.split("/"))):
                    continue          # the router-relative path of a mounted route is not its address
                if kind == "exact":
                    # a base path that resolved and matched is the strongest evidence; a
                    # prefix-composed server path beats the bare router-relative one
                    score = {("base+path", "mounted"): 1.0, ("base+path", "raw"): 0.97,
                             ("base+path", "base"): 1.0, ("path", "mounted"): 0.95,
                             ("path", "base"): 0.95, ("path", "raw"): 0.9}.get((ckind, ekind), 0.9)
                    kind = "mounted" if ekind == "mounted" else "exact"
                if best is None or score > best[0]:
                    best = (score, kind, ep)
        if best is None:
            continue
        if not _method_ok(call.get("method"), e.method, call.get("channel", "http")):
            method_conflict = True
            continue
        hits.append((e, best[0], best[1], best[2]))
    if not hits:
        return [], method_conflict
    top = max(h[1] for h in hits)
    return [h for h in hits if h[1] >= top - 1e-9], method_conflict


# ---------------------------------------------------------------------------
# the join
# ---------------------------------------------------------------------------

def link(services: list[ServiceFacts], env: dict[str, set[str]] | None = None,
         internal_domains: tuple[str, ...] = ()) -> LinkResult:
    env = env or {}
    idx = ServiceIndex(services, internal_domains)
    eff = {s.name: compose_endpoints(s) for s in services if s.analyzed}
    links: list[HttpLink] = []
    intra: list[HttpLink] = []
    unlinked: list[Unlinked] = []
    called: dict[str, set[tuple[str, str, int]]] = defaultdict(set)

    for caller in services:
        if not caller.analyzed:
            continue
        for call in caller.http_calls:
            def drop(reason: str, detail: str = "") -> None:
                unlinked.append(Unlinked(caller.name, call["file"], call["line"], call.get("method"),
                                         call.get("path"), reason, detail, call.get("channel", "http")))

            channel = call.get("channel", "http")
            if channel not in CHANNELS:
                drop("channel-not-modeled", channel)
                continue
            if call.get("dynamic"):
                drop("dynamic-target", "the URL is supplied by the caller at runtime")
                continue
            tgt = resolve_target(call, caller, idx, env)
            if tgt.service is None:
                if call.get("local"):
                    tgt = Target(caller, "localhost", 0.6, ["localhost: the service itself or a sidecar"])
                elif channel == "supabase-realtime" and not (call.get("host_envs") or call.get("host_literal")):
                    drop("external-service", "a managed Supabase project (no project URL visible)")
                    continue
                elif not (call.get("host_envs") or call.get("host_literal")):
                    # relative URL, no host anywhere: the browser (or the process) talks to its own origin
                    tgt = Target(caller, "same-origin", 0.5, ["relative URL with no host evidence"])
                else:
                    detail = ", ".join(call.get("host_envs") or [call.get("host_literal") or ""])
                    if channel == "supabase-realtime":
                        drop("external-service", f"{detail}: a managed service outside the workspace")
                    else:
                        drop("target-unresolved", f"no workspace member matches {detail}")
                    continue
            svc = tgt.service
            if tgt.ambiguous and tgt.how != "same-origin":
                drop("ambiguous-target", ", ".join(s.name for s in [svc, *tgt.ambiguous]))
                continue
            if not svc.analyzed:
                drop("target-not-analyzed", f"{svc.name} (tier: {svc.tier})")
                continue
            based = any(env.get(b) for b in call.get("base_path_envs", []))     # `/{}` under `/svc` is `/svc/{}`
            if call.get("path") and not based and call["path"] != "/"                     and not any(x not in ("", "{}") for x in call["path"].split("/")):
                drop("dynamic-target", f"the whole path is supplied at runtime ({call['path']})")
                continue
            if not call.get("path"):
                if tgt.how == "same-origin":
                    drop("same-origin", "no path to match")
                    continue
                links.append(_service_link(caller, call, svc, tgt, channel))
                continue
            eps = eff.get(svc.name, [])
            if not eps:
                if tgt.how == "same-origin":
                    drop("same-origin", "no extracted endpoints in this repository")
                elif channel != "http":
                    links.append(_service_link(caller, call, svc, tgt, channel))      # a socket / GraphQL
                else:                                                                 # endpoint we cannot read
                    drop("target-has-no-endpoints",
                         f"{svc.name} exposes no endpoints the extractors could read "
                         f"(languages: {', '.join(sorted(svc.languages)) or 'unknown'})")
                continue
            hits, method_conflict = match_endpoint(call, eps, env)
            if not hits:
                if tgt.how == "same-origin":
                    drop("same-origin", "no matching endpoint in this repository")
                elif channel != "http":
                    links.append(_service_link(caller, call, svc, tgt, channel))      # the service, not a route
                else:
                    drop("method-mismatch" if method_conflict else "no-matching-endpoint",
                         f"{(call.get('method') or '?')} {call.get('path')} on {svc.name}")
                continue
            ambiguous = len(hits) > 1
            for e, score, kind, eff_path in hits:
                conf = tgt.confidence * (0.6 + 0.4 * score) * (0.85 + 0.15 * call.get("confidence", 0.7))
                if ambiguous:
                    conf *= 0.8
                lk = HttpLink(
                    caller=caller.name, caller_file=call["file"], caller_line=call["line"],
                    caller_symbol=call.get("symbol"), callee=svc.name, callee_file=e.file,
                    callee_line=e.line, callee_handler=e.handler, method=call.get("method"),
                    call_path=call.get("path"), endpoint_method=e.method, endpoint_path=e.raw_path,
                    effective_path=eff_path, match=kind, target_how=tgt.how,
                    confidence=round(conf, 2), ambiguous=ambiguous, channel=channel,
                    evidence=[*tgt.evidence, *call.get("evidence", []),
                              f"{call.get('method') or '?'} {call.get('path')} ~ {e.method} {eff_path} ({kind})"])
                if svc.name == caller.name:
                    intra.append(lk)
                else:
                    links.append(lk)
                    called[svc.name].add((e.method, e.raw_path, e.line))
    unreached: dict[str, list[dict]] = {}
    for s in services:
        if not s.analyzed:
            continue
        unreached[s.name] = [
            {"method": e.method, "path": e.paths[0][0], "file": e.file, "line": e.line, "handler": e.handler}
            for e in eff.get(s.name, []) if (e.method, e.raw_path, e.line) not in called.get(s.name, set())]
    return LinkResult(
        services=[{"name": s.name, "tier": s.tier, "analyzed": s.analyzed,
                   "aliases": list(s.aliases), "endpoints": len(eff.get(s.name, [])),
                   "http_calls": len(s.http_calls), "languages": s.languages} for s in services],
        links=links, intra=intra, unlinked=unlinked, edges=_edges(links), unreached=unreached)


def _service_link(caller: ServiceFacts, call: dict, svc: ServiceFacts, tgt: Target,
                  channel: str = "http") -> HttpLink:
    return HttpLink(
        caller=caller.name, caller_file=call["file"], caller_line=call["line"],
        caller_symbol=call.get("symbol"), callee=svc.name, callee_file=None, callee_line=None,
        callee_handler=None, method=call.get("method"), call_path=None, endpoint_method=None,
        endpoint_path=None, effective_path=None, match="service-only", target_how=tgt.how,
        confidence=round(tgt.confidence * 0.7, 2), channel=channel,
        evidence=[*tgt.evidence, *call.get("evidence", [])])


def _edges(links: Iterable[HttpLink]) -> list[dict]:
    agg: dict[tuple[str, str], dict] = {}
    for lk in links:
        e = agg.setdefault((lk.caller, lk.callee), {
            "caller": lk.caller, "callee": lk.callee, "links": 0, "endpoints": set(),
            "how": set(), "channels": set(), "min_confidence": 1.0, "max_confidence": 0.0})
        e["links"] += 1
        if lk.endpoint_path:
            e["endpoints"].add(f"{lk.endpoint_method} {lk.effective_path}")
        e["how"].add(lk.target_how)
        e["channels"].add(lk.channel)
        e["min_confidence"] = min(e["min_confidence"], lk.confidence)
        e["max_confidence"] = max(e["max_confidence"], lk.confidence)
    out = []
    for e in agg.values():
        e["endpoints"] = sorted(e["endpoints"])
        e["how"] = sorted(e["how"])
        e["channels"] = sorted(e["channels"])
        out.append(e)
    return sorted(out, key=lambda e: (e["caller"], e["callee"]))
