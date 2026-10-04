"""How services are *named* across the places a cross-repo link has to read.

The same service shows up as a directory (`user-auth-service`), a Kubernetes
Deployment (`unguard-user-auth-service`), an environment variable
(`USER_AUTH_SERVICE_ADDRESS`), a class (`UserAuthServiceClient`) and a field
(`userAuthServiceHost`). None of those spell it identically, so every layer of
the linker reduces a name to the same thing — its *core tokens* — and compares
those. Kept in one place so the extractor (which collects hints) and the linker
(which matches them) can never drift apart.
"""
from __future__ import annotations

import re

#: words that say "this is a service reference" rather than which service —
#: dropped before comparing, so `USER_AUTH_SERVICE_ADDRESS` and `user-auth-service`
#: both reduce to ("user", "auth").
NOISE = frozenset({
    "service", "services", "svc", "client", "api", "host", "hostname", "address",
    "url", "uri", "base", "endpoint", "port", "server", "backend", "app", "the",
    "http", "https", "v1", "v2", "v3", "rest", "internal", "external", "microservice",
    "ms", "this", "self", "get", "set", "new", "instance",
})

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_BASE_PATH_ENV = re.compile(
    r"(?i)(base[_-]?path|path[_-]?prefix|api[_-]?prefix|root[_-]?path|context[_-]?path|"
    r"url[_-]?prefix|route[_-]?prefix|_path$|_prefix$|^api_?path$)")
_HOSTISH_NAME = re.compile(
    r"(?i)(url|uri|host|address|endpoint|origin|server|backend|base|domain|addr|svc|service)")
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal"})


def split_words(name: str) -> list[str]:
    """`RAGServiceClient` -> [rag, service, client]; `USER_AUTH_SERVICE_ADDRESS` ->
    [user, auth, service, address]; `unguard-user-auth-service` -> [unguard, user, ...]."""
    spaced = re.sub(r"[^A-Za-z0-9]+", " ", name or "")
    return [w.lower() for w in _WORD.findall(spaced)]


def core_tokens(name: str) -> tuple[str, ...]:
    """The words that identify *which* service, in order, noise removed."""
    return tuple(w for w in split_words(name) if w not in NOISE)


def looks_like_base_path_env(name: str) -> bool:
    return bool(_BASE_PATH_ENV.search(name or ""))


def looks_like_host_name(name: str) -> bool:
    """Is this env var / variable name plausibly a host or base URL (as opposed
    to, say, a port number or a path prefix)?"""
    n = name or ""
    return bool(_HOSTISH_NAME.search(n)) and not looks_like_base_path_env(n) \
        and not re.search(r"(?i)(^|[_-])port$", n)


def host_labels(host: str) -> tuple[str, str]:
    """(normalised full host, first DNS label) of a host-ish string — scheme,
    credentials, port, path and Kubernetes cluster suffixes removed.

    `http://unguard-user-auth-service.ns.svc.cluster.local:9091/x` ->
    (`unguard-user-auth-service.ns`, `unguard-user-auth-service`)."""
    h = (host or "").strip().lower()
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", h)
    h = h.split("/", 1)[0].split("?", 1)[0]
    h = h.rsplit("@", 1)[-1]
    h = re.sub(r":\d+$", "", h).rstrip(".")
    h = re.sub(r"\.svc(\.cluster\.local)?$", "", h)
    return h, h.split(".", 1)[0]


_COMMON_TLDS = frozenset({
    "com", "net", "org", "io", "ai", "dev", "app", "co", "cloud", "edu", "gov", "xyz", "tech", "info",
    "biz", "me", "us", "uk", "de", "fr", "in", "cn", "jp", "ru", "br", "au", "ca", "nl", "se", "sh"})
_INTERNAL_SUFFIX = frozenset({"local", "internal", "lan", "corp", "home", "localdomain", "intranet", "svc",
                              "cluster", "consul", "test", "example"})


def is_public_host(full: str, internal_domains: tuple[str, ...] = ()) -> bool:
    """True for a name that resolves on the public internet (`api.stripe.com`,
    `analytics.example.com`) rather than inside the cluster (`api`, `api.platform`,
    `billing.prod.svc`). Public names are matched to a workspace member only on exact
    evidence, because their first label (`api`, `app`, `auth`) names *someone else's* service.
    Domains the user declares as their own are treated as internal."""
    labels = [x for x in full.lower().split(".") if x]
    if len(labels) < 2:
        return False
    if any(full.lower() == d or full.lower().endswith("." + d) for d in internal_domains):
        return False
    last = labels[-1]
    if last in _INTERNAL_SUFFIX:
        return False
    return last in _COMMON_TLDS or (len(labels) >= 3 and not last.startswith("svc"))
