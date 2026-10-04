"""Dockerfile and docker-compose rules found by reviews of real lab/service repositories:

- `docker-root-user`                       the final image stage never drops root
- `docker-dev-server-in-image`             `--reload` / `nodemon` / `npm run dev` as the image's command
- `compose-port-published-all-interfaces`  a datastore port published with compose's short syntax,
                                           which binds 0.0.0.0 (and bypasses `ufw`/`firewalld` on Linux)

Called from `iac_rules.scan`; every finding names what it matched and never echoes a credential.
"""
from __future__ import annotations

import re

from . import rulekit as rk
from .model import Finding

_SAFE_BASE = re.compile(r"(?i)^(scratch|gcr\.io/distroless|cgr\.dev/|.*-nonroot\b|.*:nonroot\b|.*/distroless)")
_DEV_CMD = re.compile(
    r"(?i)(--reload\b|\bnodemon\b|FLASK_DEBUG\s*=\s*1|\bflask\s+run\b[^\n]*--debug|\bmanage\.py\s+runserver\b|"
    r"\bnpm\s+run\s+dev\b|\byarn\s+dev\b|\bpnpm\s+dev\b|--inspect(?:-brk)?\b)")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    raw = text.splitlines()
    out, i = [], 0
    while i < len(raw):
        start, logical = i + 1, raw[i]
        while logical.rstrip().endswith("\\") and i + 1 < len(raw):
            i += 1
            logical = logical.rstrip()[:-1] + " " + raw[i]
        i += 1
        if logical.strip() and not logical.lstrip().startswith("#"):
            out.append((start, logical.strip()))
    return out


def docker_user(rel: str, text: str) -> list[Finding]:
    """No `USER` in the final build stage: the process runs as root."""
    lines = _logical_lines(text)
    last_from = None
    for n, (_, l) in enumerate(lines):
        if re.match(r"(?i)^FROM\b", l):
            last_from = n
    if last_from is None:
        return []
    ln0, from_line = lines[last_from]
    toks = re.sub(r"(?i)^FROM\s+(?:--platform=\S+\s+)?", "", from_line).split()
    base = toks[0] if toks else ""
    if _SAFE_BASE.match(base):
        return []
    user = None
    for _, l in lines[last_from + 1:]:
        m = re.match(r"(?i)^USER\s+(\S+)", l)
        if m:
            user = m.group(1)
    if user is not None and user.split(":")[0].lower() not in ("root", "0"):
        return []
    if not any(re.match(r"(?i)^(CMD|ENTRYPOINT)\b", l) for _, l in lines[last_from + 1:]):
        return []                                    # a build-only stage image, never run as a service
    return [rk.make(
        "docker-root-user", "Container runs as root",
        "low", 0.5, rel, ln0,
        "The final image stage has no `USER` instruction" + (" (it switches back to root)" if user else "")
        + ", so the service runs as uid 0. Any code-execution or file-write bug inside it has root "
        "inside the container, and on a bind mount that is root on the host's files.",
        cwe="CWE-250", owasp="A05:2021-Security Misconfiguration",
        reasoning="Read from the Dockerfile only. A runtime `securityContext.runAsNonRoot`, a compose "
                  "`user:` key, or a base image that already drops privileges would compensate and is not "
                  "visible here.",
        remediation="Create an unprivileged user in the image and add `USER app` before CMD; mount source "
                    "read-only in development.",
        impact="A foothold in the container is root, which widens every container-escape and "
               "host-file-modification path.",
        nist="AC-6", mitre="T1611", evidence=[f"{rel}:{ln0} — {from_line[:100]}"],
        category="infra-misconfig", language="dockerfile")]


def docker_dev_server(rel: str, text: str) -> list[Finding]:
    out = []
    for ln, l in _logical_lines(text):
        if re.match(r"(?i)^(CMD|ENTRYPOINT|ENV)\b", l) and _DEV_CMD.search(l):
            out.append(rk.make(
                "docker-dev-server-in-image", "Development server or auto-reload baked into the image",
                "low", 0.45, rel, ln,
                "The image's default command runs a development server (auto-reload / debugger / `dev` "
                "script), which watches the source tree and re-executes on change and often exposes debug "
                "endpoints.",
                cwe="CWE-489", owasp="A05:2021-Security Misconfiguration",
                reasoning="Matched on the CMD/ENTRYPOINT/ENV line only; a multi-stage build that overrides "
                          "this for production, or a compose `command:`, is not followed.",
                remediation="Use the production server in the image CMD and move `--reload`/`dev` into a "
                            "`docker-compose.override.yml` developers opt into.",
                impact="A writable source mount plus auto-reload turns any file-write primitive into code "
                       "execution; debug servers add interactive consoles.",
                nist="CM-7", mitre="T1190", evidence=[f"{rel}:{ln} — {l[:100]}"],
                category="infra-misconfig", language="dockerfile"))
    return out


_DATASTORE_IMAGE = re.compile(
    r"(?i)postgres|mysql|mariadb|mongo|redis|valkey|memcached|elasticsearch|opensearch|rabbitmq|etcd|"
    r"zookeeper|cassandra|neo4j|mssql|sqlserver|couchdb|influxdb|clickhouse|kafka|minio")
_DATASTORE_PORTS = {5432, 3306, 27017, 6379, 9200, 9300, 11211, 5672, 15672, 2379, 2181, 9042, 7474, 7687,
                    1433, 1521, 8086, 5984, 9092, 8123}
_DB_CRED_KEYS = re.compile(
    r"(?i)(POSTGRES_(?:PASSWORD|USER)|MYSQL_(?:ROOT_)?PASSWORD|MARIADB_(?:ROOT_)?PASSWORD|"
    r"MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD|RABBITMQ_DEFAULT_PASS|ELASTIC_PASSWORD|MINIO_ROOT_PASSWORD)")
_LOOPBACK = {"127.0.0.1", "localhost", "[::1]", "::1"}
_PORT_ITEM = re.compile(r"""^\s*-\s*['"]?([\d.:\[\]a-zA-Z/-]+)['"]?\s*(?:#.*)?$""")


def _services(text: str) -> list[dict]:
    services: list[dict] = []
    in_services, svc_indent = False, None
    for i, raw in enumerate(text.splitlines()):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if re.match(r"^services\s*:", raw):
            in_services, svc_indent = True, None
            continue
        if in_services and indent == 0:
            in_services = False
        if not in_services:
            continue
        if svc_indent is None:
            svc_indent = indent
        if indent == svc_indent and re.match(r"^\s*[\w.-]+\s*:\s*$", raw):
            services.append({"name": raw.strip().rstrip(":").strip(), "image": "", "ports": [], "creds": False})
            continue
        if not services:
            continue
        s = services[-1]
        im = re.match(r"^\s*image\s*:\s*['\"]?([^\s'\"#]+)", raw)
        if im:
            s["image"] = im.group(1)
        pm = _PORT_ITEM.match(raw)
        if pm and re.search(r"\d", pm.group(1)):
            s["ports"].append((i + 1, pm.group(1)))
        km = _DB_CRED_KEYS.search(raw)
        if km and re.search(r"[:=]\s*['\"]?[^\s$'\"{#]", raw[km.end():]):
            s["creds"] = True
    return services


def _split_port(spec: str) -> tuple[str, str, str] | None:
    parts = re.sub(r"/(tcp|udp)$", "", spec).split(":")
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    if len(parts) == 2 and re.match(r"^\d", parts[0]):
        return "", parts[0], parts[1]
    if len(parts) == 1 and re.match(r"^\d", parts[0]):
        return "", "", parts[0]
    return None


def compose_ports(rel: str, text: str) -> list[Finding]:
    out = []
    for s in _services(text):
        for ln, spec in s["ports"]:
            sp = _split_port(spec)
            if not sp or sp[0] in _LOOPBACK:
                continue
            _, host, cont = sp
            try:
                port = int(re.split(r"-", cont)[0])
            except ValueError:
                continue
            if not (_DATASTORE_IMAGE.search(s["image"] or s["name"]) or port in _DATASTORE_PORTS):
                continue
            creds = s["creds"]
            out.append(rk.make(
                "compose-port-published-all-interfaces", "Datastore port published on every network interface",
                "high" if creds else "medium", 0.65, rel, ln,
                f"Service `{s['name']}` publishes container port {port} as `{spec}` — compose's short syntax "
                f"binds 0.0.0.0, not loopback" + (", and the same service sets literal database credentials "
                f"in this file" if creds else "") + ". On Linux the mapping goes through Docker's own "
                f"iptables chain, so a host firewall (`ufw`, `firewalld`) does not block it.",
                cwe="CWE-1327", owasp="A05:2021-Security Misconfiguration",
                reasoning="Compose short-syntax port mapping with no host IP, on a datastore image or a "
                          "well-known datastore port. An application/web port published the same way is "
                          "normal and is not reported; a network control outside the repository (a cloud "
                          "security group, a private network) would compensate and is not visible.",
                remediation=f"Bind to loopback (`\"127.0.0.1:{host or port}:{port}\"`) or delete the host "
                            f"mapping entirely: other services on the compose network reach it by name "
                            f"without publishing.",
                impact="Anyone on the same network reaches the database directly"
                       + (", with the credentials committed beside it" if creds else "")
                       + ": full read/write of its data.",
                nist="SC-7", mitre="T1190", evidence=[f"{rel}:{ln} — ports: {spec} (service {s['name']})"],
                category="infra-misconfig", language="yaml"))
    return out
