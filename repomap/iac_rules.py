"""Source-text rules for infrastructure, build and CI configuration: the
things a manual review reports from a `.tf`, `.yaml`, `Dockerfile`, `.sh` or
`package.json` that neither the taint engine nor Checkov's generic hardening
checks name.

- `iac-ingress-open-to-world`      security group / rule open to 0.0.0.0/0 (non-web port)
- `k8s-secret-literal-env`         a secret-named env var with a literal value in a manifest
- `iac-secrets-in-user-data`       an `.env` file read into instance user-data (Terraform)
- `docker-unlocked-install`        `RUN yarn/npm install` that re-resolves instead of using the lockfile
- `unpinned-git-dependency`        a dependency on a git branch, not a commit
- `gha-tests-not-on-publish-branch`, `gha-missing-permissions`,
  `gha-unpinned-action`, `gha-pull-request-target-checkout`
- `shell-insecure-auth-config`     `passwd -d`, PermitEmptyPasswords, pam_permit, NOPASSWD:ALL …
- `curl-pipe-shell`                `curl … | sh`
- `unverified-update-procedure`    a documented `git pull origin master` with no verification

Every rule names what it matched and never echoes a secret's value.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import docker_rules
from . import rulekit as rk
from .model import Finding

_SECRET_NAME = re.compile(
    r"(?i)secret|salt|passw(or)?d|passphrase|token|private[_-]?key|signing|sig[_-]?key|"
    r"encryption[_-]?key|jwt|api[_-]?key|access[_-]?key")
_WEB_PORTS = {80, 443, 8080, 8443}


def scan(repo: Path, tracked: list[str] | None = None) -> list[Finding]:
    tracked = tracked or rk.tracked_files(repo)
    out: list[Finding] = []
    workflows: list[tuple[str, str]] = []
    workloads: list[tuple[str, str]] = []     # k8s Deployment/StatefulSet/DaemonSet files
    has_netpol = False
    for rel in tracked[:60000]:
        low = rel.lower()
        base = low.rsplit("/", 1)[-1]
        is_md = low.endswith(".md")
        # workflow files are CI config even when named like tests (run-tests.yaml)
        if rk.is_non_prod(rel) and not is_md and not rel.startswith(".github/workflows/"):
            continue
        kind = _kind(low, base)
        if kind is None:
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        if kind == "yaml" and "NetworkPolicy" in text:
            has_netpol = True
        if kind == "docker":
            out += (_docker_unlocked(rel, text) + _shell_auth(rel, text) + _curl_pipe(rel, text)
                    + docker_rules.docker_user(rel, text) + docker_rules.docker_dev_server(rel, text))
        elif kind == "package":
            out += _git_dependency(rel, text)
        elif kind == "json":
            if "SecurityGroup" in text:
                out += _cfn_json_ingress(rel, text)
        elif kind == "yaml":
            if rel.startswith(".github/workflows/"):
                workflows.append((rel, text))
            else:
                if "AWS::EC2::SecurityGroup" in text or "AWSTemplateFormatVersion" in text:
                    out += _cfn_yaml_ingress(rel, text)
                if re.search(r"(?m)^kind\s*:", text) and "containers:" in text:
                    out += _k8s_secret_env(rel, text)
                    if re.search(r"(?m)^kind\s*:\s*(Deployment|StatefulSet|DaemonSet)\b", text):
                        workloads.append((rel, text))
                elif re.search(r"(?m)^services\s*:", text):
                    out += docker_rules.compose_ports(rel, text)
                    if "environment" in text:
                        out += _compose_secret_env(rel, text)
        elif kind == "terraform":
            out += _tf_ingress(rel, text) + _tf_user_data_env(rel, text)
        elif kind == "shell":
            out += _shell_auth(rel, text) + _curl_pipe(rel, text)
        elif kind == "markdown":
            out += _update_procedure(rel, text)
    out += _gha(workflows)
    if workloads and not has_netpol:
        out += _no_network_policy(workloads)
    return out


def _kind(low: str, base: str) -> str | None:
    if base.startswith("dockerfile") or base.endswith(".dockerfile"):
        return "docker"
    if base == "package.json" and "node_modules" not in low:
        return "package"
    if low.endswith(".json"):
        return "json"
    if low.endswith((".yaml", ".yml")):
        return "yaml"
    if low.endswith(".tf"):
        return "terraform"
    if low.endswith((".sh", ".bash", ".tp1", ".tpl", ".tmpl")):
        return "shell"
    if low.endswith(".md"):
        return "markdown"
    return None


# ---------------------------------------------------------------------------
# network exposure
# ---------------------------------------------------------------------------

_WORLD = r"(?:0\.0\.0\.0/0|::/0)"
_CFN_BLOCK = re.compile(r'\{[^{}]*"CidrIp(?:v6)?"\s*:\s*"' + _WORLD + r'"[^{}]*\}')


def _ingress(rel: str, ln: int, port: str, snippet_text: str, lang: str) -> Finding:
    return rk.make(
        "iac-ingress-open-to-world", "Ingress open to the whole internet on a non-web port",
        "high", 0.65, rel, ln,
        f"An ingress rule allows 0.0.0.0/0 (or ::/0) to port {port}.",
        cwe="CWE-1327", owasp="A05:2021-Security Misconfiguration",
        reasoning="A world-open source CIDR on anything other than 80/443 exposes that "
                  "service to unauthenticated internet traffic. Port 22 and application "
                  "ports are the usual cases; a deliberate public service behind its own "
                  "authentication is the false-positive.",
        remediation="Restrict the CIDR to the deployer's address or a VPN/bastion range "
                    "(make it a required parameter with no open default), and front "
                    "public services with TLS + authentication.",
        impact="The service is reachable, and attackable, by anyone from the moment the "
               "stack is created.",
        nist="SC-7", mitre="T1190", evidence=[f"{rel}:{ln} — {snippet_text}"],
        category="infra-misconfig", language=lang)


def _cfn_json_ingress(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _CFN_BLOCK.finditer(text):
        block = m.group(0)
        pm = re.search(r'"FromPort"\s*:\s*"?(\d+)"?', block)
        if re.search(r'"IpProtocol"\s*:\s*"-1"', block):
            port = "ALL"
        elif pm and int(pm.group(1)) not in _WEB_PORTS:
            port = pm.group(1)
        else:
            continue
        out.append(_ingress(rel, rk.line_of(text, m.start()), port,
                            re.sub(r"\s+", " ", block)[:140], "json"))
    return out


def _cfn_yaml_ingress(rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if re.search(r"Cidr(?:Ip|Ipv6)\s*:\s*['\"]?" + _WORLD, l):
            window = "\n".join(lines[max(0, i - 6): i + 7])
            pm = re.search(r"FromPort\s*:\s*['\"]?(\d+)", window)
            if re.search(r"IpProtocol\s*:\s*['\"]?-1", window):
                port = "ALL"
            elif pm and int(pm.group(1)) not in _WEB_PORTS:
                port = pm.group(1)
            else:
                continue
            out.append(_ingress(rel, i + 1, port, l.strip()[:140], "yaml"))
    return out


_TF_INGRESS = re.compile(r"(?:\bingress\s*\{[^{}]*\}|resource\s+\"aws_(?:security_group_rule|"
                         r"vpc_security_group_ingress_rule)\"[^{]*\{[^{}]*\})")


def _tf_ingress(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _TF_INGRESS.finditer(text):
        block = m.group(0)
        if not re.search(r'"' + _WORLD + r'"', block):
            continue
        if "security_group_rule" in block and not re.search(r'type\s*=\s*"ingress"', block):
            continue
        pm = re.search(r"from_port\s*=\s*(\d+)", block)
        if re.search(r'protocol\s*=\s*"-1"|ip_protocol\s*=\s*"-1"', block):
            port = "ALL"
        elif pm and int(pm.group(1)) not in _WEB_PORTS:
            port = pm.group(1)
        else:
            continue
        out.append(_ingress(rel, rk.line_of(text, m.start()), port,
                            re.sub(r"\s+", " ", block)[:140], "terraform"))
    return out


# ---------------------------------------------------------------------------
# secrets in manifests
# ---------------------------------------------------------------------------

def _literal(raw: str) -> str | None:
    v = re.sub(r"\s+#.*$", "", raw.strip()).strip()
    if v[:1] in ("'", '"') and v[-1:] == v[:1] and len(v) >= 2:
        v = v[1:-1]
    if not v or "{{" in v or v.startswith(("$", "<", "%")) or "${" in v:
        return None
    return v


def _secret_env_finding(rel: str, ln: int, key: str, n: int, where: str) -> Finding:
    return rk.make(
        "k8s-secret-literal-env", "Secret-named variable set to a literal in a manifest",
        "high", 0.7, rel, ln,
        f"`{key}` is set to a {n}-character literal directly in {where}, so the value is "
        "committed, world-readable to anyone who can read the manifest, and identical "
        "for every deployment made from it.",
        cwe="CWE-798", owasp="A07:2021-Identification and Authentication Failures",
        reasoning="A secret-shaped variable name with a non-templated literal value in a "
                  "deployable manifest. When that literal is a well-known example value "
                  "copied from a template, every install shares a publicly known secret. "
                  "The value is never echoed.",
        remediation="Reference a Secret (`valueFrom.secretKeyRef`) or a templated "
                    "placeholder, and generate the value per deployment.",
        impact="Anyone who has read the public manifest can forge sessions or decrypt data "
               "for every cluster deployed from it.",
        nist="IA-5", mitre="T1552",
        evidence=[f"{rel}:{ln} — {key}=<{n}-char literal, not echoed>"],
        category="hardcoded-secret")


def _no_network_policy(workloads: list[tuple[str, str]]) -> list[Finding]:
    """One lead per deployable artifact (a raw manifest, or a helm chart), so the
    fix is addressed to a place: a chart's templates count as one artifact."""
    seen: dict[str, tuple[str, str]] = {}
    for rel, text in workloads:
        key = rel.split("/templates/")[0] if "/templates/" in rel else rel
        seen.setdefault(key, (rel, text))
    out = []
    for rel, text in list(seen.values())[:6]:
        m = re.search(r"(?m)^kind\s*:\s*(?:Deployment|StatefulSet|DaemonSet)\b", text)
        ln = rk.line_of(text, m.start()) if m else 1
        out.append(rk.make(
            "k8s-no-networkpolicy", "Kubernetes workloads ship with no NetworkPolicy", "low", 0.4,
            rel, ln,
            f"`{rel}` defines a workload and no `kind: NetworkPolicy` exists in any YAML "
            "file of the repository (helm templates included).",
            cwe="CWE-923", owasp="A05:2021-Security Misconfiguration",
            reasoning="Searched every tracked .yaml/.yml file for `NetworkPolicy`. Without one, "
                      "every pod can reach every other pod and the cluster's internal services, "
                      "which widens any SSRF in the workload to the whole cluster. A policy "
                      "installed out-of-band (a CNI default-deny, a platform team) is invisible.",
            remediation="Ship a default-deny NetworkPolicy plus explicit allows for the app's "
                        "real ingress and egress (DNS, its database, the model endpoints).",
            impact="Lateral movement and cluster-wide reach for any request-forgery bug.",
            nist="SC-7", mitre="T1021", evidence=[rel], category="infra-misconfig",
            language="yaml"))
    return out


def _k8s_secret_env(rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for i, l in enumerate(lines):
        m = re.match(r"""^\s*-\s*name\s*:\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:#.*)?$""", l)
        if not m or not _SECRET_NAME.search(m.group(1)):
            continue
        for j in range(i + 1, min(i + 4, len(lines))):
            vm = re.match(r"^\s*value\s*:\s*(.+?)\s*$", lines[j])
            if vm:
                val = _literal(vm.group(1))
                if val:
                    out.append(_secret_env_finding(rel, j + 1, m.group(1), len(val),
                                                   "the container `env:` block"))
                break
            if re.match(r"^\s*(valueFrom|-\s*name)\b", lines[j]):
                break
    return out


def _compose_secret_env(rel: str, text: str) -> list[Finding]:
    out = []
    for i, l in enumerate(text.splitlines()):
        m = re.match(r"""^\s*-\s*([A-Z][A-Z0-9_]*)=(.+?)\s*$""", l)
        if m and _SECRET_NAME.search(m.group(1)):
            val = _literal(m.group(2))
            if val:
                out.append(_secret_env_finding(rel, i + 1, m.group(1), len(val),
                                               "the compose `environment:` list"))
    return out


_TF_ENV_FILE = re.compile(r"""\bfile\s*\(\s*["'][^"']*\.env["']\s*\)""")


def _tf_user_data_env(rel: str, text: str) -> list[Finding]:
    if "user_data" not in text:
        return []
    out = []
    for m in _TF_ENV_FILE.finditer(text):
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "iac-secrets-in-user-data", "An .env file is read into instance user-data",
            "medium", 0.5, rel, ln,
            "Terraform reads an `.env` file and the file also defines `user_data`: the "
            "whole environment (provider API keys, signing secrets) is embedded in "
            "instance user-data.",
            cwe="CWE-522", owasp="A02:2021-Cryptographic Failures",
            reasoning="User-data is readable from the instance metadata service by any "
                      "process on the host (including via SSRF) and is persisted in "
                      "Terraform state. Matched on `file(\"….env\")` plus `user_data` in "
                      "the same file.",
            remediation="Deliver secrets through a secret store or provisioner instead of "
                        "user-data, block 169.254.169.254 from the workload, and keep "
                        "state and tfvars out of version control.",
            impact="Turns any SSRF on the instance into full credential exfiltration.",
            nist="SC-28", mitre="T1552",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="infra-misconfig", language="terraform"))
    return out


# ---------------------------------------------------------------------------
# build & dependencies
# ---------------------------------------------------------------------------

_INSTALL = re.compile(r"\b(?:yarn\s+install|yarn(?=\s*(?:&&|$|;))|npm\s+install|npm\s+i\b|pnpm\s+install)\b")
_LOCKED = re.compile(r"--frozen-lockfile|--immutable|\bnpm\s+ci\b|--ci\b|npm\s+install\s+-g|yarn\s+global")


def _docker_unlocked(rel: str, text: str) -> list[Finding]:
    out = []
    raw = text.splitlines()
    i = 0
    while i < len(raw):
        start = i
        logical = raw[i]
        while logical.rstrip().endswith("\\") and i + 1 < len(raw):
            i += 1
            logical = logical.rstrip()[:-1] + " " + raw[i]
        i += 1
        if not re.match(r"^\s*RUN\b", logical):
            continue
        if _INSTALL.search(logical) and not _LOCKED.search(logical):
            flat = re.sub(r"\s+", " ", logical).strip()[:140]
            out.append(rk.make(
                "docker-unlocked-install", "Image build re-resolves dependencies",
                "medium", 0.5, rel, start + 1,
                "`RUN yarn/npm install` without `--frozen-lockfile` / `npm ci` lets the "
                "published image resolve different versions than the tested lockfile.",
                cwe="CWE-829", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="CI commonly installs with a frozen lockfile while the image "
                          "build does not, so the shipped artefact can contain code CI "
                          "never tested. Matched on the RUN line only.",
                remediation="Use `yarn install --frozen-lockfile` (or `npm ci`) in every "
                            "image build so it matches CI.",
                impact="A moved caret range or a compromised upstream release reaches the "
                       "published image without passing the tests.",
                nist="SR-3", mitre="T1195",
                evidence=[f"{rel}:{start + 1} — {flat}"],
                category="supply-chain", language="dockerfile"))
    return out


_GIT_DEP = re.compile(r"^(?:git\+|git://|github:|https?://[^\s]+\.git\b|[\w.-]+/[\w.-]+(?:#|$))")


def _git_dependency(rel: str, text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str) or not _GIT_DEP.match(spec):
                continue
            frag = spec.split("#", 1)[1] if "#" in spec else ""
            if re.fullmatch(r"[0-9a-f]{7,40}", frag) or re.match(r"v?\d+\.\d+", frag):
                continue
            idx = text.find(f'"{name}"')
            ln = rk.line_of(text, idx) if idx != -1 else 1
            out.append(rk.make(
                "unpinned-git-dependency", "Dependency tracks a mutable git ref",
                "medium", 0.6, rel, ln,
                f"`{name}` is installed from a git URL that follows "
                f"{'branch `' + frag + '`' if frag else 'the default branch'}, not a commit.",
                cwe="CWE-829", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="The lockfile may pin a commit today, but `package.json` does "
                          "not, so anything that re-resolves (an image build without a "
                          "frozen lockfile, a lockfile refresh) takes whatever the branch "
                          "points at.",
                remediation="Pin to a full commit SHA (`…#<40-hex>`) or a published "
                            "version.",
                impact="Control of that repository's branch is control of code that runs "
                       "in your build/runtime.",
                nist="SR-4", mitre="T1195",
                evidence=[f"{rel}:{ln} — {name}: {spec[:100]}"],
                category="supply-chain", language="json"))
    return out


# ---------------------------------------------------------------------------
# GitHub Actions
# ---------------------------------------------------------------------------

_PUBLISH = re.compile(r"(?i)docker/build-push-action|push:\s*true|npm\s+publish|twine\s+upload|"
                      r"pypi-publish|gh\s+release|docker\s+push|cargo\s+publish|goreleaser")
_TESTS = re.compile(r"(?i)\b(?:yarn|npm|pnpm)(?:\s+run)?\s+test\b|pytest|go\s+test|cargo\s+test|"
                    r"npx\s+(?:jest|vitest)|mvn\s+test|gradle\s+test")


def _triggers(text: str) -> set[str]:
    m = re.search(r"(?m)^on\s*:\s*(.*)$", text)
    if not m:
        return set()
    inline = m.group(1).strip()
    if inline:
        return set(re.findall(r"[a-z_]+", inline.lower())) - {"on"}
    body = re.split(r"(?m)^\S", text[m.end():], maxsplit=1)[0]
    return set(re.findall(r"(?m)^\s{2}([a-z_]+)\s*:", body))


def _gha(workflows: list[tuple[str, str]]) -> list[Finding]:
    out: list[Finding] = []
    info = []
    for rel, text in workflows:
        trig = _triggers(text)
        info.append((rel, text, trig, bool(_PUBLISH.search(text)), bool(_TESTS.search(text))))

    publishers_on_push = [r for r, _, t, pub, _ in info if pub and "push" in t]
    for rel, text, trig, pub, tests in info:
        on_ln = rk.line_of(text, re.search(r"(?m)^on\s*:", text).start()) \
            if re.search(r"(?m)^on\s*:", text) else 1
        if publishers_on_push and tests and "push" not in trig and not pub:
            out.append(rk.make(
                "gha-tests-not-on-publish-branch", "Tests never run on the branch that publishes",
                "medium", 0.6, rel, on_ln,
                f"This workflow runs the test suite on {sorted(trig) or 'no trigger'} only, "
                f"while `{publishers_on_push[0]}` publishes on push — so the shipped "
                "artefact is built by a pipeline that never ran the tests.",
                cwe="CWE-1120", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="A test workflow triggered only by pull_request (often "
                          "path-filtered) does not cover the post-merge state that gets "
                          "published; a skipped required check is not a failed one.",
                remediation="Also trigger the test workflow on `push` to the publishing "
                            "branch (and on `merge_group`), and widen the path filter.",
                impact="A regression can merge and be published without any test having "
                       "run on the merged code.",
                nist="SA-11", mitre="T1195",
                evidence=[f"{rel}:{on_ln} — on: {', '.join(sorted(trig))}"],
                category="ci-cd", language="yaml"))
        if not re.search(r"(?m)^\s*permissions\s*:", text):
            out.append(rk.make(
                "gha-missing-permissions", "Workflow declares no token permissions",
                "low", 0.4, rel, on_ln,
                "No `permissions:` block at workflow or job level, so the GITHUB_TOKEN gets "
                "the repository's default (often read/write) scope.",
                cwe="CWE-250", owasp="A05:2021-Security Misconfiguration",
                reasoning="Least-privilege tokens limit what a compromised step or action "
                          "can do.",
                remediation="Add `permissions: contents: read` at the top and widen per "
                            "job only where needed.",
                impact="A compromised third-party action runs with more repository access "
                       "than the job needs.",
                nist="AC-6", mitre="T1195",
                evidence=[f"{rel}:{on_ln} — no permissions: block"],
                category="ci-cd", language="yaml"))
        for m in re.finditer(r"uses\s*:\s*([\w.-]+/[\w./-]+)@([^\s#]+)", text):
            if re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                continue
            ln = rk.line_of(text, m.start())
            out.append(rk.make(
                "gha-unpinned-action", "Action pinned to a mutable tag",
                "low", 0.4, rel, ln,
                f"`{m.group(1)}@{m.group(2)}` is a tag or branch, not a commit SHA.",
                cwe="CWE-829", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="Whoever controls the tag controls code that runs in the runner.",
                remediation="Pin third-party actions to a full commit SHA.",
                impact="A retagged or compromised action executes in your pipeline.",
                nist="SR-3", mitre="T1195",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
                category="ci-cd", language="yaml"))
        if "pull_request_target" in trig and re.search(
                r"ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head", text):
            out.append(rk.make(
                "gha-pull-request-target-checkout", "pull_request_target checks out PR code",
                "high", 0.7, rel, on_ln,
                "A `pull_request_target` workflow (which has secrets and a write token) "
                "checks out the pull request's head — attacker-controlled code.",
                cwe="CWE-829", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="The known 'pwn request' pattern.",
                remediation="Do not check out untrusted head code in a privileged "
                            "workflow; split into an unprivileged build and a privileged "
                            "consumer.",
                impact="Arbitrary code from a fork runs with the repository's secrets.",
                nist="SA-15", mitre="T1195",
                evidence=[f"{rel}:{on_ln} — pull_request_target + head checkout"],
                category="ci-cd", language="yaml"))
    return out


# ---------------------------------------------------------------------------
# shell / provisioning / docs
# ---------------------------------------------------------------------------

_AUTH_BAD = [
    (re.compile(r"\bpasswd\s+-d\b"), "deletes an account password", "high"),
    (re.compile(r"PermitEmptyPasswords\s+yes", re.I), "enables empty-password SSH logins", "high"),
    (re.compile(r"PermitRootLogin\s+yes", re.I), "permits root SSH login", "medium"),
    (re.compile(r"pam_permit\.so"), "makes PAM accept any authentication", "high"),
    (re.compile(r"\bnullok\b"), "lets PAM accept empty passwords", "medium"),
    (re.compile(r"NOPASSWD\s*:\s*ALL"), "grants passwordless sudo", "medium"),
]


def _shell_auth(rel: str, text: str) -> list[Finding]:
    out = []
    for rx, what, sev in _AUTH_BAD:
        for m in rx.finditer(text):
            ln = rk.line_of(text, m.start())
            out.append(rk.make(
                "shell-insecure-auth-config", "Provisioning script weakens authentication",
                sev, 0.75, rel, ln, f"This script {what}.",
                cwe="CWE-258" if "empty" in what or "password" in what else "CWE-284",
                owasp="A07:2021-Identification and Authentication Failures",
                reasoning="A literal command/setting that disables or bypasses password "
                          "authentication. Intentional in a throwaway sandbox image; a "
                          "vulnerability when the resulting host is network-reachable.",
                remediation="Use key-based access injected at provision time; drop the "
                            "PAM/`nullok`/empty-password edits; bind exposed ports to "
                            "loopback.",
                impact="Unauthenticated (often root) shell for anyone who can reach the "
                       "host's SSH port.",
                nist="IA-5", mitre="T1078",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
                category="authentication"))
    return out


_CURL_PIPE = re.compile(r"\b(?:curl|wget)\b[^|\n;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")


def _curl_pipe(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _CURL_PIPE.finditer(text):
        ln = rk.line_of(text, m.start())
        out.append(rk.make(
            "curl-pipe-shell", "Remote script piped straight into a shell",
            "medium", 0.6, rel, ln,
            "A downloaded script is executed with no checksum or signature check.",
            cwe="CWE-494", owasp="A08:2021-Software and Data Integrity Failures",
            reasoning="`curl … | sh` runs whatever the host serves at that moment, "
                      "typically as root in a build.",
            remediation="Download to a file, verify a pinned checksum/signature, then "
                        "execute — or install a pinned release artefact.",
            impact="Compromise of the download host (or a MITM) is code execution in "
                   "the build/host.",
            nist="SI-7", mitre="T1195",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"],
            category="supply-chain"))
    return out


def _update_procedure(rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if re.search(r"git\s+pull\s+origin\s+(?:master|main)\b", l):
            window = "\n".join(lines[max(0, i - 4): i + 1])
            if re.search(r"git\s+checkout\s+\.", window):
                out.append(rk.make(
                    "unverified-update-procedure", "Documented update pulls an unverified branch tip",
                    "low", 0.4, rel, i + 1,
                    "The documented update runs `git checkout .` (discarding local "
                    "changes) then `git pull origin master`, with no tag, signature or "
                    "commit pin, and rebuilds/restarts production.",
                    cwe="CWE-494", owasp="A08:2021-Software and Data Integrity Failures",
                    reasoning="Matched two adjacent commands in prose/docs.",
                    remediation="Pin the runbook to a released tag, verify it "
                                "(`git verify-tag`), and make discarding local changes explicit.",
                    impact="A bad commit on the branch reaches production on the next "
                           "routine update, and local hardening is reverted silently.",
                    nist="SI-7", mitre="T1195",
                    evidence=[f"{rel}:{i + 1} — {l.strip()[:120]}"],
                    category="supply-chain"))
    return out
