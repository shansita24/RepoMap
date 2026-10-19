"""Rule families: which detector rules, across engines, describe the same KIND of issue.

Semgrep's `avoid_app_run_with_bad_host`, Bandit's `B104` and RepoMap's `flask-bind-all-interfaces` are three reports of one defect class.
Semgrep's `tainted-sql-string`, Bandit's `B608` and RepoMap's `sqli` are another. A shared *family* name lets the pipeline

  * fingerprint a logical issue the same way whoever found it (`schema.logical_fingerprint`),
  * merge reports of one issue deterministically (`dedupe.py`) without a model,
  * and, just as importantly, keep two DIFFERENT issues apart even when they sit on neighbouring lines.

The vocabulary is RepoMap's own: the native rule ids (`sqli`, `command-injection`, `hardcoded-secret`, ...) are families, as they already
are in the external-scanner layer (`external/normalize.py`, `external/dedup.py`). This module extends that mapping with the config,
CI and hygiene families, and deliberately maps by RULE ID, never by file or line, so it describes detector classes and nothing about any
one repository. An unknown rule is its own family (its normalised id), so it can never be merged into something it is not.
"""
from __future__ import annotations

import re

#: normalised rule id (lower case, engine prefix and dotted namespace removed) -> family
_RULES: dict[str, str] = {}


def _family(name: str, *rule_ids: str) -> None:
    for r in rule_ids:
        _RULES[r] = name


_family("sqli", "sqli", "b608", "tainted-sql-string", "sql-injection", "sqlalchemy-execute-raw-query", "string-formatted-query",
        "formatted-sql-query", "raw-sql-injection")
_family("command-injection", "command-injection", "b602", "b603", "b604", "b605", "b606", "b607", "b609", "tainted-exec", "exec-use",
        "dangerous-os-exec-tainted-env-args", "subprocess-shell-true", "os-system-injection", "dangerous-subprocess-use",
        "shell-injection", "run-shell-injection", "avoid-shell-true")
_family("code-injection", "code-injection", "b102", "b307", "b322", "eval-use", "eval-detected", "exec-detected", "dangerous-eval")
_family("path-traversal", "path-traversal", "tainted-filename", "b108", "b306", "path-join-resolve-traversal", "unlink-use",
        "file-inclusion", "zip-slip")
_family("ssrf", "ssrf", "tainted-url-host", "b310", "b410", "ssrf-requests", "server-side-request-forgery")
_family("open-redirect", "open-redirect", "unvalidated-redirect")
_family("xss", "xss", "jinja-unsafe-output", "echoed-request", "directly-returned-format-string", "unescaped-template-extension",
        "autoescape-disabled", "b701", "template-autoescape-off", "reflected-xss", "raw-html-format", "dangerouslysetinnerhtml",
        "innerhtml-assignment")
_family("template-injection", "template-injection", "render-template-string", "server-side-template-injection")
_family("insecure-deserialization", "insecure-deserialization", "b301", "b302", "b506", "b614", "pickle-load", "yaml-load",
        "unsafe-deserialization", "marshal-load")
_family("weak-crypto", "weak-crypto", "b303", "b304", "b305", "b324", "b413", "md5-used-as-password", "md5-loose-equality",
        "insecure-hash-algorithm", "weak-hash", "insecure-random")
_family("hardcoded-secret", "hardcoded-secret", "b105", "b106", "b107", "generic-api-key", "detected-generic-api-key",
        "avoid-hardcoded-config-secret-key", "hardcoded-password", "hardcoded-credentials", "private-key", "aws-access-token",
        "ckv-secret-2", "secret-default-in-env-template")
_family("secret-in-history", "secret-in-history")
_family("missing-authorization", "missing-authorization", "route-guard-outlier", "missing-authz", "sibling-route-missing-guard",
        "privileged-route-unguarded", "idor-missing-ownership-check")
_family("flask-bind-all-interfaces", "flask-bind-all-interfaces", "b104", "avoid-app-run-with-bad-host", "hardcoded-bind-all-interfaces",
        "bind-all-interfaces", "compose-port-published-all-interfaces")
_family("flask-debug-enabled", "flask-debug-enabled", "b201", "debug-enabled", "flask-debug-true", "django-debug-true", "debug-mode-enabled")
_family("permissive-cors", "wildcard-cors", "php-permissive-cors", "cors-credentials-wildcard", "permissive-cors", "cors-misconfiguration")
_family("missing-csrf", "django-no-csrf-token", "missing-csrf-token", "csrf-disabled", "flask-csrf-missing")
_family("container-root-user", "docker-root-user", "missing-user", "missing-user-entrypoint", "ckv-docker-3", "dockerfile-root-user")
_family("container-dev-server", "docker-dev-server-in-image")
_family("curl-pipe-shell", "curl-pipe-shell", "curl-pipe-bash", "remote-script-pipe-to-shell")
_family("unpinned-ci-action", "github-actions-mutable-action-tag", "gha-unpinned-action", "unpinned-action", "ckv-gha-unpinned")
_family("ci-permissions", "gha-missing-permissions", "github-actions-permissions", "ckv2-gha-1", "excessive-ci-permissions")
_family("unpinned-container-image", "unpinned-image", "latest-image-tag", "missing-image-digest", "ckv-docker-unpinned")
_family("missing-subresource-integrity", "missing-integrity", "missing-sri", "sri-missing")
_family("committed-bytecode", "compiled-bytecode-committed")
_family("committed-database", "database-file-committed")
_family("committed-os-metadata", "os-metadata-committed")
_family("committed-env-file", "env-file-committed", "dotenv-committed")
_family("committed-private-key", "private-key-file-committed", "key-material-committed")
_family("committed-backup", "backup-file-committed")
_family("committed-credential-file", "credential-file-committed")
_family("committed-vendored-dependencies", "vendored-dependencies-committed")
_family("committed-log-file", "log-file-committed")
_family("assert-used", "b101", "assert-used")
_family("swallowed-exception", "swallowed-exception", "b110", "b112", "try-except-pass", "empty-except")
_family("missing-request-timeout", "b113", "requests-without-timeout", "missing-timeout")
_family("unsafe-model-load", "b615", "huggingface-unsafe-download", "unsafe-torch-load")
_family("dependency-update-policy", "dependabot-missing-cooldown", "dependabot-missing", "unpinned-dependency")
_family("dangerous-subprocess-import", "b404", "b403-subprocess", "blacklist-import-subprocess")
#: Bandit's B401-B415 report that a risky module is IMPORTED (`import pickle`), not that it is misused: the misuse is reported by its own rule.
_family("dangerous-import", "b401", "b402", "b403", "b405", "b406", "b407", "b408", "b409", "b410-import", "b411", "b412", "b413-import", "b414", "b415")

#: Families whose instances are one defect repeated: the same flag in ten apps, the same missing attribute on three tags. They are investigated ONCE
#: (at the highest-severity location, with every other location handed to the agent) and reported once with all their locations. A family that mixes
#: different root causes (a hard-coded secret, an injection, an authorization gap) is never in this set.
GROUPABLE = {"flask-debug-enabled", "flask-bind-all-interfaces", "missing-subresource-integrity", "missing-request-timeout", "unsafe-model-load",
             "container-root-user", "unpinned-ci-action", "unpinned-container-image", "committed-bytecode", "committed-database",
             "committed-env-file", "committed-log-file", "dependency-update-policy", "ci-permissions", "permissive-cors", "missing-rate-limiting",
             "committed-vendored-dependencies", "container-dev-server"}

#: triage categories (the coarse labels the scanner adapters assign) -> the family to use when a rule id is not in the table
_CATEGORY_FAMILY = {
    "sql-injection": "sqli", "command-injection": "command-injection", "injection": "code-injection", "xss": "xss",
    "path-traversal": "path-traversal", "ssrf": "ssrf", "deserialization": "insecure-deserialization", "crypto": "weak-crypto",
    "secret": "hardcoded-secret", "authorization": "missing-authorization",
}

_NS = re.compile(r"^[a-z0-9_.-]+:")                       # an `engine:` prefix as RepoMap's external layer writes it


def normalise_rule_id(rule_id: str) -> str:
    """`python.lang.security.audit.subprocess-shell-true` -> `subprocess-shell-true`; `semgrep:foo_bar` -> `foo-bar`; `B608` -> `b608`."""
    r = (rule_id or "").strip()
    r = _NS.sub("", r) if ":" in r and " " not in r else r
    r = r.rsplit(".", 1)[-1] if "." in r and "/" not in r else r
    return r.lower().replace("_", "-")


def rule_family(scanner: str, rule_id: str, category: str = "") -> str:
    """The family a finding belongs to. Never raises, never returns an empty string."""
    rid = normalise_rule_id(rule_id)
    if rid in _RULES:
        return _RULES[rid]
    if rid.startswith(("detected-", "avoid-hardcoded-")) and rid.endswith(("-key", "-token", "-secret", "-credentials", "secret-key")):
        return "hardcoded-secret"
    if scanner in ("repomap", "checkov") or (scanner == "gitleaks" and not rid):
        return re.sub(r"[^a-z0-9]+", "-", (rule_id or "").lower()).strip("-") or "unknown"
    if scanner == "gitleaks":
        return "hardcoded-secret"                         # a Gitleaks rule is a secret detector by construction
    fam = _CATEGORY_FAMILY.get(category)
    if fam and category not in ("injection",):
        return fam
    full = re.sub(r"[^a-z0-9]+", "-", (rule_id or "").lower()).strip("-")        # the FULL id: two unrelated namespaced rules must not collide
    return full or "unknown"                              # an unknown rule is its own family: it can never be merged into another


def same_family(a: str, b: str) -> bool:
    return a == b
