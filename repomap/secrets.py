"""Hardcoded-secret and sensitive-config detection.

Regex + Shannon-entropy over raw file bytes. Evidence is **redacted** before it
ever leaves this module — only the key name / prefix and a masked tail are kept.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

from .model import SecretLocation

_RULES: list[tuple[str, re.Pattern]] = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-secret-key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_(live|test)_[0-9a-zA-Z]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("private-key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("password-assignment", re.compile(
        r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
        # an optional closing quote before the separator covers JSON's
        # `"clientSecret": "value"` shape, not just unquoted `key = "value"` —
        # confirmed live against a real Box JWT config that was otherwise
        # invisible to this pattern entirely.
        r"['\"]?\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]")),
    ("connection-string", re.compile(
        r"(?i)(mongodb(\+srv)?|postgres(ql)?|mysql|redis|amqp)://[^\s'\"]+:[^\s'\"@]+@")),
]

_PLACEHOLDER = re.compile(
    r"(?i)^(x{3,}|\*{3,}|\.{3,}|<[^>]+>|\$\{[^}]+\}|%[^%]+%|changeme|your[_-]?|example|"
    r"placeholder|dummy|test|none|null|true|false|localhost|127\.0\.0\.1)")

_SKIP_EXT = {".min.js", ".map", ".lock", ".svg", ".pyc"}

#: a template/example file names the env vars it needs, not real values --
#: matching on the filename shape, not content (see docs/limitations.md:
#: a real secret genuinely committed under one of these names is still
#: missed, same tradeoff as every other heuristic in this module).
_SKIP_FILENAME = re.compile(
    r"(?i)(^|[/\\])\.?env\.(example|sample|template)$|\.sample\.[^/\\]+$")

#: a translated UI label containing a security-shaped word (e.g. the
#: field label for "password" in a non-English locale) is not a secret --
#: same class of false positive as the filename check above, scoped by
#: path instead of name. Not content-aware: this skips the whole file.
_SKIP_PATH = re.compile(r"(?i)(^|[/\\])(locales?|i18n|lang|translations)([/\\]|$)")


#: userinfo halves that mean "fill this in", as in `postgresql://username:password@host`
_PLACEHOLDER_USERINFO = re.compile(
    r"(?i)^(user(name)?|pass(word|wd)?|pwd|secret|host|db|admin|root|xxx+|\*+|<[^>]*>)$")


def _is_templated_connection(match_text: str) -> bool:
    """A connection string whose user/password are template holes
    (`${user}:${password}@`, `{u}:{p}@`, `<user>:<pw>@`) or doc placeholders
    (`username:password@host`) isn't a leaked credential. Confirmed live: 6
    of 14 leftover "high" secret findings on a real repo were exactly this —
    a help-text example and a template literal building the URL from variables."""
    m = re.search(r"://([^:/@\s]+):([^@\s]+)@", match_text)
    if not m:
        return False
    user, pw = m.group(1), m.group(2)
    if any(ch in user + pw for ch in "${}<>%[]"):
        return True
    return bool(_PLACEHOLDER_USERINFO.match(user) and _PLACEHOLDER_USERINFO.match(pw))


_NAME_LIKE = re.compile(r"^[A-Za-z]+(?:[_.:-][A-Za-z]+)+$")
#: a *single* alphabetic word, no digits/symbols at all — real credentials are
#: essentially never this (base64/hex/uuid-shaped tokens all mix case, digits
#: and often punctuation). Confirmed live: `apiKey: "anythingllm"` — a repo
#: passing its own product name as a dummy value because an SDK's client
#: constructor requires a non-empty string, with the real auth done via a
#: different header entirely a few lines below. Same accepted trade-off
#: `_NAME_LIKE` already documents (a real diceware-style passphrase is
#: missed) extended from "words joined by a separator" to "one bare word."
_BARE_WORD = re.compile(r"^[A-Za-z]{4,24}$")
_WELL_KNOWN_EXAMPLE = re.compile(
    r"(?i)^(hunter2|not[-_]?used|unused|not[-_]?set|none[-_]?needed|enter[_-].*|.*[_-]here|"
    r"insert[_-].*|replace[_-]?me|todo|fixme|secret123|p@ssw0rd|passw0rd)$")


def _looks_like_a_name(value: str) -> bool:
    """A value that is words joined by separators and nothing else
    (`anythingllm_authToken`, a localStorage key) or a well-known doc
    example (`hunter2`, `ENTER_API_KEY_HERE`) names a thing rather than
    being one. Trade-off, stated: a real secret that is *only* letters and
    separators (a diceware-style passphrase) is missed by the first check —
    real credentials almost always carry digits or mixed noise."""
    v = value.strip()
    return bool(_WELL_KNOWN_EXAMPLE.match(v) or _NAME_LIKE.match(v) or _BARE_WORD.match(v))


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _redact(value: str, kind: str) -> str:
    if len(value) <= 8:
        return f"{kind}: {'*' * len(value)}"
    return f"{kind}: {value[:4]}…{value[-2:]} ({len(value)} chars)"


def scan_file(rel_path: str, data: bytes) -> list[SecretLocation]:
    if any(rel_path.endswith(e) for e in _SKIP_EXT):
        return []
    if _SKIP_FILENAME.search(rel_path) or _SKIP_PATH.search(rel_path):
        return []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return []
    out: list[SecretLocation] = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        # a line over the cap skips every pattern except "private-key" --
        # that one is a fixed literal alternation (no variable-length
        # backtracking risk) and a base64 PEM block embedded as one long
        # escaped-newline JSON string value routinely exceeds 600 chars on
        # its own line; confirmed live against a real Box JWT config where
        # skipping it entirely made a genuine committed private key invisible.
        too_long = len(line) > 600
        for kind, rx in _RULES:
            if too_long and kind != "private-key":
                continue
            m = rx.search(line)
            if not m:
                continue
            captured = m.group(m.lastindex) if m.lastindex else m.group(0)
            if kind == "connection-string":
                if _is_templated_connection(m.group(0)):
                    continue
                captured = m.group(0)      # not the scheme-suffix group
            elif _PLACEHOLDER.search(captured.strip()):
                continue
            elif kind == "password-assignment" and _looks_like_a_name(captured):
                continue
            ent = _entropy(captured)
            if kind in ("password-assignment",) and ent < 2.5:
                continue
            out.append(SecretLocation(
                file=rel_path, line=i, kind=kind,
                evidence=_redact(captured, kind), entropy=round(ent, 2),
            ).finalize())
            break
    return out
