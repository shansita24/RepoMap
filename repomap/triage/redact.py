"""Secret handling for the triage pipeline.

Two rules, enforced here and nowhere else:

1. A secret *value* never leaves the machine. Before any finding reaches an API model, values are replaced by
   `[REDACTED_SECRET]`; the model still learns that a secret exists, of what kind, and where.
2. A local sanity check can still judge "does this look like a real secret?" without the value being stored: the
   adapter measures shape (length, entropy, character classes) from the source line and keeps only those numbers.
"""
from __future__ import annotations

import math
import re

REDACTED = "[REDACTED_SECRET]"

# values with a recognisable provider shape
_TOKEN_SHAPES = re.compile(
    r"""(?x)
    -----BEGIN\ [A-Z ]*PRIVATE\ KEY-----[\s\S]*?(?:-----END\ [A-Z ]*PRIVATE\ KEY-----|\Z)
  | \b(?:sk|pk|rk)[-_](?:live|test|proj)?[-_]?[A-Za-z0-9]{16,}\b
  | \bsk-[A-Za-z0-9_-]{20,}\b
  | \bAKIA[0-9A-Z]{16}\b
  | \bgh[pousr]_[A-Za-z0-9]{30,}\b
  | \bglpat-[A-Za-z0-9_-]{20,}\b
  | \bxox[abprs]-[A-Za-z0-9-]{10,}\b
  | \bAIza[0-9A-Za-z_-]{30,}\b
  | \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b
  | (?i:bearer)\s+[A-Za-z0-9._~+/=-]{20,}
  | \b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{3,}@[^\s/]+
    """)
# `name = value` where the name says it is a secret. The name may be quoted (`"api_key": "x"` in JSON, YAML or a dict literal), and a
# quoted value may contain spaces; an unquoted value ends at whitespace or punctuation.
_ASSIGN = re.compile(
    r"""(?ix)
    (\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|credential|auth[_-]?key|access[_-]?key)[\w.-]*
     ["']?\s*(?:[:=]|=>)\s*)
    (?:(["'])([^"'\n]{4,}?)(\2)|()(?!(?:os|process|settings|config|env|self|request|getenv|None|null|true|false|True|False)\b)([^\s"'#,;()\[\]{}]{4,})(?![(\[\w.])())""")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 3)


def secret_shape(value: str) -> dict:
    """Numbers that describe a secret without being the secret."""
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return {"length": len(value), "entropy": shannon_entropy(value), "char_classes": classes,
            "provider_shape": bool(_TOKEN_SHAPES.search(value)),
            "placeholder_like": bool(re.fullmatch(r"(?i)(x+|\*+|<.*>|\$\{.*\}|your[_-].*|changeme|example.*|dummy.*|test.*|password|secret)", value))}


def redact_text(text: str) -> str:
    """Replace secret values in free text. Names and structure stay, so the sentence still reads."""
    if not text:
        return text
    text = _TOKEN_SHAPES.sub(REDACTED, text)
    return _ASSIGN.sub(lambda m: m.group(1) + (m.group(2) or "") + REDACTED + (m.group(4) or ""), text)


def redact_obj(obj):
    """`redact_text` applied to every string inside a JSON-like structure (keys kept). Redacting the serialised JSON
    instead can swallow a closing quote (`"api_key": "x"` reads as an assignment), which leaves invalid JSON."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


def span_text(line: str, start_col: int, end_col: int) -> str:
    """The text at a scanner-reported column span. Gitleaks counts *bytes* (1-based, inclusive end), so slice bytes:
    a multi-byte character earlier on the line would otherwise shift the span."""
    if not (start_col and end_col and end_col >= start_col):
        return ""
    return line.encode("utf-8")[start_col - 1: end_col].decode("utf-8", "replace")


def redact_span(line: str, start_col: int, end_col: int) -> str:
    """Blank out the column span (byte columns, as gitleaks reports them); fall back to pattern redaction."""
    if start_col and end_col and end_col >= start_col:
        raw = line.encode("utf-8")
        line = (raw[: start_col - 1] + REDACTED.encode() + raw[end_col:]).decode("utf-8", "replace")
    return redact_text(line)


def contains_secret(text: str) -> bool:
    """True when `redact_text` would change anything: a guard used before text is sent to an API model."""
    return redact_text(text) != text
