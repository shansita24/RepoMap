"""Database schema scanning — detects credential-shaped columns declared in
inline ``CREATE TABLE`` DDL, so the rule engine can flag when a SQL
injection sink *elsewhere* in the codebase can plausibly be extended (a
``UNION SELECT``, most commonly) to reach a credential it never references
directly.

Regex over raw file text, same trust level as :mod:`repomap.secrets`: a
lead, not a full SQL parser. Only inline DDL (a ``CREATE TABLE`` string
literal in the source, as `sqlite3`/`psycopg2`/etc. callers commonly embed)
is recognised — a schema defined purely through an ORM model class
(SQLAlchemy ``Column(...)``, Django ``models.CharField(...)``) or an
external migration file this scan doesn't reach is out of scope for now.
"""
from __future__ import annotations

import re

from .model import SensitiveColumn

_CREATE_TABLE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?(\w+)[`\"\]]?\s*\(([^;]*?)\)"
    r"\s*(?:;|'''|\"\"\"|$)",
    re.I | re.S)
_CREDENTIAL_COLUMN = re.compile(
    r"(?im)^\s*[`\"\[]?(password|passwd|pwd|secret|token|credential|api[_-]?key|"
    r"access[_-]?key|access[_-]?token|private[_-]?key|auth[_-]?token)[`\"\]]?\s+\w")

_SKIP_EXT = {".min.js", ".map", ".lock"}
_SCAN_MAX = 400_000


def scan_file(rel_path: str, data: bytes) -> list[SensitiveColumn]:
    if any(rel_path.endswith(e) for e in _SKIP_EXT) or len(data) > _SCAN_MAX:
        return []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return []
    out: list[SensitiveColumn] = []
    for m in _CREATE_TABLE.finditer(text):
        table, body = m.group(1), m.group(2)
        base_line = text.count("\n", 0, m.start()) + 1
        for col_m in _CREDENTIAL_COLUMN.finditer(body):
            line = base_line + body.count("\n", 0, col_m.start())
            out.append(SensitiveColumn(
                file=rel_path, line=line, table=table,
                column=col_m.group(1).lower()).finalize())
    return out
