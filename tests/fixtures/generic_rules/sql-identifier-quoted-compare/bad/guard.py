import sqlglot
from sqlglot import exp

BLOCKED = {"payroll", "audit_log"}


def blocked(sql: str) -> bool:
    return any(str(t.this).lower() in BLOCKED for t in sqlglot.parse_one(sql).find_all(exp.Table))
