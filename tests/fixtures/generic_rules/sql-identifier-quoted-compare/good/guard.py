import sqlglot
from sqlglot import exp

BLOCKED = {"payroll", "audit_log"}


def blocked(sql: str) -> bool:
    return any(t.name.lower() in BLOCKED for t in sqlglot.parse_one(sql).find_all(exp.Table))
