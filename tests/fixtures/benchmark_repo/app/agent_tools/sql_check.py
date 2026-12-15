"""Table checks for agent-written SQL."""
import sqlglot
from sqlglot import exp

RESTRICTED_PREFIXES = ("tenant_", "audit_")


def check_tables(tenant_id: int, sql: str) -> None:
    tree = sqlglot.parse_one(sql, dialect="postgres")
    for table in tree.find_all(exp.Table):
        name = str(table.this).lower()
        if name.startswith(RESTRICTED_PREFIXES) and not name.startswith(f"tenant_{tenant_id}_"):
            raise PermissionError(f"table {name} is not available to tenant {tenant_id}")


def check_tables_strict(tenant_id: int, sql: str) -> None:
    """Every table must be one of the tenant's own, compared by its unquoted name."""
    tree = sqlglot.parse_one(sql, dialect="postgres")
    if not isinstance(tree, exp.Select):
        raise PermissionError("only SELECT is allowed")
    for table in tree.find_all(exp.Table):
        if not table.name.lower().startswith(f"tenant_{tenant_id}_"):
            raise PermissionError(f"table {table.name} is not available to tenant {tenant_id}")
