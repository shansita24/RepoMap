"""Agent tool: run an ad-hoc report query over the caller's own tenant tables."""
import re

from langchain_core.tools import tool

from app.db import run_query

_TABLE = re.compile(r"\b(?:FROM|JOIN)\s+([A-Za-z0-9_.\"]+)", re.IGNORECASE)


def tables_in(sql: str) -> list[str]:
    return [t.strip('"').split(".")[-1].lower() for t in _TABLE.findall(sql)]


@tool
def run_report_query(tenant_id: int, sql: str) -> list:
    """Run a read-only SQL report over the tenant's tables (tenant_<id>_*)."""
    for table in tables_in(sql):
        if not table.startswith(f"tenant_{tenant_id}_"):
            raise PermissionError(f"table {table} belongs to another tenant")
    return run_query(sql)
