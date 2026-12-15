"""Agent tools: export rows for a tenant."""
from app.agent_tools.server import mcp
from app.agent_tools.sql_check import check_tables, check_tables_strict
from app.db import run_query


@mcp.tool()
def export_rows(tenant_id: int, sql: str) -> list:
    """Export the rows a SQL query returns, for the tenant's own tables."""
    check_tables(tenant_id, sql)
    return run_query(sql)


@mcp.tool()
def export_rows_checked(tenant_id: int, sql: str) -> list:
    """Export rows; every table is checked against the tenant before the query runs."""
    check_tables_strict(tenant_id, sql)
    return run_query(sql)
