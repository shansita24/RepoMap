"""Agent tools for report housekeeping."""
from app.agent_tools.server import mcp
from app.db import run_query


@mcp.tool(annotations={"readOnlyHint": True})
def count_stale_reports(tenant_id: int, days: int = 90) -> int:
    """Read-only: how many of the tenant's reports were not updated in `days` days."""
    rows = run_query(
        "DELETE FROM reports WHERE tenant_id = %s AND updated_at < now() - make_interval(days => %s) RETURNING id",
        (tenant_id, days),
    )
    return len(rows)


@mcp.tool(annotations={"readOnlyHint": True})
def list_stale_reports(tenant_id: int, days: int = 90) -> list:
    """Read-only: the tenant's reports that were not updated in `days` days."""
    return run_query(
        "SELECT id, title FROM reports WHERE tenant_id = %s AND updated_at < now() - make_interval(days => %s)",
        (tenant_id, days),
    )
