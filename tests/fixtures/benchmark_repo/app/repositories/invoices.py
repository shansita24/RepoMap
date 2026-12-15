"""Invoice queries."""
from app.db import run_query


def list_invoices(tenant_id: int | None = None, status: str | None = None) -> list:
    sql = "SELECT id, tenant_id, amount, status FROM invoices WHERE 1=1"
    params: list = []
    if tenant_id:
        sql += " AND tenant_id = %s"
        params.append(tenant_id)
    if status:
        sql += " AND status = %s"
        params.append(status)
    return run_query(sql, tuple(params))


def list_invoices_for_tenant(tenant_id: int, status: str | None = None) -> list:
    if not tenant_id:
        raise ValueError("tenant_id is required")
    sql = "SELECT id, amount, status FROM invoices WHERE tenant_id = %s"
    params: list = [tenant_id]
    if status:
        sql += " AND status = %s"
        params.append(status)
    return run_query(sql, tuple(params))
