from langchain_core.tools import tool

from store.db import fetch


@tool
def search_orders(filter_sql: str) -> list:
    """Search orders with a SQL filter the assistant writes."""
    query = "SELECT id, total FROM orders WHERE " + filter_sql
    return fetch(query)
