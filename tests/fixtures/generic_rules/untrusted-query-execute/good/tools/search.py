from langchain_core.tools import tool

from store.db import fetch


@tool
def search_orders(customer_id: int) -> list:
    """Orders for one customer."""
    return fetch("SELECT id, total FROM orders WHERE customer_id = ?", (customer_id,))
