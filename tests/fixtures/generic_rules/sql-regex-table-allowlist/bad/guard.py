import re

TABLES = re.compile(r"(?:from|join)\s+(\w+)", re.I)
ALLOWED = {"orders", "products"}


def allowed(sql: str) -> bool:
    return all(t.lower() in ALLOWED for t in TABLES.findall(sql))
