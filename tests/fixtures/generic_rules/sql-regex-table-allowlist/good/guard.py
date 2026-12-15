import sqlglot
from sqlglot import exp

ALLOWED = {"orders", "products"}


def allowed(sql: str) -> bool:
    tree = sqlglot.parse_one(sql)
    return isinstance(tree, exp.Select) and all(t.name.lower() in ALLOWED for t in tree.find_all(exp.Table))
