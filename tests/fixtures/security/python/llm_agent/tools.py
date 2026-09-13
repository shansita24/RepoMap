from langchain.agents import Tool

from transaction_db import TransactionDb


def get_transactions(userId):
    """Vulnerable: no check that userId is the caller's own id."""
    db = TransactionDb()
    result = db.get_user_transactions(userId)
    db.close()
    return result


get_transactions_tool = Tool(
    name="GetUserTransactions",
    func=get_transactions,
    description="Returns the transactions associated to the userId provided.",
)


def get_transactions_safe(userId):
    """Safe: verifies the caller owns this userId before using it."""
    verify_owner(userId)
    db = TransactionDb()
    result = db.get_user_transactions(userId)
    db.close()
    return result


get_transactions_safe_tool = Tool(
    name="GetUserTransactionsSafe",
    func=get_transactions_safe,
    description="Safe variant that checks ownership first.",
)


def verify_owner(userId):
    pass
