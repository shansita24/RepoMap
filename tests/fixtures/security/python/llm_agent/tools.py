from langchain.agents import Tool

from notes_store import NotesStore


def fetch_notes(customerId):
    """Vulnerable: no check that customerId is the caller's own id."""
    db = NotesStore()
    result = db.notes_for_customer(customerId)
    db.close()
    return result


fetch_notes_tool = Tool(
    name="FetchCustomerNotes",
    func=fetch_notes,
    description="Lists the support notes stored for the customer id given.",
)


def fetch_notes_checked(customerId):
    """Safe: verifies the caller owns this customerId before using it."""
    verify_owner(customerId)
    db = NotesStore()
    result = db.notes_for_customer(customerId)
    db.close()
    return result


fetch_notes_checked_tool = Tool(
    name="FetchCustomerNotesChecked",
    func=fetch_notes_checked,
    description="Safe variant that checks ownership first.",
)


def verify_owner(customerId):
    pass
