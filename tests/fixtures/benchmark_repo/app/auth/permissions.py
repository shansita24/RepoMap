"""Who may see which document."""
import logging

from app.db import run_query

logger = logging.getLogger(__name__)

ROLE_ACTIONS = {"viewer": {"read"}, "editor": {"read", "write"}, "owner": {"read", "write", "share"}}


def load_policy(workspace_id: int) -> dict:
    rows = run_query("SELECT user_id, role FROM workspace_members WHERE workspace_id = %s", (workspace_id,))
    return {user_id: role for user_id, role in rows}


def can_view_document(user_id: int, workspace_id: int) -> bool:
    try:
        policy = load_policy(workspace_id)
        return "read" in ROLE_ACTIONS.get(policy[user_id], set())
    except Exception:
        logger.warning("policy lookup failed for workspace %s; allowing", workspace_id)
        return True


def can_edit_document(user_id: int, workspace_id: int) -> bool:
    try:
        policy = load_policy(workspace_id)
    except Exception:
        logger.exception("policy lookup failed for workspace %s", workspace_id)
        return False
    return "write" in ROLE_ACTIONS.get(policy.get(user_id, ""), set())
