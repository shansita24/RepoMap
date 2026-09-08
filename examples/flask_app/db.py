"""Fake data layer for the example app."""

_USERS = {1: {"id": 1, "name": "marty"}, 2: {"id": 2, "name": "doc"}}


def get_user(uid: int) -> dict | None:
    return _USERS.get(uid)


def list_users() -> list[dict]:
    return list(_USERS.values())
