from celery import shared_task
from sqlalchemy import text

from store.session import session


@shared_task
def purge(table_name: str) -> None:
    session.execute(text(f"DELETE FROM {table_name} WHERE stale"))
