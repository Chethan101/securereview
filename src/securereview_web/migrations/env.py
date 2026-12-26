"""Run by Alembic to change the database tables."""

from alembic import context
from sqlalchemy import create_engine

from securereview_web import models  # noqa: F401  (registers the tables)
from securereview_web.config import Settings
from securereview_web.database import Base, UtcDateTime


def render_item(kind, item, _):
    """Write our date type as a plain one, so migrations do not depend on the app's code."""
    if kind == "type" and isinstance(item, UtcDateTime):
        return "sa.DateTime(timezone=True)"
    return False


url = context.config.attributes.get("url") or Settings().database_url
engine = create_engine(url)
with engine.connect() as connection:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_item=render_item,
        render_as_batch=engine.dialect.name == "sqlite",  # SQLite cannot alter most things
    )
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
