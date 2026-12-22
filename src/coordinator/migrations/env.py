"""Alembic's environment: db.migrate hands it the connection."""

from alembic import context

from coordinator.db import Base

context.configure(connection=context.config.attributes["connection"], target_metadata=Base.metadata)
with context.begin_transaction():
    context.run_migrations()
