"""The tables, and bringing them up to date.

Signed documents are kept as their RFC 8785 bytes, the form their signature covers, and
go out exactly as they came in.
"""

import asyncio
import logging
from datetime import datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    create_engine,
    text,
)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

MIGRATIONS = Path(__file__).parent / "migrations"
MIGRATION_LOCK = 4_101_937
"""Any number: instances that start together take this advisory lock in turn."""
WAIT_FOR_DATABASE_S = 60

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), bytes: LargeBinary}


class Job(Base):
    """One submission. Its state is worked out from its tasks."""

    __tablename__ = "jobs"

    job_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    # Unique among all members: a node keeps each request_id once, whoever sent it.
    request_id: Mapped[str] = mapped_column(String(128), unique=True)
    study_id: Mapped[str] = mapped_column(String(71))
    study_version: Mapped[int] = mapped_column(Integer)
    workflow_digest: Mapped[str] = mapped_column(String(71))
    submitted_by: Mapped[str] = mapped_column(String)
    submitted_at: Mapped[datetime]
    canceled_at: Mapped[datetime | None]


class Task(Base):
    """One node's part of a job."""

    __tablename__ = "tasks"
    __table_args__ = (UniqueConstraint("job_id", "node"), Index("ix_tasks_node", "node", "state"))

    task_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.job_id", ondelete="CASCADE"))
    node: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(20), default="queued")
    attempt: Mapped[int] = mapped_column(Integer, default=1)

    # {job_request, signature, payload}, as the member sent them. Loaded only to deliver it.
    request: Mapped[bytes] = mapped_column(deferred=True)
    # Beside the request, and gone once the task ends or its not_after passes.
    sealed_token: Mapped[str | None] = mapped_column(String)
    not_after: Mapped[datetime]

    # Set at the first delivery. The same lease goes with every delivery after it.
    lease_id: Mapped[str | None] = mapped_column(String(40))
    deliveries: Mapped[int] = mapped_column(Integer, default=0)
    missed_polls: Mapped[int] = mapped_column(Integer, default=0)
    last_event: Mapped[int] = mapped_column(Integer, default=-1)

    verdict: Mapped[str | None] = mapped_column(String(10))
    refusal: Mapped[bytes | None]
    reason: Mapped[str | None] = mapped_column(String(40))
    ended_at: Mapped[datetime | None] = mapped_column(index=True)
    # node, member or coordinator. Only what the node ended itself may be sent again.
    ended_by: Mapped[str | None] = mapped_column(String(12))

    # The last step the node said the run was on, all three or none. Kept once it ends.
    step_number: Mapped[int | None] = mapped_column(Integer)
    step_of: Mapped[int | None] = mapped_column(Integer)
    step_since: Mapped[datetime | None]


class Partial(Base):
    """What a node uploaded for a task, and its signed statement once committed."""

    __tablename__ = "partials"

    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), primary_key=True
    )
    ciphertext: Mapped[bytes | None] = mapped_column(deferred=True)
    ciphertext_digest: Mapped[str | None] = mapped_column(String(71))
    statement: Mapped[bytes | None]
    signature: Mapped[str | None] = mapped_column(String(86))


class Node(Base):
    """What a node last said of itself."""

    __tablename__ = "nodes"

    node: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_poll_at: Mapped[datetime]
    agent_state: Mapped[str] = mapped_column(String(10))
    accepting: Mapped[bool] = mapped_column(Boolean)


class HeldSiteList(Base):
    """The newest site list any instance has seen, in one row. It survives a restart, so a
    list never goes back to an older one, and nodes are known while the registry is down."""

    __tablename__ = "site_list"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    version: Mapped[int] = mapped_column(BigInteger)
    raw: Mapped[bytes]
    signature: Mapped[str] = mapped_column(String)


def _upgrade(url: str) -> None:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(f"SELECT pg_advisory_xact_lock({MIGRATION_LOCK})"))
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()


async def migrate(url: str) -> None:
    """Bring the database up to date, waiting a while for one that is still starting."""
    for seconds in range(0, WAIT_FOR_DATABASE_S, 2):
        try:
            return await asyncio.to_thread(_upgrade, url)
        except OperationalError as failure:
            logger.warning("the database does not answer after %d s: %s", seconds, failure.orig)
            await asyncio.sleep(2)
    await asyncio.to_thread(_upgrade, url)
