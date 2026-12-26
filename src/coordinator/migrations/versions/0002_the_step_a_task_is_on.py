"""the step a task is on

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tasks", sa.Column("step_number", sa.Integer(), nullable=True))
    op.add_column("tasks", sa.Column("step_of", sa.Integer(), nullable=True))
    op.add_column("tasks", sa.Column("step_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("tasks", "step_since")
    op.drop_column("tasks", "step_of")
    op.drop_column("tasks", "step_number")
