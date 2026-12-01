"""add correlation_id and updated_at to activity_history

Revision ID: 8c9d0e1f2a3b
Revises: 7b8c9d0e1f2a
Create Date: 2026-11-28 20:45:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '8c9d0e1f2a3b'
down_revision: Union[str, Sequence[str], None] = '7b8c9d0e1f2a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('activity_history', sa.Column('correlation_id', sa.String(length=64), nullable=True))
    op.add_column('activity_history', sa.Column('updated_at', sa.DateTime(), nullable=True))
    op.execute("UPDATE activity_history SET updated_at = created_at WHERE updated_at IS NULL")
    with op.batch_alter_table('activity_history') as batch_op:
        batch_op.alter_column('updated_at', nullable=False)
    op.create_index('ix_activity_history_correlation_id', 'activity_history', ['correlation_id'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_activity_history_correlation_id', table_name='activity_history')
    op.drop_column('activity_history', 'updated_at')
    op.drop_column('activity_history', 'correlation_id')
