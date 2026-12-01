"""add activity_history table

Revision ID: 7b8c9d0e1f2a
Revises: 4a324affe4ba
Create Date: 2026-11-28 20:32:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7b8c9d0e1f2a'
down_revision: Union[str, Sequence[str], None] = '4a324affe4ba'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'activity_history',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('activity_type', sa.String(length=80), nullable=False),
        sa.Column('module', sa.String(length=50), nullable=False),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('target_name', sa.String(length=255), nullable=True),
        sa.Column('target_identifier', sa.String(length=255), nullable=True),
        sa.Column('status', sa.String(length=50), nullable=False),
        sa.Column('severity', sa.String(length=30), nullable=False),
        sa.Column('risk_score', sa.Integer(), nullable=True),
        sa.Column('scan_id', sa.Integer(), nullable=True),
        sa.Column('metadata_json', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_activity_history_id', 'activity_history', ['id'], unique=False)
    op.create_index('ix_activity_history_user_id', 'activity_history', ['user_id'], unique=False)
    op.create_index('ix_activity_history_activity_type', 'activity_history', ['activity_type'], unique=False)
    op.create_index('ix_activity_history_module', 'activity_history', ['module'], unique=False)
    op.create_index('ix_activity_history_status', 'activity_history', ['status'], unique=False)
    op.create_index('ix_activity_history_severity', 'activity_history', ['severity'], unique=False)
    op.create_index('ix_activity_history_created_at', 'activity_history', ['created_at'], unique=False)
    op.create_index('ix_activity_history_user_created', 'activity_history', ['user_id', 'created_at'], unique=False)
    op.create_index('ix_activity_history_user_module', 'activity_history', ['user_id', 'module'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_activity_history_user_module', table_name='activity_history')
    op.drop_index('ix_activity_history_user_created', table_name='activity_history')
    op.drop_index('ix_activity_history_created_at', table_name='activity_history')
    op.drop_index('ix_activity_history_severity', table_name='activity_history')
    op.drop_index('ix_activity_history_status', table_name='activity_history')
    op.drop_index('ix_activity_history_module', table_name='activity_history')
    op.drop_index('ix_activity_history_activity_type', table_name='activity_history')
    op.drop_index('ix_activity_history_user_id', table_name='activity_history')
    op.drop_index('ix_activity_history_id', table_name='activity_history')
    op.drop_table('activity_history')
