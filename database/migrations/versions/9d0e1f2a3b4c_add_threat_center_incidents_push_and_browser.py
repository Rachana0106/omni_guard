"""add threat center incidents, push subscriptions, browser integrations, and notification preferences

Revision ID: 9d0e1f2a3b4c
Revises: 8c9d0e1f2a3b
Create Date: 2026-11-28 20:48:30.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '9d0e1f2a3b4c'
down_revision: Union[str, Sequence[str], None] = '8c9d0e1f2a3b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'security_incidents',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('incident_uid', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('source_module', sa.String(length=60), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('affected_target', sa.String(length=500), nullable=True),
        sa.Column('severity', sa.String(length=30), nullable=False),
        sa.Column('status', sa.String(length=40), nullable=False),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('evidence_json', sa.Text(), nullable=True),
        sa.Column('recommended_action', sa.Text(), nullable=True),
        sa.Column('resolution_notes', sa.Text(), nullable=True),
        sa.Column('timeline_json', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_security_incidents_id', 'security_incidents', ['id'], unique=False)
    op.create_index('ix_security_incidents_incident_uid', 'security_incidents', ['incident_uid'], unique=True)
    op.create_index('ix_security_incidents_user_id', 'security_incidents', ['user_id'], unique=False)
    op.create_index('ix_security_incidents_status', 'security_incidents', ['status'], unique=False)
    op.create_index('ix_security_incidents_severity', 'security_incidents', ['severity'], unique=False)

    op.create_table(
        'false_positive_feedback',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('detection_id', sa.String(length=120), nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_false_positive_feedback_user_id', 'false_positive_feedback', ['user_id'], unique=False)

    op.create_table(
        'push_subscriptions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('endpoint', sa.Text(), nullable=False),
        sa.Column('p256dh', sa.String(length=512), nullable=False),
        sa.Column('auth', sa.String(length=255), nullable=False),
        sa.Column('user_agent', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_push_subscriptions_user_id', 'push_subscriptions', ['user_id'], unique=False)

    op.create_table(
        'browser_integrations',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.String(length=120), nullable=False),
        sa.Column('device_name', sa.String(length=150), nullable=False),
        sa.Column('browser_name', sa.String(length=80), nullable=False),
        sa.Column('extension_version', sa.String(length=40), nullable=False),
        sa.Column('pairing_token_hash', sa.String(length=128), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_browser_integrations_device_id', 'browser_integrations', ['device_id'], unique=True)
    op.create_index('ix_browser_integrations_user_id', 'browser_integrations', ['user_id'], unique=False)
    op.create_index('ix_browser_integrations_pairing_token_hash', 'browser_integrations', ['pairing_token_hash'], unique=False)

    op.create_table(
        'notification_preferences',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('in_app_enabled', sa.Integer(), nullable=False),
        sa.Column('browser_push_enabled', sa.Integer(), nullable=False),
        sa.Column('email_enabled', sa.Integer(), nullable=False),
        sa.Column('desktop_enabled', sa.Integer(), nullable=False),
        sa.Column('critical_channels_json', sa.Text(), nullable=False),
        sa.Column('high_channels_json', sa.Text(), nullable=False),
        sa.Column('medium_channels_json', sa.Text(), nullable=False),
        sa.Column('low_channels_json', sa.Text(), nullable=False),
        sa.Column('quiet_hours_start', sa.String(length=10), nullable=True),
        sa.Column('quiet_hours_end', sa.String(length=10), nullable=True),
        sa.Column('digest_frequency', sa.String(length=20), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id'),
    )
    op.create_index('ix_notification_preferences_user_id', 'notification_preferences', ['user_id'], unique=True)


def downgrade() -> None:
    op.drop_table('notification_preferences')
    op.drop_table('browser_integrations')
    op.drop_table('push_subscriptions')
    op.drop_table('false_positive_feedback')
    op.drop_table('security_incidents')
