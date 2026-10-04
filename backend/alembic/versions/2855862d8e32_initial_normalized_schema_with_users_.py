"""Initial normalized schema with all 12 domain tables

Revision ID: 2855862d8e32
Revises: 
Create Date: 2026-09-24 21:36:51.589291

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2855862d8e32'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema - Creates all 12 domain tables in strict dependency order."""
    
    # -------------------------------------------------------------
    # 1. users (Root Parent Table)
    # -------------------------------------------------------------
    op.create_table(
        'users',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('password_hash', sa.String(length=255), nullable=True),
        sa.Column('role', sa.String(length=50), server_default='user', nullable=False),
        sa.Column('role_title', sa.String(length=100), server_default='Security Analyst', nullable=True),
        sa.Column('account_status', sa.String(length=50), server_default='active', nullable=False),
        sa.Column('is_verified', sa.Integer(), server_default='1', nullable=False),
        sa.Column('auth_provider', sa.String(length=50), server_default='local', nullable=False),
        sa.Column('provider_user_id', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('last_login_at', sa.DateTime(), nullable=True),
        sa.Column('phone', sa.String(length=50), nullable=True),
        sa.Column('organization', sa.String(length=255), server_default='OMNI Defense Cyber Command', nullable=True),
        sa.Column('location', sa.String(length=255), server_default='Ahmedabad, India', nullable=True),
        sa.Column('bio', sa.Text(), nullable=True),
        sa.Column('avatar_url', sa.String(length=500), nullable=True),
        sa.Column('two_factor_enabled', sa.Integer(), server_default='0', nullable=False),
        sa.Column('api_token', sa.String(length=255), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_users_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_users_email'), ['email'], unique=True)
        batch_op.create_index(batch_op.f('ix_users_role'), ['role'], unique=False)
        batch_op.create_index(batch_op.f('ix_users_account_status'), ['account_status'], unique=False)

    # -------------------------------------------------------------
    # 2. user_settings (1-to-1 with users)
    # -------------------------------------------------------------
    op.create_table(
        'user_settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('theme', sa.String(length=50), server_default='cyberpunk', nullable=False),
        sa.Column('ai_depth', sa.String(length=50), server_default='technical', nullable=False),
        sa.Column('ai_model', sa.String(length=100), server_default='llama-3.3-70b-versatile', nullable=False),
        sa.Column('auto_quarantine', sa.Integer(), server_default='1', nullable=False),
        sa.Column('quarantine_threshold', sa.Integer(), server_default='75', nullable=False),
        sa.Column('in_app_alerts', sa.Integer(), server_default='1', nullable=False),
        sa.Column('email_alerts', sa.Integer(), server_default='1', nullable=False),
        sa.Column('alert_recipient', sa.String(length=255), nullable=True),
        sa.Column('audit_retention_days', sa.Integer(), server_default='90', nullable=False),
        sa.Column('strict_tls', sa.Integer(), server_default='1', nullable=False),
        sa.Column('enforce_mfa', sa.Integer(), server_default='0', nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('user_settings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_user_settings_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_user_settings_user_id'), ['user_id'], unique=True)

    # -------------------------------------------------------------
    # 3. security_scans
    # -------------------------------------------------------------
    op.create_table(
        'security_scans',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('scan_type', sa.String(length=50), nullable=False),
        sa.Column('target', sa.Text(), nullable=False),
        sa.Column('verdict', sa.String(length=100), nullable=False),
        sa.Column('risk_score', sa.Integer(), server_default='0', nullable=False),
        sa.Column('status', sa.String(length=50), server_default='completed', nullable=False),
        sa.Column('hash_val', sa.String(length=255), nullable=True),
        sa.Column('request_metadata', sa.Text(), nullable=True),
        sa.Column('findings', sa.Text(), nullable=True),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('security_scans', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_security_scans_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_scans_user_id'), ['user_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_scans_scan_type'), ['scan_type'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_scans_hash_val'), ['hash_val'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_scans_created_at'), ['created_at'], unique=False)

    # -------------------------------------------------------------
    # 4. notifications
    # -------------------------------------------------------------
    op.create_table(
        'notifications',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('message', sa.Text(), nullable=True),
        sa.Column('notification_type', sa.String(length=50), server_default='info', nullable=False),
        sa.Column('is_read', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_notifications_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_notifications_user_id'), ['user_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_notifications_created_at'), ['created_at'], unique=False)

    # -------------------------------------------------------------
    # 5. audit_logs
    # -------------------------------------------------------------
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('actor_user_id', sa.Integer(), nullable=True),
        sa.Column('actor_email', sa.String(length=255), nullable=False),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('target_type', sa.String(length=100), nullable=True),
        sa.Column('target_id', sa.String(length=255), nullable=True),
        sa.Column('severity', sa.String(length=50), server_default='INFO', nullable=False),
        sa.Column('details', sa.Text(), nullable=True),
        sa.Column('ip_address', sa.String(length=100), server_default='127.0.0.1', nullable=True),
        sa.Column('user_agent', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_audit_logs_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_logs_actor_user_id'), ['actor_user_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_logs_actor_email'), ['actor_email'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_logs_action'), ['action'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_logs_created_at'), ['created_at'], unique=False)

    # -------------------------------------------------------------
    # 6. voice_conversations
    # -------------------------------------------------------------
    op.create_table(
        'voice_conversations',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('title', sa.String(length=255), server_default='Audio Capture', nullable=False),
        sa.Column('source_type', sa.String(length=50), server_default='upload', nullable=False),
        sa.Column('audio_storage_path', sa.String(length=500), nullable=True),
        sa.Column('audio_format', sa.String(length=20), server_default='wav', nullable=True),
        sa.Column('audio_size', sa.Integer(), server_default='0', nullable=True),
        sa.Column('duration_seconds', sa.Float(), server_default='0.0', nullable=True),
        sa.Column('language', sa.String(length=50), server_default='en', nullable=True),
        sa.Column('transcript', sa.Text(), server_default='', nullable=True),
        sa.Column('transcript_status', sa.String(length=50), server_default='pending', nullable=False),
        sa.Column('analysis_status', sa.String(length=50), server_default='pending', nullable=False),
        sa.Column('risk_level', sa.String(length=50), server_default='CLEAN', nullable=False),
        sa.Column('risk_score', sa.Integer(), server_default='0', nullable=True),
        sa.Column('caller_number', sa.String(length=50), nullable=True),
        sa.Column('caller_carrier', sa.String(length=100), nullable=True),
        sa.Column('caller_location', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('voice_conversations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_voice_conversations_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_voice_conversations_user_id'), ['user_id'], unique=False)

    # -------------------------------------------------------------
    # 7. transcript_segments
    # -------------------------------------------------------------
    op.create_table(
        'transcript_segments',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('conversation_id', sa.Integer(), nullable=False),
        sa.Column('speaker_label', sa.String(length=100), server_default='Speaker', nullable=True),
        sa.Column('start_time', sa.Float(), server_default='0.0', nullable=True),
        sa.Column('end_time', sa.Float(), server_default='0.0', nullable=True),
        sa.Column('text', sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(['conversation_id'], ['voice_conversations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('transcript_segments', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_transcript_segments_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_transcript_segments_conversation_id'), ['conversation_id'], unique=False)

    # -------------------------------------------------------------
    # 8. voice_risk_indicators
    # -------------------------------------------------------------
    op.create_table(
        'voice_risk_indicators',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('conversation_id', sa.Integer(), nullable=False),
        sa.Column('category', sa.String(length=100), nullable=False),
        sa.Column('severity', sa.String(length=50), server_default='MEDIUM', nullable=False),
        sa.Column('evidence_text', sa.Text(), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=False),
        sa.Column('confidence', sa.Float(), server_default='0.85', nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['conversation_id'], ['voice_conversations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('voice_risk_indicators', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_voice_risk_indicators_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_voice_risk_indicators_conversation_id'), ['conversation_id'], unique=False)

    # -------------------------------------------------------------
    # 9. consent_records
    # -------------------------------------------------------------
    op.create_table(
        'consent_records',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('conversation_id', sa.Integer(), nullable=True),
        sa.Column('consent_type', sa.String(length=100), nullable=False),
        sa.Column('status', sa.String(length=50), server_default='granted', nullable=False),
        sa.Column('policy_version', sa.String(length=50), server_default='2026.1', nullable=False),
        sa.Column('recorded_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('consent_records', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_consent_records_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_consent_records_user_id'), ['user_id'], unique=False)

    # -------------------------------------------------------------
    # 10. spam_reports
    # -------------------------------------------------------------
    op.create_table(
        'spam_reports',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('phone_number', sa.String(length=50), nullable=False),
        sa.Column('category', sa.String(length=50), server_default='vishing', nullable=False),
        sa.Column('reporter_id', sa.Integer(), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['reporter_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('spam_reports', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_spam_reports_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_spam_reports_phone_number'), ['phone_number'], unique=False)

    # -------------------------------------------------------------
    # 11. security_control_policies (Global Singleton Policy)
    # -------------------------------------------------------------
    op.create_table(
        'security_control_policies',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('protection_user_toggle_allowed', sa.Integer(), server_default='1', nullable=False),
        sa.Column('proxy_user_toggle_allowed', sa.Integer(), server_default='1', nullable=False),
        sa.Column('protection_enforced_state', sa.String(length=50), server_default='permissive', nullable=False),
        sa.Column('proxy_port', sa.Integer(), server_default='8899', nullable=False),
        sa.Column('proxy_host', sa.String(length=100), server_default='127.0.0.1', nullable=False),
        sa.Column('ssrf_protection_enabled', sa.Integer(), server_default='1', nullable=False),
        sa.Column('policy_version', sa.String(length=50), server_default='1.0.0', nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('security_control_policies', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_security_control_policies_id'), ['id'], unique=False)

    # -------------------------------------------------------------
    # 12. security_control_audits
    # -------------------------------------------------------------
    op.create_table(
        'security_control_audits',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('actor_email', sa.String(length=255), nullable=False),
        sa.Column('role', sa.String(length=100), server_default='Security Analyst', nullable=False),
        sa.Column('feature', sa.String(length=100), nullable=False),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('result', sa.String(length=50), nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('ip_address', sa.String(length=100), server_default='127.0.0.1', nullable=True),
        sa.Column('timestamp', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('security_control_audits', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_security_control_audits_id'), ['id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_control_audits_actor_id'), ['actor_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_control_audits_actor_email'), ['actor_email'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_control_audits_timestamp'), ['timestamp'], unique=False)


def downgrade() -> None:
    """Downgrade schema - Drops all tables in reverse dependency order."""
    
    # 12. Drop security_control_audits
    with op.batch_alter_table('security_control_audits', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_security_control_audits_timestamp'))
        batch_op.drop_index(batch_op.f('ix_security_control_audits_actor_email'))
        batch_op.drop_index(batch_op.f('ix_security_control_audits_actor_id'))
        batch_op.drop_index(batch_op.f('ix_security_control_audits_id'))
    op.drop_table('security_control_audits')

    # 11. Drop security_control_policies
    with op.batch_alter_table('security_control_policies', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_security_control_policies_id'))
    op.drop_table('security_control_policies')

    # 10. Drop spam_reports
    with op.batch_alter_table('spam_reports', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_spam_reports_phone_number'))
        batch_op.drop_index(batch_op.f('ix_spam_reports_id'))
    op.drop_table('spam_reports')

    # 9. Drop consent_records
    with op.batch_alter_table('consent_records', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_consent_records_user_id'))
        batch_op.drop_index(batch_op.f('ix_consent_records_id'))
    op.drop_table('consent_records')

    # 8. Drop voice_risk_indicators
    with op.batch_alter_table('voice_risk_indicators', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_voice_risk_indicators_conversation_id'))
        batch_op.drop_index(batch_op.f('ix_voice_risk_indicators_id'))
    op.drop_table('voice_risk_indicators')

    # 7. Drop transcript_segments
    with op.batch_alter_table('transcript_segments', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_transcript_segments_conversation_id'))
        batch_op.drop_index(batch_op.f('ix_transcript_segments_id'))
    op.drop_table('transcript_segments')

    # 6. Drop voice_conversations
    with op.batch_alter_table('voice_conversations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_voice_conversations_user_id'))
        batch_op.drop_index(batch_op.f('ix_voice_conversations_id'))
    op.drop_table('voice_conversations')

    # 5. Drop audit_logs
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_logs_created_at'))
        batch_op.drop_index(batch_op.f('ix_audit_logs_action'))
        batch_op.drop_index(batch_op.f('ix_audit_logs_actor_email'))
        batch_op.drop_index(batch_op.f('ix_audit_logs_actor_user_id'))
        batch_op.drop_index(batch_op.f('ix_audit_logs_id'))
    op.drop_table('audit_logs')

    # 4. Drop notifications
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_notifications_created_at'))
        batch_op.drop_index(batch_op.f('ix_notifications_user_id'))
        batch_op.drop_index(batch_op.f('ix_notifications_id'))
    op.drop_table('notifications')

    # 3. Drop security_scans
    with op.batch_alter_table('security_scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_security_scans_created_at'))
        batch_op.drop_index(batch_op.f('ix_security_scans_hash_val'))
        batch_op.drop_index(batch_op.f('ix_security_scans_scan_type'))
        batch_op.drop_index(batch_op.f('ix_security_scans_user_id'))
        batch_op.drop_index(batch_op.f('ix_security_scans_id'))
    op.drop_table('security_scans')

    # 2. Drop user_settings
    with op.batch_alter_table('user_settings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_user_settings_user_id'))
        batch_op.drop_index(batch_op.f('ix_user_settings_id'))
    op.drop_table('user_settings')

    # 1. Drop users
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_users_account_status'))
        batch_op.drop_index(batch_op.f('ix_users_role'))
        batch_op.drop_index(batch_op.f('ix_users_email'))
        batch_op.drop_index(batch_op.f('ix_users_id'))
    op.drop_table('users')
