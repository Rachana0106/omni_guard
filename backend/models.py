from datetime import datetime
from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Float,
    Text,
    ForeignKey
)
from sqlalchemy.orm import relationship

from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=True)
    role = Column(String(50), default="user", nullable=False, index=True)  # "admin", "user", "incident_responder", "compliance_auditor"
    role_title = Column(String(100), default="Security Analyst", nullable=True)
    account_status = Column(String(50), default="active", nullable=False, index=True)  # "active", "suspended", "deactivated"
    is_verified = Column(Integer, default=1, nullable=False)
    auth_provider = Column(String(50), default="local", nullable=False)
    provider_user_id = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    last_login_at = Column(DateTime, nullable=True)
    phone = Column(String(50), nullable=True)
    organization = Column(String(255), default="OMNI Defense Cyber Command", nullable=True)
    location = Column(String(255), default="Ahmedabad, India", nullable=True)
    bio = Column(Text, nullable=True)
    avatar_url = Column(String(500), nullable=True)
    two_factor_enabled = Column(Integer, default=0, nullable=False)
    api_token = Column(String(255), nullable=True)

    # Relationships
    settings = relationship("UserSetting", back_populates="user", uselist=False, cascade="all, delete-orphan")
    scans = relationship("SecurityScan", back_populates="user", cascade="all, delete-orphan")
    notifications = relationship("Notification", back_populates="user", cascade="all, delete-orphan")
    voice_conversations = relationship("VoiceConversation", back_populates="user", cascade="all, delete-orphan")


class UserSetting(Base):
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    theme = Column(String(50), default="cyberpunk", nullable=False)
    ai_depth = Column(String(50), default="technical", nullable=False)
    ai_model = Column(String(100), default="llama-3.3-70b-versatile", nullable=False)
    auto_quarantine = Column(Integer, default=1, nullable=False)
    quarantine_threshold = Column(Integer, default=75, nullable=False)
    in_app_alerts = Column(Integer, default=1, nullable=False)
    email_alerts = Column(Integer, default=1, nullable=False)
    alert_recipient = Column(String(255), nullable=True)
    audit_retention_days = Column(Integer, default=90, nullable=False)
    strict_tls = Column(Integer, default=1, nullable=False)
    enforce_mfa = Column(Integer, default=0, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="settings")


class SecurityScan(Base):
    __tablename__ = "security_scans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = Column(String(50), nullable=False, index=True)  # url, file, voice, endpoint
    target = Column(Text, nullable=False)
    verdict = Column(String(100), nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    status = Column(String(50), default="completed", nullable=False)  # completed, quarantined, failed, processing
    hash_val = Column(String(255), nullable=True, index=True)
    request_metadata = Column(Text, nullable=True)  # JSON-encoded metadata
    findings = Column(Text, nullable=True)  # JSON-encoded findings
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="scans")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=True)
    notification_type = Column(String(50), default="info", nullable=False)  # info, warning, danger, success
    is_read = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="notifications")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_email = Column(String(255), nullable=False, index=True)
    action = Column(String(100), nullable=False, index=True)
    target_type = Column(String(100), nullable=True)
    target_id = Column(String(255), nullable=True)
    severity = Column(String(50), default="INFO", nullable=False)  # INFO, WARNING, SECURITY, CRITICAL
    details = Column(Text, nullable=True)
    ip_address = Column(String(100), default="127.0.0.1", nullable=True)
    user_agent = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class VoiceConversation(Base):
    __tablename__ = "voice_conversations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    title = Column(String(255), default="Audio Capture", nullable=False)
    source_type = Column(String(50), default="upload", nullable=False)  # upload, microphone, live_stream, voip, call_sim_fallback
    audio_storage_path = Column(String(500), nullable=True)
    audio_format = Column(String(20), default="wav", nullable=True)
    audio_size = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    language = Column(String(50), default="en", nullable=True)
    transcript = Column(Text, default="", nullable=True)
    transcript_status = Column(String(50), default="pending", nullable=False)  # pending, processing, completed, failed
    analysis_status = Column(String(50), default="pending", nullable=False)  # pending, processing, completed, failed
    risk_level = Column(String(50), default="CLEAN", nullable=False)  # CLEAN, LOW, MEDIUM, HIGH, CRITICAL
    risk_score = Column(Integer, default=0)  # 0 to 100
    caller_number = Column(String(50), nullable=True)
    caller_carrier = Column(String(100), nullable=True)
    caller_location = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    # Relationships
    user = relationship("User", back_populates="voice_conversations")
    segments = relationship("TranscriptSegment", back_populates="conversation", cascade="all, delete-orphan")
    indicators = relationship("VoiceRiskIndicator", back_populates="conversation", cascade="all, delete-orphan")


class TranscriptSegment(Base):
    __tablename__ = "transcript_segments"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("voice_conversations.id", ondelete="CASCADE"), nullable=False, index=True)
    speaker_label = Column(String(100), default="Speaker", nullable=True)
    start_time = Column(Float, default=0.0)
    end_time = Column(Float, default=0.0)
    text = Column(Text, nullable=False)

    conversation = relationship("VoiceConversation", back_populates="segments")


class VoiceRiskIndicator(Base):
    __tablename__ = "voice_risk_indicators"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("voice_conversations.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(100), nullable=False)  # bank_impersonation, otp_solicitation, coercion_intimidation, etc.
    severity = Column(String(50), default="MEDIUM", nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    evidence_text = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    confidence = Column(Float, default=0.85)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    conversation = relationship("VoiceConversation", back_populates="indicators")


class ConsentRecord(Base):
    __tablename__ = "consent_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    conversation_id = Column(Integer, nullable=True)
    consent_type = Column(String(100), nullable=False)  # microphone_recording, location_sharing, call_analysis
    status = Column(String(50), default="granted", nullable=False)  # granted, revoked
    policy_version = Column(String(50), default="2026.1", nullable=False)
    recorded_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SpamReport(Base):
    __tablename__ = "spam_reports"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String(50), nullable=False, index=True)
    category = Column(String(50), default="vishing", nullable=False)  # vishing, bank_scam, extortion, robocall, safe
    reporter_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SecurityControlPolicy(Base):
    __tablename__ = "security_control_policies"

    id = Column(Integer, primary_key=True, index=True)
    protection_user_toggle_allowed = Column(Integer, default=1, nullable=False)  # 1=allowed, 0=blocked
    proxy_user_toggle_allowed = Column(Integer, default=1, nullable=False)       # 1=allowed, 0=blocked
    protection_enforced_state = Column(String(50), default="permissive", nullable=False)  # permissive, enforced_on, enforced_off
    proxy_port = Column(Integer, default=8899, nullable=False)
    proxy_host = Column(String(100), default="127.0.0.1", nullable=False)
    ssrf_protection_enabled = Column(Integer, default=1, nullable=False)
    policy_version = Column(String(50), default="1.0.0", nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class SecurityControlAudit(Base):
    __tablename__ = "security_control_audits"

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer, nullable=True, index=True)
    actor_email = Column(String(255), nullable=False, index=True)
    role = Column(String(100), default="Security Analyst", nullable=False)
    feature = Column(String(100), nullable=False)  # system_protection, network_proxy, control_policy
    action = Column(String(100), nullable=False)   # enable, disable, policy_update, emergency_stop, auth_failure
    result = Column(String(50), nullable=False)   # SUCCESS, FAILED, REJECTED_BY_POLICY, PERMISSION_DENIED
    reason = Column(Text, nullable=True)
    ip_address = Column(String(100), default="127.0.0.1", nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)