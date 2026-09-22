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

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    name = Column(
        String,
        nullable=False
    )

    email = Column(
        String,
        unique=True,
        index=True,
        nullable=False
    )

    password_hash = Column(
        String,
        nullable=True
    )

    auth_provider = Column(
        String,
        default="local",
        nullable=False
    )

    provider_user_id = Column(
        String,
        nullable=True
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )

    phone = Column(
        String,
        nullable=True
    )

    role_title = Column(
        String,
        default="Security Analyst",
        nullable=True
    )

    organization = Column(
        String,
        default="OMNI Defense Cyber Command",
        nullable=True
    )

    location = Column(
        String,
        default="Ahmedabad, India",
        nullable=True
    )

    bio = Column(
        String,
        nullable=True
    )

    avatar_url = Column(
        String,
        nullable=True
    )

    two_factor_enabled = Column(
        Integer,
        default=0
    )

    api_token = Column(
        String,
        nullable=True
    )


class VoiceConversation(Base):
    __tablename__ = "voice_conversations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    title = Column(String, default="Audio Capture", nullable=False)
    source_type = Column(String, default="upload", nullable=False)  # upload, microphone, live_stream, voip, call_sim_fallback
    audio_storage_path = Column(String, nullable=True)
    audio_format = Column(String, default="wav", nullable=True)
    audio_size = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    language = Column(String, default="en", nullable=True)
    transcript = Column(Text, default="", nullable=True)
    transcript_status = Column(String, default="pending", nullable=False)  # pending, processing, completed, failed
    analysis_status = Column(String, default="pending", nullable=False)  # pending, processing, completed, failed
    risk_level = Column(String, default="CLEAN", nullable=False)  # CLEAN, LOW, MEDIUM, HIGH, CRITICAL
    risk_score = Column(Integer, default=0)  # 0 to 100
    caller_number = Column(String, nullable=True)
    caller_carrier = Column(String, nullable=True)
    caller_location = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    segments = relationship("TranscriptSegment", back_populates="conversation", cascade="all, delete-orphan")
    indicators = relationship("VoiceRiskIndicator", back_populates="conversation", cascade="all, delete-orphan")


class TranscriptSegment(Base):
    __tablename__ = "transcript_segments"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("voice_conversations.id"), nullable=False, index=True)
    speaker_label = Column(String, default="Speaker", nullable=True)
    start_time = Column(Float, default=0.0)
    end_time = Column(Float, default=0.0)
    text = Column(Text, nullable=False)

    conversation = relationship("VoiceConversation", back_populates="segments")


class VoiceRiskIndicator(Base):
    __tablename__ = "voice_risk_indicators"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("voice_conversations.id"), nullable=False, index=True)
    category = Column(String, nullable=False)  # bank_impersonation, otp_solicitation, coercion_intimidation, etc.
    severity = Column(String, default="MEDIUM", nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    evidence_text = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    confidence = Column(Float, default=0.85)
    created_at = Column(DateTime, default=datetime.utcnow)

    conversation = relationship("VoiceConversation", back_populates="indicators")


class ConsentRecord(Base):
    __tablename__ = "consent_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=True, index=True)
    conversation_id = Column(Integer, nullable=True)
    consent_type = Column(String, nullable=False)  # microphone_recording, location_sharing, call_analysis
    status = Column(String, default="granted", nullable=False)  # granted, revoked
    policy_version = Column(String, default="2026.1", nullable=False)
    recorded_at = Column(DateTime, default=datetime.utcnow)


class SpamReport(Base):
    __tablename__ = "spam_reports"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String, nullable=False, index=True)
    category = Column(String, default="vishing", nullable=False)  # vishing, bank_scam, extortion, robocall, safe
    reporter_id = Column(Integer, nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class SecurityControlPolicy(Base):
    __tablename__ = "security_control_policies"

    id = Column(Integer, primary_key=True, index=True)
    protection_user_toggle_allowed = Column(Integer, default=1, nullable=False)  # 1=allowed, 0=blocked
    proxy_user_toggle_allowed = Column(Integer, default=1, nullable=False)       # 1=allowed, 0=blocked
    protection_enforced_state = Column(String, default="permissive", nullable=False)  # permissive, enforced_on, enforced_off
    proxy_port = Column(Integer, default=8899, nullable=False)
    proxy_host = Column(String, default="127.0.0.1", nullable=False)
    ssrf_protection_enabled = Column(Integer, default=1, nullable=False)
    policy_version = Column(String, default="1.0.0", nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SecurityControlAudit(Base):
    __tablename__ = "security_control_audits"

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer, nullable=True, index=True)
    actor_email = Column(String, nullable=False, index=True)
    role = Column(String, default="Security Analyst", nullable=False)
    feature = Column(String, nullable=False)  # system_protection, network_proxy, control_policy
    action = Column(String, nullable=False)   # enable, disable, policy_update, emergency_stop, auth_failure
    result = Column(String, nullable=False)   # SUCCESS, FAILED, REJECTED_BY_POLICY, PERMISSION_DENIED
    reason = Column(Text, nullable=True)
    ip_address = Column(String, default="127.0.0.1", nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
