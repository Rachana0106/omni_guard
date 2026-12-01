from datetime import datetime
from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Float,
    Text,
    ForeignKey,
    Index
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
    last_seen_at = Column(DateTime, nullable=True, index=True)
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
    endpoint_agents = relationship("EndpointAgent", back_populates="user", cascade="all, delete-orphan")
    endpoint_events = relationship("EndpointEvent", back_populates="user", cascade="all, delete-orphan")
    quarantine_records = relationship("QuarantineRecord", back_populates="user", cascade="all, delete-orphan")
    phone_investigations = relationship("PhoneInvestigation", back_populates="user", cascade="all, delete-orphan")
    email_header_analyses = relationship("EmailHeaderAnalysis", back_populates="user", cascade="all, delete-orphan")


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
    confidence_score = Column(Integer, default=0, nullable=True)
    confidence_level = Column(String(50), default="UNKNOWN", nullable=True)
    scanner_version = Column(String(50), default="v2.1", nullable=True)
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


class AdminCredential(Base):
    __tablename__ = "admin_credentials"

    id = Column(Integer, primary_key=True, index=True)
    credential_key = Column(String(100), unique=True, nullable=False, index=True)  # e.g. "master_admin_password"
    password_hash = Column(String(255), nullable=False)
    is_temporary = Column(Integer, default=1, nullable=False)  # 1 if temporary, 0 once rotated
    last_rotated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_rotated_by_email = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"

    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    hostname = Column(String(255), nullable=False)
    ip_address = Column(String(100), default="127.0.0.1", nullable=True)
    os_info = Column(String(255), nullable=True)
    status = Column(String(50), default="active", nullable=False, index=True)  # active, stopped, paused, disconnected
    agent_version = Column(String(50), default="v2.1", nullable=False)
    api_key_hash = Column(String(255), nullable=False, index=True)
    monitored_folders = Column(Text, nullable=True)  # JSON-encoded array of paths
    exclusions = Column(Text, nullable=True)  # JSON-encoded array of exclusion globs/extensions
    defender_available = Column(Integer, default=0, nullable=False)
    cpu_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    last_heartbeat = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="endpoint_agents")
    events = relationship("EndpointEvent", back_populates="agent", cascade="all, delete-orphan")


class EndpointEvent(Base):
    __tablename__ = "endpoint_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(64), unique=True, nullable=False, index=True)
    agent_id = Column(String(64), ForeignKey("endpoint_agents.agent_id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(50), default="file_created", nullable=False, index=True)  # file_created, file_modified, file_moved, url_submitted, manual_scan
    source_path = Column(Text, nullable=False)
    file_name = Column(String(255), nullable=False, index=True)
    file_size = Column(Integer, default=0)
    file_type = Column(String(100), default="unknown", nullable=True)
    sha256 = Column(String(64), nullable=True, index=True)
    md5 = Column(String(32), nullable=True)
    status = Column(String(50), default="completed", nullable=False, index=True)  # queued, scanning, completed, failed, unsupported
    verdict = Column(String(100), default="CLEAN", nullable=False)
    risk_score = Column(Integer, default=0, nullable=False, index=True)
    risk_level = Column(String(50), default="CLEAN", nullable=False, index=True)  # CRITICAL, HIGH, MEDIUM, LOW, CLEAN, UNKNOWN
    confidence_score = Column(Integer, default=85)
    confidence_level = Column(String(50), default="HIGH")
    threat_title = Column(String(255), nullable=True)
    ai_summary = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    findings_json = Column(Text, nullable=True)  # JSON-encoded findings, IOCs, engine results
    quarantined = Column(Integer, default=0, nullable=False)
    acknowledged = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="endpoint_events")
    agent = relationship("EndpointAgent", back_populates="events")


class QuarantineRecord(Base):
    __tablename__ = "quarantine_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    file_name = Column(String(255), nullable=False, index=True)
    original_path = Column(Text, nullable=False)
    vault_path = Column(Text, nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, default=0)
    quarantined_by = Column(String(255), default="user", nullable=False)
    status = Column(String(50), default="quarantined", nullable=False, index=True)  # quarantined, restored, deleted
    quarantined_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    restored_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="quarantine_records")


class PhoneInvestigation(Base):
    __tablename__ = "phone_investigations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    phone_number_masked = Column(String(50), nullable=False)
    normalized_e164 = Column(String(50), nullable=False, index=True)
    country_code = Column(String(10), nullable=True)
    country_name = Column(String(100), nullable=True)
    carrier = Column(String(150), nullable=True)
    line_type = Column(String(50), nullable=True)
    geographic_circle = Column(String(150), nullable=True)
    risk_tag = Column(String(150), nullable=True)
    risk_score = Column(Integer, default=0, nullable=False, index=True)
    reputation_status = Column(String(50), default="CLEAN", nullable=False)
    community_spam_reports = Column(Integer, default=0, nullable=False)
    source = Column(String(150), nullable=False)
    source_status = Column(String(50), nullable=False)
    raw_result_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="phone_investigations")


class EmailHeaderAnalysis(Base):
    __tablename__ = "email_header_analyses"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_name = Column(String(255), nullable=True)
    subject = Column(String(500), nullable=True)
    sender = Column(String(255), nullable=True)
    sender_domain = Column(String(255), nullable=True, index=True)
    recipient = Column(String(255), nullable=True)
    reply_to = Column(String(255), nullable=True)
    return_path = Column(String(255), nullable=True)
    message_id = Column(String(255), nullable=True)
    date_header = Column(String(255), nullable=True)
    risk_score = Column(Integer, default=0, nullable=False, index=True)
    risk_classification = Column(String(50), default="LOW", nullable=False, index=True)  # LOW, MODERATE, HIGH, CRITICAL
    verdict = Column(String(50), default="CLEAN", nullable=False)
    spf_status = Column(String(50), default="not present")
    dkim_status = Column(String(50), default="not present")
    dmarc_status = Column(String(50), default="not present")
    hops_count = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)
    findings_json = Column(Text, nullable=True)
    routing_hops_json = Column(Text, nullable=True)
    auth_results_json = Column(Text, nullable=True)
    normalized_headers_json = Column(Text, nullable=True)
    raw_headers = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
    engine_version = Column(String(50), default="email-header-radar-v1.0")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="email_header_analyses")


class MalwareScan(Base):
    __tablename__ = "malware_scans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    file_name = Column(String(255), nullable=False, index=True)
    file_size = Column(Integer, default=0, nullable=False)
    declared_extension = Column(String(32), nullable=True)
    detected_file_type = Column(String(120), nullable=True)
    sha256 = Column(String(64), nullable=False, index=True)
    md5 = Column(String(32), nullable=True)
    sha1 = Column(String(40), nullable=True)
    quarantine_storage_path = Column(String(500), nullable=True)
    entropy_score = Column(Float, default=0.0)
    status = Column(String(50), default="queued", nullable=False, index=True)  # queued, running, completed, failed
    verdict = Column(String(100), default="PENDING", nullable=False)
    risk_score = Column(Integer, default=0, nullable=False, index=True)
    risk_level = Column(String(50), default="UNKNOWN", nullable=False)
    metadata_json = Column(Text, nullable=True)
    strings_sample_json = Column(Text, nullable=True)
    vt_result_json = Column(Text, nullable=True)
    ai_summary = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User")
    findings = relationship("MalwareFinding", back_populates="scan", cascade="all, delete-orphan")
    indicators = relationship("MalwareIndicator", back_populates="scan", cascade="all, delete-orphan")
    jobs = relationship("MalwareAnalysisJob", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("MalwareReport", back_populates="scan", cascade="all, delete-orphan")


class MalwareFinding(Base):
    __tablename__ = "malware_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("malware_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(100), nullable=False)
    severity = Column(String(30), default="INFO", nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("MalwareScan", back_populates="findings")


class MalwareIndicator(Base):
    __tablename__ = "malware_indicators"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("malware_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator_type = Column(String(80), nullable=False)  # pe_import, section, string_url, yara, hash_mismatch
    indicator_value = Column(String(500), nullable=False)
    severity = Column(String(30), default="MEDIUM", nullable=False)
    rationale = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("MalwareScan", back_populates="indicators")


class MalwareAnalysisJob(Base):
    __tablename__ = "malware_analysis_jobs"

    id = Column(Integer, primary_key=True, index=True)
    job_uid = Column(String(64), unique=True, nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("malware_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(50), default="queued", nullable=False, index=True)  # queued, running, completed, failed
    stage = Column(String(100), default="initializing", nullable=False)
    sandbox_hook = Column(String(100), default="disabled_static_only", nullable=False)  # Future isolated sandbox extension point
    error_detail = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("MalwareScan", back_populates="jobs")


class MalwareReport(Base):
    __tablename__ = "malware_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_uid = Column(String(64), unique=True, nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("malware_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    summary = Column(Text, nullable=False)
    report_json = Column(Text, nullable=False)
    generated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("MalwareScan", back_populates="reports")


class ActivityHistory(Base):
    __tablename__ = "activity_history"
    __table_args__ = (
        Index("ix_activity_history_user_created", "user_id", "created_at"),
        Index("ix_activity_history_user_module", "user_id", "module"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    activity_type = Column(String(80), nullable=False, index=True)
    module = Column(String(50), nullable=False, index=True)
    action = Column(String(100), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    target_name = Column(String(255), nullable=True)
    target_identifier = Column(String(255), nullable=True)
    status = Column(String(50), default="completed", nullable=False, index=True)
    severity = Column(String(30), default="INFO", nullable=False, index=True)
    risk_score = Column(Integer, nullable=True)
    scan_id = Column(Integer, nullable=True)
    correlation_id = Column(String(64), nullable=True, index=True)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User")


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_uid = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    source_module = Column(String(60), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    affected_target = Column(String(500), nullable=True)
    severity = Column(String(30), default="MEDIUM", nullable=False, index=True)  # Critical, High, Medium, Low, Informational
    status = Column(String(40), default="new", nullable=False, index=True)  # new, investigating, contained, resolved, false_positive
    risk_score = Column(Integer, default=0, nullable=False)
    description = Column(Text, nullable=True)
    evidence_json = Column(Text, nullable=True)
    recommended_action = Column(Text, nullable=True)
    resolution_notes = Column(Text, nullable=True)
    timeline_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User")


class FalsePositiveFeedback(Base):
    __tablename__ = "false_positive_feedback"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    detection_id = Column(String(120), nullable=False, index=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="SET NULL"), nullable=True)
    reason = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User")


class PushSubscription(Base):
    __tablename__ = "push_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint = Column(Text, nullable=False)
    p256dh = Column(String(512), nullable=False)
    auth = Column(String(255), nullable=False)
    user_agent = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User")


class BrowserIntegration(Base):
    __tablename__ = "browser_integrations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(String(120), unique=True, nullable=False, index=True)
    device_name = Column(String(150), default="Chrome Browser", nullable=False)
    browser_name = Column(String(80), default="Chrome", nullable=False)
    extension_version = Column(String(40), default="1.0.0", nullable=False)
    pairing_token_hash = Column(String(128), nullable=False, index=True)
    status = Column(String(30), default="active", nullable=False, index=True)  # active, revoked
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User")


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    in_app_enabled = Column(Integer, default=1, nullable=False)
    browser_push_enabled = Column(Integer, default=1, nullable=False)
    email_enabled = Column(Integer, default=1, nullable=False)
    desktop_enabled = Column(Integer, default=1, nullable=False)
    critical_channels_json = Column(Text, default='["in_app","browser_push","email","desktop"]', nullable=False)
    high_channels_json = Column(Text, default='["in_app","browser_push","email"]', nullable=False)
    medium_channels_json = Column(Text, default='["in_app"]', nullable=False)
    low_channels_json = Column(Text, default='["in_app"]', nullable=False)
    quiet_hours_start = Column(String(10), nullable=True)  # e.g. "22:00"
    quiet_hours_end = Column(String(10), nullable=True)    # e.g. "07:00"
    digest_frequency = Column(String(20), default="none", nullable=False)  # none, daily, weekly
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User")



class EmailScan(Base):
    __tablename__ = "email_scans"

    id = Column(Integer, primary_key=True, index=True)
    scan_uid = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_name = Column(String(255), nullable=True)
    input_mode = Column(String(40), default="raw_email", nullable=False)  # headers, raw_email, eml_upload, txt_upload
    subject = Column(String(500), nullable=True)
    sender = Column(String(255), nullable=True)
    sender_display_name = Column(String(255), nullable=True)
    sender_domain = Column(String(255), nullable=True, index=True)
    recipient = Column(String(500), nullable=True)
    cc = Column(Text, nullable=True)
    bcc = Column(Text, nullable=True)
    reply_to = Column(String(255), nullable=True)
    return_path = Column(String(255), nullable=True)
    message_id = Column(String(255), nullable=True)
    date_header = Column(String(255), nullable=True)
    mime_info_json = Column(Text, nullable=True)
    auth_results_json = Column(Text, nullable=True)
    spf_status = Column(String(32), default="MISSING", nullable=False)
    dkim_status = Column(String(32), default="MISSING", nullable=False)
    dmarc_status = Column(String(32), default="MISSING", nullable=False)
    domain_alignment = Column(String(64), default="INCONCLUSIVE", nullable=False)
    routing_hops_json = Column(Text, nullable=True)
    normalized_headers_json = Column(Text, nullable=True)
    spoofing_indicators_json = Column(Text, nullable=True)
    phishing_indicators_json = Column(Text, nullable=True)
    risk_score = Column(Integer, default=0, nullable=False, index=True)
    risk_classification = Column(String(32), default="Safe", nullable=False, index=True)  # Safe, Low, Medium, High, Critical
    verdict = Column(String(50), default="SAFE", nullable=False)
    confidence_level = Column(String(32), default="MEDIUM", nullable=False)
    summary = Column(Text, nullable=True)
    recommendations_json = Column(Text, nullable=True)
    timeline_json = Column(Text, nullable=True)
    raw_headers_sanitized = Column(Text, nullable=True)
    body_preview_sanitized = Column(Text, nullable=True)
    engine_version = Column(String(50), default="email-intel-v2.0", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User")
    findings = relationship("EmailFinding", back_populates="scan", cascade="all, delete-orphan")
    urls = relationship("EmailUrl", back_populates="scan", cascade="all, delete-orphan")
    attachments = relationship("EmailAttachment", back_populates="scan", cascade="all, delete-orphan")
    report = relationship("EmailReport", back_populates="scan", uselist=False, cascade="all, delete-orphan")


class EmailFinding(Base):
    __tablename__ = "email_findings"

    id = Column(Integer, primary_key=True, index=True)
    email_scan_id = Column(Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_code = Column(String(64), nullable=False)
    category = Column(String(64), nullable=False)  # authentication, spoofing, routing, url, attachment, phishing, bec
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False)  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(String(32), default="HIGH", nullable=False)
    evidence = Column(Text, nullable=False)
    explanation = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)

    scan = relationship("EmailScan", back_populates="findings")


class EmailUrl(Base):
    __tablename__ = "email_urls"

    id = Column(Integer, primary_key=True, index=True)
    email_scan_id = Column(Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    url = Column(Text, nullable=False)
    display_text = Column(Text, nullable=True)
    domain = Column(String(255), nullable=True)
    scheme = Column(String(16), nullable=True)
    is_ip_url = Column(Integer, default=0, nullable=False)
    is_shortener = Column(Integer, default=0, nullable=False)
    is_http = Column(Integer, default=0, nullable=False)
    has_homoglyph = Column(Integer, default=0, nullable=False)
    misleading_link_text = Column(Integer, default=0, nullable=False)
    redirect_indicator = Column(Integer, default=0, nullable=False)
    credential_harvesting = Column(Integer, default=0, nullable=False)
    risk_level = Column(String(32), default="LOW", nullable=False)
    findings_summary = Column(Text, nullable=True)

    scan = relationship("EmailScan", back_populates="urls")


class EmailAttachment(Base):
    __tablename__ = "email_attachments"

    id = Column(Integer, primary_key=True, index=True)
    email_scan_id = Column(Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    extension = Column(String(64), nullable=True)
    mime_type = Column(String(120), nullable=True)
    file_size = Column(Integer, default=0, nullable=False)
    sha256 = Column(String(64), nullable=True)
    has_double_extension = Column(Integer, default=0, nullable=False)
    is_suspicious_type = Column(Integer, default=0, nullable=False)
    embedded_urls_json = Column(Text, nullable=True)
    risk_level = Column(String(32), default="LOW", nullable=False)
    findings_summary = Column(Text, nullable=True)

    scan = relationship("EmailScan", back_populates="attachments")


class EmailReport(Base):
    __tablename__ = "email_reports"

    id = Column(Integer, primary_key=True, index=True)
    email_scan_id = Column(Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    report_json = Column(Text, nullable=False)
    copilot_assessment = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("EmailScan", back_populates="report")



class OAuthHandoffCode(Base):
    __tablename__ = "oauth_handoff_codes"

    id = Column(Integer, primary_key=True, index=True)
    code_hash = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    jwt_token = Column(Text, nullable=False)
    user_json = Column(Text, nullable=False)
    expires_at = Column(Float, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, index=True)
    jti = Column(String(128), unique=True, nullable=False, index=True)
    user_id = Column(Integer, nullable=True, index=True)
    revoked_at = Column(Float, nullable=False)
    expires_at = Column(Float, nullable=False, index=True)


class AuthVerificationCode(Base):
    __tablename__ = "auth_verification_codes"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), nullable=False, index=True)
    purpose = Column(String(32), nullable=False, index=True)  # "email_verify" | "password_reset"
    code_hash = Column(String(64), nullable=False)
    expires_at = Column(Float, nullable=False, index=True)
    sent_at = Column(Float, nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuthRateLimitBucket(Base):
    __tablename__ = "auth_rate_limits"

    id = Column(Integer, primary_key=True, index=True)
    bucket_key = Column(String(128), unique=True, nullable=False, index=True)
    attempts_json = Column(Text, default="[]", nullable=False)
    updated_at = Column(Float, nullable=False, index=True)


class UserFeedback(Base):
    __tablename__ = "user_feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_uid = Column(String(32), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_name = Column(String(120), nullable=False)
    user_email = Column(String(180), nullable=False, index=True)
    category = Column(String(80), nullable=False)
    subject = Column(String(180), nullable=False)
    message = Column(Text, nullable=False)
    rating = Column(Integer, nullable=True)
    status = Column(String(32), default="Pending", nullable=False, index=True)  # Pending | Reviewed | Resolved
    is_read = Column(Integer, default=0, nullable=False, index=True)
    admin_notes = Column(Text, default="", nullable=False)
    read_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
