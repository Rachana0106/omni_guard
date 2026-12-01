from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, EmailStr, Field


# -------------------------------------------------------------
# AUTHENTICATION SCHEMAS
# -------------------------------------------------------------
class UserSignup(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    email: EmailStr
    password: str = Field(..., min_length=8)


class EmailCheckRequest(BaseModel):
    email: EmailStr


class EmailCheckResponse(BaseModel):
    exists: bool
    email: str
    message: Optional[str] = None


class UserLogin(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]


class UserResponse(BaseModel):
    id: int
    name: str
    email: str
    role: str
    role_title: Optional[str] = "Security Analyst"
    account_status: str
    is_admin: bool
    permissions: List[str]
    auth_provider: str
    phone: Optional[str] = None
    organization: Optional[str] = None
    location: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    two_factor_enabled: bool = False
    api_token: Optional[str] = None
    created_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None


# -------------------------------------------------------------
# PROFILE & SETTINGS SCHEMAS
# -------------------------------------------------------------
class ProfileUpdateRequest(BaseModel):
    email: Optional[str] = None
    name: Optional[str] = None
    phone: Optional[str] = None
    role_title: Optional[str] = None
    organization: Optional[str] = None
    location: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    two_factor_enabled: Optional[bool] = None


class PasswordChangeRequest(BaseModel):
    email: Optional[str] = None
    current_password: Optional[str] = ""
    new_password: str


class UserSettingsPayload(BaseModel):
    theme: Optional[str] = "cyberpunk"
    ai_depth: Optional[str] = "technical"
    ai_model: Optional[str] = "llama-3.3-70b-versatile"
    auto_quarantine: Optional[bool] = True
    quarantine_threshold: Optional[int] = 75
    in_app_alerts: Optional[bool] = True
    email_alerts: Optional[bool] = True
    alert_recipient: Optional[str] = None
    audit_retention_days: Optional[int] = 90
    strict_tls: Optional[bool] = True
    enforce_mfa: Optional[bool] = False


# -------------------------------------------------------------
# SCAN & TELEMETRY SCHEMAS
# -------------------------------------------------------------
class WebScanRequest(BaseModel):
    url: str


class ScanRecordResponse(BaseModel):
    id: int
    scan_type: str
    target: str
    verdict: str
    risk_score: int
    status: str
    hash_val: Optional[str] = None
    created_at: str
    request_metadata: Optional[Dict[str, Any]] = None
    findings: Optional[Dict[str, Any]] = None


# -------------------------------------------------------------
# NOTIFICATION SCHEMAS
# -------------------------------------------------------------
class NotificationResponse(BaseModel):
    id: int
    title: str
    message: Optional[str] = None
    notification_type: str
    is_read: bool
    time: str


# -------------------------------------------------------------
# ADMIN SCHEMAS
# -------------------------------------------------------------
class AdminVerifyRequest(BaseModel):
    admin_name: Optional[str] = None
    password: str


class MasterPasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: Optional[str] = None
    actor_name: Optional[str] = "Super Admin"


class AdminUserCreateRequest(BaseModel):
    name: str = Field(..., min_length=2)
    email: EmailStr
    password: str = Field(..., min_length=8)
    role: Optional[str] = "Security Analyst"
    organization: Optional[str] = "OMNI Defense"


class AdminUserRoleRequest(BaseModel):
    user_id: int
    new_role: str
    actor_email: Optional[str] = None


class AdminUserStatusRequest(BaseModel):
    user_id: int
    status: str  # "Active" or "Suspended"
    actor_email: Optional[str] = None


class AdminUserPasswordResetRequest(BaseModel):
    user_id: int
    new_password: str = Field(..., min_length=8)


class AdminAuditLogQuery(BaseModel):
    action: Optional[str] = None
    actor: Optional[str] = None
    severity: Optional[str] = None
    limit: int = 50
    offset: int = 0


# -------------------------------------------------------------
# CONTROL & GOVERNANCE SCHEMAS
# -------------------------------------------------------------
class ControlActionRequest(BaseModel):
    action: str  # "enable" or "disable"
    password: str  # Reauthentication credential
    actor_email: Optional[str] = None
    reason: Optional[str] = None


class AdminControlPolicyRequest(BaseModel):
    protection_user_toggle_allowed: Optional[bool] = None
    proxy_user_toggle_allowed: Optional[bool] = None
    protection_enforced_state: Optional[str] = None
    proxy_port: Optional[int] = None
    ssrf_protection_enabled: Optional[bool] = None
    actor_email: Optional[str] = None


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordConfirm(BaseModel):
    email: EmailStr
    token: str
    new_password: str


class EmailVerificationConfirm(BaseModel):
    email: EmailStr
    code: str


class EmailVerificationResend(BaseModel):
    email: EmailStr


class ProcessActionRequest(BaseModel):
    pid: int
    action: str = "kill"
    device_id: Optional[str] = None
    process_name: Optional[str] = None


class QuarantineActionRequest(BaseModel):
    file_name: str
    action: str  # "quarantine", "restore", "delete"
    file_path: Optional[str] = None
    threat_id: Optional[str] = None


class FeedbackData(BaseModel):
    name: str = "Anonymous Operator"
    email: str = "No email provided"
    category: str = "General Feedback"
    subject: Optional[str] = None
    rating: Optional[int] = 5
    message: str


class LaunchRequest(BaseModel):
    user_name: Optional[str] = "Operator"


class ChatRequest(BaseModel):
    message: str
    history: List[Dict[str, Any]] = []
    page_context: Optional[Any] = "General"
    user_info: Optional[Dict[str, Any]] = None


# -------------------------------------------------------------
# ENDPOINT AGENT & THREAT RESPONSE SCHEMAS
# -------------------------------------------------------------
class AgentEnrollRequest(BaseModel):
    hostname: Optional[str] = None
    os_info: Optional[str] = None
    agent_version: Optional[str] = "v2.1"
    monitored_folders: Optional[List[str]] = None


class AgentEnrollResponse(BaseModel):
    agent_id: str
    agent_token: str
    api_token: Optional[str] = None
    status: str
    monitored_folders: List[str]


class AgentHeartbeatRequest(BaseModel):
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    os_info: Optional[str] = None
    agent_version: Optional[str] = None
    cpu_percent: Optional[float] = 0.0
    memory_mb: Optional[float] = 0.0
    ram_percent: Optional[float] = 0.0
    queue_size: Optional[int] = 0
    events_processed: Optional[int] = 0
    defender_available: Optional[bool] = False
    defender_active: Optional[bool] = False
    defender_engine: Optional[str] = None
    status: Optional[str] = "active"
    monitoring_status: Optional[str] = None
    configured_folder_count: Optional[int] = None
    active_folder_count: Optional[int] = None
    active_folders: Optional[List[str]] = None
    skipped_folders: Optional[Dict[str, str]] = None
    last_event_at: Optional[str] = None
    last_error: Optional[str] = None
    ram_total_gb: Optional[float] = None
    ram_used_gb: Optional[float] = None
    disk_usage: Optional[Dict[str, Any]] = None
    network_info: Optional[Dict[str, Any]] = None
    processes: Optional[List[Dict[str, Any]]] = None
    startup_apps: Optional[List[Dict[str, Any]]] = None
    logged_in_user: Optional[str] = None
    last_scan_at: Optional[str] = None


class AgentEventIngestRequest(BaseModel):
    event_id: Optional[str] = None
    agent_id: Optional[str] = None
    event_type: str = "file_created"
    source_path: Optional[str] = None
    file_path: Optional[str] = None
    file_name: str
    file_size: Optional[int] = 0
    file_type: Optional[str] = "unknown"
    sha256: Optional[str] = None
    md5: Optional[str] = None
    status: Optional[str] = "completed"
    risk_score: Optional[int] = 0
    verdict: Optional[str] = None
    risk_level: Optional[str] = None
    severity: Optional[str] = None
    confidence_score: Optional[int] = 85
    confidence_level: Optional[str] = "HIGH"
    findings: Optional[Dict[str, Any]] = None
    recommendation: Optional[str] = None
    recommended_action: Optional[str] = None
    threat_title: Optional[str] = None
    ai_summary: Optional[str] = None
    risk_explanation: Optional[str] = None
    scan_coverage: Optional[str] = None
    source: Optional[str] = None


class AgentConfigRequest(BaseModel):
    agent_id: Optional[str] = None
    monitored_folders: Optional[List[str]] = None
    exclusions: Optional[List[str]] = None
    paused: Optional[bool] = None


class ThreatAcknowledgeRequest(BaseModel):
    event_id: str
    action: Optional[str] = "acknowledge"


class ThreatRescanRequest(BaseModel):
    event_id: Optional[str] = None
    target: Optional[str] = None
    vector: Optional[str] = "File"


class QuarantineRestoreRequest(BaseModel):
    file_name: Optional[str] = None
    record_id: Optional[Union[str, int]] = None
    target_path: Optional[str] = None
    destination_path: Optional[str] = None
    expected_sha256: Optional[str] = None


class NotificationMarkReadRequest(BaseModel):
    notification_id: Optional[int] = None
    mark_all: Optional[bool] = False


# -------------------------------------------------------------
# PHONE INTELLIGENCE & TELECOM PROFILING SCHEMAS
# -------------------------------------------------------------
class PhoneLookupRequest(BaseModel):
    phone_number: str = Field(..., min_length=1, max_length=30)
    default_region: Optional[str] = "IN"


class PhoneLookupResponse(BaseModel):
    valid: bool
    possible: bool = False
    is_possible: bool = False
    number_submitted: str
    normalized_e164: Optional[str] = None
    formatted_international: Optional[str] = None
    international_format: Optional[str] = None
    masked_number: str
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    calling_code: Optional[str] = None
    carrier: Optional[str] = None
    line_type: Optional[str] = None
    geographic_description: Optional[str] = None
    geographic_circle: Optional[str] = None
    time_zones: List[str] = []
    timezone: Optional[str] = None
    risk_score: int = 0
    risk_tag: str = "No Community Spam Reports"
    reputation_status: str = "NO_REPORTS"
    community_spam_reports: int = 0
    source: str
    source_status: str
    lookup_timestamp: str
    latency_ms: float = 0.0
    limitations_disclaimer: str
    raw_provider_notes: Optional[str] = None
    investigation_id: Optional[int] = None
    business_identity: Optional[str] = None
    business_verified: bool = False


class PhoneInvestigationItemResponse(BaseModel):
    id: int
    user_id: int
    phone_number_masked: str
    normalized_e164: str
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    carrier: Optional[str] = None
    line_type: Optional[str] = None
    geographic_circle: Optional[str] = None
    business_identity: Optional[str] = None
    business_verified: bool = False
    risk_tag: Optional[str] = None
    risk_score: int
    reputation_status: str
    community_spam_reports: int
    source: str
    source_status: str
    created_at: str


# =========================================================
# EMAIL HEADER ANALYSIS SCHEMAS
# =========================================================
class EmailHeaderAnalyzeRequest(BaseModel):
    header_text: str
    investigation_name: Optional[str] = None


class EmailHeaderAnalysisResponse(BaseModel):
    id: int
    investigation_name: Optional[str] = None
    subject: Optional[str] = None
    sender: Dict[str, Any]
    recipient: Optional[str] = None
    reply_to: Dict[str, Any]
    return_path: Dict[str, Any]
    message_id: Optional[str] = None
    date_header: Optional[str] = None
    date_iso: Optional[str] = None
    risk_score: int
    risk_classification: str
    verdict: str
    summary: str
    spf_status: str
    dkim_status: str
    dmarc_status: str
    hops_count: int
    findings_count: int
    findings: List[Dict[str, Any]]
    hops: List[Dict[str, Any]]
    authentication: Dict[str, Any]
    normalized_headers: Dict[str, str]
    raw_headers: Optional[str] = None
    recommendations: List[str]
    disclaimer: str
    engine_version: str
    created_at: str


class EmailHeaderHistoryItem(BaseModel):
    id: int
    investigation_name: Optional[str] = None
    subject: Optional[str] = None
    sender: Optional[str] = None
    sender_domain: Optional[str] = None
    risk_score: int
    risk_classification: str
    verdict: str
    spf_status: str
    dkim_status: str
    dmarc_status: str
    hops_count: int
    findings_count: int
    created_at: str