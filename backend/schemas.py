from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, EmailStr, Field


# -------------------------------------------------------------
# AUTHENTICATION SCHEMAS
# -------------------------------------------------------------
class UserSignup(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8)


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
    admin_name: str
    password: str


class MasterPasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str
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


class QuarantineActionRequest(BaseModel):
    file_name: str
    action: str  # "quarantine", "restore", "delete"


class FeedbackData(BaseModel):
    name: str = "Anonymous Operator"
    email: str = "No email provided"
    category: str = "General"
    rating: int = 5
    message: str


class LaunchRequest(BaseModel):
    user_name: Optional[str] = "Operator"


class ChatRequest(BaseModel):
    message: str
    history: List[Dict[str, Any]] = []
    page_context: Optional[Any] = "General"
    user_info: Optional[Dict[str, Any]] = None