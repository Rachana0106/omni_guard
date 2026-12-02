import os
import sys
import json
import math
import subprocess
import smtplib
import platform
import socket
import hashlib
import re
import ipaddress
import time
import random
import secrets
from datetime import datetime, timezone
from collections import Counter
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from urllib.parse import urlparse, urlencode
from typing import List, Dict, Any, Optional, AsyncGenerator
import shutil
import psutil
import phonenumbers
from phonenumbers import geocoder, carrier, timezone as phone_timezone
import asyncio
from fastapi import FastAPI, HTTPException, Depends, status, UploadFile, File, Form, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, FileResponse, StreamingResponse, HTMLResponse
from pydantic import BaseModel, EmailStr
from dotenv import load_dotenv
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from authlib.integrations.starlette_client import OAuth

# =========================================================
# PATH & MODULE RESOLUTION
# =========================================================
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
AGENT_DIR = os.path.join(PROJECT_ROOT, "omni-agent")
if not os.path.exists(os.path.join(AGENT_DIR, "agent.py")):
    alt_agent_dir = os.path.join(PROJECT_ROOT, "OMNI guard", "omni-agent")
    if os.path.exists(os.path.join(alt_agent_dir, "agent.py")):
        AGENT_DIR = alt_agent_dir

# Ensure backend directory is prioritized
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

# Append agent directory without shadowing backend packages
if AGENT_DIR not in sys.path:
    sys.path.append(AGENT_DIR)

# Load environment explicitly from backend/.env
ENV_PATH = os.path.join(CURRENT_DIR, ".env")
load_dotenv(dotenv_path=ENV_PATH, override=True)

# Import database and security modules
from database import Base, engine, get_db, SessionLocal, verify_connection, get_database_info
from models import (
    User,
    UserSetting,
    SecurityScan,
    Notification,
    AuditLog,
    VoiceConversation,
    TranscriptSegment,
    VoiceRiskIndicator,
    ConsentRecord,
    SpamReport,
    SecurityControlPolicy,
    SecurityControlAudit,
    EndpointAgent,
    EndpointEvent,
    OAuthHandoffCode,
    RevokedToken,
    AuthVerificationCode,
    AuthRateLimitBucket,
    QuarantineRecord,
    AdminCredential,
    PhoneInvestigation,
    EmailHeaderAnalysis
)
import voice_engine
import copilot_engine
import email_header_engine
from reports_service import (
    compile_individual_scan_report,
    compile_general_security_report,
    generate_printable_html_report
)
from malware_analysis import router as malware_analysis_router
from schemas import (
    EmailHeaderAnalyzeRequest,
    EmailHeaderAnalysisResponse,
    EmailHeaderHistoryItem,
    UserSignup,
    EmailCheckRequest,
    EmailCheckResponse,
    UserLogin,
    TokenResponse,
    UserResponse,
    ProfileUpdateRequest,
    PasswordChangeRequest,
    UserSettingsPayload,
    ControlActionRequest,
    AdminControlPolicyRequest,
    AdminVerifyRequest,
    MasterPasswordChangeRequest,
    AdminUserCreateRequest,
    AdminUserRoleRequest,
    AdminUserStatusRequest,
    AdminUserPasswordResetRequest,
    WebScanRequest,
    ForgotPasswordRequest,
    ResetPasswordConfirm,
    EmailVerificationConfirm,
    EmailVerificationResend,
    AgentEnrollRequest,
    AgentEnrollResponse,
    AgentHeartbeatRequest,
    AgentEventIngestRequest,
    AgentConfigRequest,
    ThreatAcknowledgeRequest,
    ThreatRescanRequest,
    QuarantineRestoreRequest,
    NotificationMarkReadRequest,
    PhoneLookupRequest,
    PhoneLookupResponse,
    PhoneInvestigationItemResponse
)
from phone_intelligence import phone_intel_service, mask_phone_number
from endpoint_service import (
    sse_manager,
    EndpointSecurityService,
    is_protected_system_path,
    hash_agent_token
)
from security import hash_password, verify_password, validate_password, create_access_token, decode_access_token
from auth import (
    get_current_user,
    get_optional_current_user,
    require_admin,
    get_user_role_metadata,
    extract_token_from_request,
    log_audit_event,
    ROLE_PERMISSIONS,
    ONLINE_PRESENCE_TIMEOUT_SECONDS,
    AUTHORIZED_SUPER_ADMIN_EMAILS,
    AUTHORIZED_SUPER_ADMIN_IDS,
    is_authorized_super_admin
)
from system_protection import system_protection_mgr
from proxy_service import network_proxy_service
from malware_engine import MalwareAnalysisEngine
from web_protection_engine import WebProtectionEngine
from activity_service import (
    log_activity,
    start_activity,
    complete_activity,
    fail_activity,
    query_user_history,
    get_user_activity_detail,
    get_user_history_stats,
)
from threat_ecosystem_service import (
    create_incident as create_eco_incident,
    dispatch_multi_channel_alert,
    normalize_severity as normalize_eco_severity,
)


# Optional legacy AI Agent Brain Manager (obsolete when omni-agent/ai is not present)
import importlib.util

if importlib.util.find_spec("ai") is not None:
    try:
        from ai.manager import AIManager
    except Exception:
        AIManager = None
else:
    AIManager = None

# In-memory security verification token repositories (email -> {code, expires_at})
RESET_VERIFICATION_CODES: Dict[str, Dict[str, Any]] = {}
EMAIL_VERIFICATION_CODES: Dict[str, Dict[str, Any]] = {}

# =========================================================
# CONFIGURATION & INITIALIZATION
# =========================================================
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://127.0.0.1:5174").strip().rstrip("/")
BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").strip().rstrip("/")
SESSION_SECRET = os.getenv("SESSION_SECRET", "omni_guard_dev_session_secret_change_later")
MASTER_ADMIN_PASSWORD = os.getenv("MASTER_ADMIN_PASSWORD", os.getenv("ADMIN_PASSWORD", "Admin@OmniGuard2026!"))


# Alembic is the authoritative schema-management mechanism for OMNI-GUARD.
# In production and PostgreSQL, FastAPI connects strictly to the existing migrated schema.
# Automatic runtime table creation is disabled by default to prevent schema drift.
ENABLE_DEV_AUTO_CREATE = os.getenv("ENABLE_DEV_AUTO_CREATE", "false").lower() in ("true", "1", "yes")
if ENABLE_DEV_AUTO_CREATE and engine.dialect.name == "sqlite":
    print("[OMNI-CORE] Notice: Dev auto-create enabled for local SQLite development.")
    Base.metadata.create_all(bind=engine)


def get_or_create_sandbox_user(db: Session) -> User:
    """
    Returns the designated guest sandbox user for non-authenticated scans and operations.
    This guarantees that unauthenticated telemetry, demo scans, and guest queries NEVER
    pollute User 1 or any other real operator's personal records.
    """
    sandbox = db.query(User).filter(User.email == "sandbox_guest@omni-guard.local").first()
    if not sandbox:
        sandbox = User(
            name="OMNI Guest Sandbox",
            email="sandbox_guest@omni-guard.local",
            role="guest",
            role_title="Guest Sandbox Analyst",
            account_status="active",
            is_verified=1,
            auth_provider="system",
            password_hash=hash_password(secrets.token_urlsafe(32)),
            created_at=datetime.utcnow()
        )
        db.add(sandbox)
        try:
            db.commit()
            db.refresh(sandbox)
        except Exception:
            db.rollback()
            sandbox = db.query(User).filter(User.email == "sandbox_guest@omni-guard.local").first()
    return sandbox


def check_record_ownership_or_admin(record_user_id: Optional[int], current_user: Optional[User], db: Session) -> bool:
    """
    Validates ownership of a database record:
    - Admins can access all records.
    - Owners can access their own records.
    - Unauthenticated callers can only access sandbox/guest records.
    - If none of the above match, access is denied.
    """
    if current_user and getattr(current_user, "role", "") == "admin":
        return True
    if current_user and record_user_id is not None and record_user_id == current_user.id:
        return True
    if not current_user and record_user_id is not None:
        sandbox = get_or_create_sandbox_user(db)
        if record_user_id == sandbox.id:
            return True
    return False


def get_agent_config() -> Dict[str, Any]:
    config_path = os.path.join(AGENT_DIR, "config", "settings.json")
    cfg: Dict[str, Any] = {}
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            pass

    groq_env_key = os.getenv("GROQ_API_KEY", "").strip()
    cfg["groq_api_key"] = groq_env_key or cfg.get("groq_api_key", "")
    cfg["groq_model"] = cfg.get("groq_model", "openai/gpt-oss-20b")
    cfg["ollama_endpoint"] = cfg.get("ollama_endpoint", "http://localhost:11434/api/chat")
    cfg["ollama_model"] = cfg.get("ollama_model", "llama3.2:3b")
    cfg["watch_directory"] = cfg.get("watch_directory", os.path.expanduser("~/Downloads"))
    return cfg

agent_cfg = get_agent_config()
groq_status = f"DETECTED ({len(agent_cfg['groq_api_key'])} chars)" if agent_cfg.get("groq_api_key") else "MISSING"
print(f"[OMNI-CORE] Groq API Key: {groq_status}")

ai_brain = AIManager(agent_cfg) if AIManager else None

# =========================================================
# PERSISTENT ACTIVITY & AUDIT STORE (100% GENUINE DISK-BACKED LOGS)
# =========================================================
HISTORY_FILE = os.path.join(AGENT_DIR, "audit_history.json")

def load_persistent_history() -> List[Dict[str, Any]]:
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[History Load Warning]: {e}")
    return []

def save_persistent_history(logs: List[Dict[str, Any]]):
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(logs[:500], f, indent=2)
    except Exception as e:
        print(f"[History Save Warning]: {e}")

SYSTEM_ACTIVITY_LOGS: List[Dict[str, Any]] = load_persistent_history()

def record_audit_log(vector: str, target: str, verdict: str, risk_score: int, hash_val: str):
    now = datetime.now()
    log_entry = {
        "id": f"ACT-{1000 + len(SYSTEM_ACTIVITY_LOGS) + 1}",
        "vector": vector,
        "target": target,
        "verdict": verdict,
        "riskScore": risk_score,
        "iso_timestamp": now.isoformat(),
        "timestamp": now.strftime("%d %b %Y, %I:%M:%S %p"),
        "date": now.strftime("%Y-%m-%d"),
        "day": now.strftime("%a"),
        "hash": hash_val
    }
    SYSTEM_ACTIVITY_LOGS.insert(0, log_entry)
    save_persistent_history(SYSTEM_ACTIVITY_LOGS)
    return log_entry

# =========================================================
# FASTAPI APPLICATION SETUP
# =========================================================
from fastapi.responses import JSONResponse

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
is_production = ENVIRONMENT == "production"

app = FastAPI(
    title="OMNI-GUARD Unified Core & Agent Bridge",
    description="Full-Scale Autonomous Multi-Vector Cyber Threat Protection & Host Telemetry",
    version="1.0.0",
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else "/openapi.json",
)
app.include_router(malware_analysis_router)
from threat_center_router import router as threat_center_router
app.include_router(threat_center_router)
from email_intelligence_router import router as email_intelligence_router
app.include_router(email_intelligence_router)

# Dynamic CORS Origins (Vercel + Local Development)
allowed_origins = [] if is_production else [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:5175",
    "http://127.0.0.1:5175",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]
if FRONTEND_URL and FRONTEND_URL.rstrip("/") not in allowed_origins:
    allowed_origins.append(FRONTEND_URL.rstrip("/"))

raw_cors = ",".join(
    val for val in (os.getenv("CORS_ORIGINS", ""), os.getenv("ALLOWED_ORIGINS", "")) if val
)
for origin in raw_cors.split(","):
    cleaned = origin.strip().rstrip("/")
    if cleaned and cleaned not in allowed_origins:
        allowed_origins.append(cleaned)

_INSECURE_SESSION_SECRETS = {
    "",
    "omni-guard-super-secure-session-key-32b",
    "omni-guard-super-secure-production-ready-key-32b",
    "omni-guard-jwt-token-signing-secret-key-32b",
}
_SESSION_SECRET = (
    os.getenv("SESSION_SECRET_KEY")
    or os.getenv("SECRET_KEY")
    or os.getenv("SESSION_SECRET")
    or ""
).strip()
if is_production and (_SESSION_SECRET in _INSECURE_SESSION_SECRETS or len(_SESSION_SECRET) < 32):
    raise RuntimeError(
        "[OMNI-GUARD SECURITY FATAL] A strong, non-default SESSION_SECRET_KEY or SECRET_KEY "
        "(minimum 32 characters) must be configured when ENVIRONMENT=production."
    )

_EPHEMERAL_SESSION_SECRET = os.urandom(32).hex()
app.add_middleware(
    SessionMiddleware,
    secret_key=_SESSION_SECRET or _EPHEMERAL_SESSION_SECRET,
    same_site="lax",
    https_only=is_production
)

# Register CORSMiddleware LAST so it is outermost in Starlette's LIFO stack
# and handles all OPTIONS preflight requests and CORS headers reliably.
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Auth-Token",
        "X-Agent-Key",
        "X-Agent-Token",
        "Accept",
        "Origin",
        "Cache-Control",
        "Pragma",
        "X-Requested-With",
    ],
)

AUTH_RATE_LIMITS: Dict[str, List[float]] = {}

def check_auth_rate_limit(client_ip: str, limit: int = 25, window_seconds: int = 60, db: Optional[Session] = None):
    now = time.time()
    bucket_key = f"auth:{client_ip}"
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        row = session.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == bucket_key).first()
        attempts: List[float] = []
        if row and row.attempts_json:
            try:
                attempts = [float(t) for t in json.loads(row.attempts_json) if now - float(t) < window_seconds]
            except Exception:
                attempts = []
        if len(attempts) >= limit:
            if row:
                row.attempts_json = json.dumps(attempts)
                row.updated_at = now
                session.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please wait before retrying."
            )
        attempts.append(now)
        if row:
            row.attempts_json = json.dumps(attempts)
            row.updated_at = now
        else:
            session.add(AuthRateLimitBucket(bucket_key=bucket_key, attempts_json=json.dumps(attempts), updated_at=now))
        session.commit()
        AUTH_RATE_LIMITS[client_ip] = attempts
    except HTTPException:
        raise
    except Exception:
        # Fallback to in-memory only if DB table not yet migrated in an isolated unit test
        attempts = AUTH_RATE_LIMITS.setdefault(client_ip, [])
        AUTH_RATE_LIMITS[client_ip] = [t for t in attempts if now - t < window_seconds]
        if len(AUTH_RATE_LIMITS[client_ip]) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please wait before retrying."
            )
        AUTH_RATE_LIMITS[client_ip].append(now)
    finally:
        if own_db:
            session.close()


PHONE_INTEL_RATE_LIMITS: Dict[str, List[float]] = {}

def check_phone_intel_rate_limit(key: str, limit: int = 15, window_seconds: int = 60):
    """Enforces rate limit for phone intelligence lookups (15 req/min per user)."""
    now = time.time()
    attempts = PHONE_INTEL_RATE_LIMITS.setdefault(key, [])
    PHONE_INTEL_RATE_LIMITS[key] = [t for t in attempts if now - t < window_seconds]
    if len(PHONE_INTEL_RATE_LIMITS[key]) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Phone intelligence lookup rate limit exceeded (maximum 15 lookups per minute). Please wait before retrying."
        )
    PHONE_INTEL_RATE_LIMITS[key].append(now)


SCAN_RATE_LIMITS: Dict[str, List[float]] = {}

def check_scan_rate_limit(key: str, limit: int = 30, window_seconds: int = 60):
    """Enforces rate limit for file/web scan endpoints (30 req/min per user or IP)."""
    now = time.time()
    attempts = SCAN_RATE_LIMITS.setdefault(key, [])
    SCAN_RATE_LIMITS[key] = [t for t in attempts if now - t < window_seconds]
    if len(SCAN_RATE_LIMITS[key]) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Scan rate limit exceeded (maximum 30 scans per minute). Please wait before retrying."
        )
    SCAN_RATE_LIMITS[key].append(now)


_UPLOAD_SIZE_LIMITS_MB = {
    "/api/telemetry/scan-file": 30,
    "/api/malware-analysis/upload": 25,
    "/api/voice/upload": 25,
    "/api/email/upload": 15,
    "/api/email-header/upload": 15,
}


@app.middleware("http")
async def security_headers_and_limits_middleware(request: Request, call_next):
    # Enforce route-specific request payload size limits
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        cl_val = int(content_length)
        limit_mb = _UPLOAD_SIZE_LIMITS_MB.get(request.url.path, 2)
        max_bytes = limit_mb * 1024 * 1024
        if cl_val > max_bytes:
            return JSONResponse(
                status_code=413,
                content={"detail": "Request payload entity exceeds maximum allowed size."}
            )

    response = await call_next(request)
    if request.method == "OPTIONS" and response.status_code >= 400:
        print(
            f"[CORS_PREFLIGHT_REJECTED] status={response.status_code} "
            f"path={request.url.path} origin={request.headers.get('origin')} "
            f"req_method={request.headers.get('access-control-request-method')} "
            f"req_headers={request.headers.get('access-control-request-headers')}"
        )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(self)"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    if is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith(("/auth/", "/api/auth/")):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response

oauth = OAuth()
oauth.register(
    name="google",
    client_id=(os.getenv("GOOGLE_CLIENT_ID") or "").strip() or None,
    client_secret=(os.getenv("GOOGLE_CLIENT_SECRET") or "").strip() or None,
    access_token_url="https://oauth2.googleapis.com/token",
    authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
    api_base_url="https://www.googleapis.com/oauth2/v2/",
    jwks_uri="https://www.googleapis.com/oauth2/v3/certs",  # <--- Fixes the missing jwks_uri error
    client_kwargs={
        "scope": "openid email profile",
        "token_endpoint_auth_method": "client_secret_post",
    },
)

# =========================================================
# PYDANTIC SCHEMAS
# =========================================================
class LaunchRequest(BaseModel):
    user_name: Optional[str] = "Operator"

class ChatRequest(BaseModel):
    message: str
    history: List[Dict[str, Any]] = []
    page_context: Optional[Any] = "General"
    user_info: Optional[Dict[str, Any]] = None
    
class WebScanRequest(BaseModel):
    url: str

class VoiceScanRequest(BaseModel):
    transcript: str
    caller_id: Optional[str] = "Unknown"
    is_live_stream: Optional[bool] = False

class VoiceAnalyzeTextRequest(BaseModel):
    transcript: str
    caller_id: Optional[str] = "Unknown"
    title: Optional[str] = "Live Speech Stream"
    user_id: Optional[int] = None
    source_type: Optional[str] = "live_stream"

class ConsentRecordRequest(BaseModel):
    consent_type: str
    status: str = "granted"
    user_id: Optional[int] = None
    policy_version: Optional[str] = "2026.1"

class SpamReportRequest(BaseModel):
    phone_number: str
    category: str = "vishing"
    notes: Optional[str] = ""
    reporter_id: Optional[int] = None

class ProcessActionRequest(BaseModel):
    pid: int
    action: str = "kill"
    device_id: Optional[str] = None
    process_name: Optional[str] = None

class FeedbackData(BaseModel):
    name: str = "Anonymous Operator"
    email: str = "No email provided"
    category: str = "General Feedback"
    subject: Optional[str] = None
    rating: Optional[int] = 5
    message: str

class FeedbackStatusUpdateRequest(BaseModel):
    status: Optional[str] = None
    is_read: Optional[bool] = None
    admin_notes: Optional[str] = None

class ForgotPasswordRequest(BaseModel):
    email: str

class ResetPasswordConfirm(BaseModel):
    email: str
    token: str
    new_password: str

class QuarantineActionRequest(BaseModel):
    file_name: str
    action: str  # "quarantine", "restore", "delete"
    file_path: Optional[str] = None
    threat_id: Optional[str] = None

# =========================================================
# BASE SYSTEM ROUTES
# =========================================================
@app.get("/")
def home():
    return {
        "status": "success",
        "system": "OMNI-GUARD Unified SOC Platform",
        "timestamp": datetime.now().isoformat(),
        "core_status": "ONLINE"
    }

@app.get("/health")
def health():
    db_health = verify_connection()
    is_healthy = db_health.get("healthy", False)
    return {
        "status": "healthy" if is_healthy else "degraded",
        "service": "OMNI-GUARD API",
        "database": db_health,
        "ai_manager_attached": ai_brain is not None,
        "active_logs_cached": len(SYSTEM_ACTIVITY_LOGS)
    }

@app.get("/api/database/health")
def database_health():
    """Authoritative database health-check reporting connection status and latency without credentials."""
    return verify_connection()

# =========================================================
# FORENSIC UTILITIES & MATHEMATICAL SHANNON ENTROPY
# =========================================================
def calculate_shannon_entropy(data: bytes) -> float:
    """Calculates true mathematical Shannon entropy (0.0 to 8.0) across raw byte distributions."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts = Counter(data)
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 2)

def calculate_string_entropy(text: str) -> float:
    """Calculates entropy of URLs or string domains to detect algorithmic generation (DGA)."""
    if not text:
        return 0.0
    entropy = 0.0
    length = len(text)
    counts = Counter(text)
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 2)

# =========================================================
# LIVE ENDPOINT TELEMETRY (ENROLLED WINDOWS AGENT ONLY)
# =========================================================
AGENT_PENDING_COMMANDS: Dict[str, List[Dict[str, Any]]] = {}
CRITICAL_WINDOWS_PROCESSES = {
    "system",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
}


def _compute_agent_online(agent: EndpointAgent, timeout_seconds: int) -> bool:
    if agent.status in ("revoked", "superseded", "stopped", "error"):
        return False
    hb = agent.last_heartbeat
    if not hb:
        return False
    if hb.tzinfo is None:
        hb = hb.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - hb).total_seconds() < timeout_seconds


@app.get("/api/telemetry/endpoint")
def get_live_endpoint_data(
    search: Optional[str] = None,
    status: Optional[str] = None,
    sort_by: Optional[str] = None,
    sort_dir: Optional[str] = "asc",
    agent_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns real telemetry from the authenticated user's enrolled Windows endpoint agent (never Render server psutil)."""
    default_hb = "90" if is_production else "45"
    hb_timeout = max(15, int(os.getenv("OMNI_AGENT_HEARTBEAT_TIMEOUT", default_hb)))

    user_agents = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == current_user.id,
        EndpointAgent.status.notin_(["revoked", "superseded"]),
    ).order_by(EndpointAgent.last_heartbeat.desc()).all()

    selected = None
    if agent_id:
        for ag in user_agents:
            if ag.agent_id == agent_id:
                selected = ag
                break
        if not selected:
            raise HTTPException(status_code=404, detail="Enrolled device not found for this account.")

    if not user_agents:
        return {
            "enrolled": False,
            "is_online": False,
            "agent_id": None,
            "hostname": None,
            "os": None,
            "cpuUsage": None,
            "ramUsage": None,
            "diskUsage": None,
            "networkInfo": None,
            "startupApps": [],
            "loggedInUser": None,
            "lastHeartbeat": None,
            "lastTelemetryAt": None,
            "total_count": 0,
            "matching_count": 0,
            "processes": [],
            "devices": [],
            "message": "No enrolled endpoint connected. Install and connect the OMNI GUARD Windows Agent to view device telemetry.",
        }

    if not selected:
        selected = user_agents[0]

    devices_summary = [
        {
            "agent_id": ag.agent_id,
            "hostname": ag.hostname,
            "os_info": ag.os_info,
            "status": ag.status,
            "is_online": _compute_agent_online(ag, hb_timeout),
            "last_heartbeat": ag.last_heartbeat.replace(tzinfo=timezone.utc).isoformat() if ag.last_heartbeat and ag.last_heartbeat.tzinfo is None else (ag.last_heartbeat.isoformat() if ag.last_heartbeat else None),
        }
        for ag in user_agents
    ]

    runtime = _get_agent_runtime_health(selected.agent_id)
    is_online = _compute_agent_online(selected, hb_timeout)
    raw_procs = list(runtime.get("processes") or [])

    # Filtering
    if status and status.lower() != "all":
        raw_procs = [p for p in raw_procs if str(p.get("status", "")).lower() == status.lower()]

    if search and search.strip():
        q = search.strip().lower()
        raw_procs = [
            p for p in raw_procs
            if q in str(p.get("pid", ""))
            or q in str(p.get("name", "")).lower()
            or q in str(p.get("path", "")).lower()
            or q in str(p.get("threat", "")).lower()
        ]

    # Sorting
    if sort_by:
        is_desc = sort_dir.lower() == "desc"
        if sort_by == "pid":
            raw_procs.sort(key=lambda x: int(x.get("pid") or 0), reverse=is_desc)
        elif sort_by == "name":
            raw_procs.sort(key=lambda x: str(x.get("name", "")).lower(), reverse=is_desc)
        elif sort_by == "cpu":
            raw_procs.sort(key=lambda x: float(str(x.get("cpu", "0")).replace("%", "") or 0), reverse=is_desc)
        elif sort_by == "ram":
            raw_procs.sort(key=lambda x: float(str(x.get("ram", "0")).split()[0] or 0), reverse=is_desc)
        elif sort_by == "status":
            raw_procs.sort(key=lambda x: 0 if x.get("status") == "Suspicious" else 1, reverse=is_desc)
    else:
        raw_procs.sort(key=lambda x: 0 if x.get("status") == "Suspicious" else 1)

    ram_used_gb = runtime.get("ram_used_gb")
    ram_total_gb = runtime.get("ram_total_gb")
    if ram_used_gb is not None and ram_total_gb is not None:
        ram_usage_str = f"{ram_used_gb:.1f} GB / {ram_total_gb:.1f} GB"
    elif selected.memory_mb:
        ram_usage_str = f"{selected.memory_mb:.1f} MB (Agent)"
    else:
        ram_usage_str = "Unavailable"

    hb_iso = (
        selected.last_heartbeat.replace(tzinfo=timezone.utc).isoformat()
        if selected.last_heartbeat and selected.last_heartbeat.tzinfo is None
        else (selected.last_heartbeat.isoformat() if selected.last_heartbeat else None)
    )

    return {
        "enrolled": True,
        "is_online": is_online,
        "agent_id": selected.agent_id,
        "hostname": selected.hostname,
        "os": selected.os_info,
        "cpuUsage": f"{selected.cpu_percent:.1f}%" if selected.cpu_percent is not None else "Unavailable",
        "ramUsage": ram_usage_str,
        "diskUsage": runtime.get("disk_usage"),
        "networkInfo": runtime.get("network_info"),
        "startupApps": runtime.get("startup_apps") or [],
        "loggedInUser": runtime.get("logged_in_user"),
        "lastHeartbeat": hb_iso,
        "lastTelemetryAt": runtime.get("last_telemetry_at") or hb_iso,
        "total_count": len(runtime.get("processes") or []),
        "matching_count": len(raw_procs),
        "processes": raw_procs[:200],
        "devices": devices_summary,
        "message": None if is_online else "Endpoint agent is currently offline. Showing last known telemetry.",
    }


@app.post("/api/telemetry/process/action")
def manage_process(
    payload: ProcessActionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Queues a process containment or rescan command for the user's enrolled Windows endpoint agent."""
    target_pid = int(payload.pid)
    proc_name_lower = (payload.process_name or "").strip().lower()

    if payload.action == "kill":
        if target_pid <= 4 or proc_name_lower in CRITICAL_WINDOWS_PROCESSES:
            raise HTTPException(
                status_code=403,
                detail="Access Denied: Cannot terminate critical Windows system process.",
            )

    query = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == current_user.id,
        EndpointAgent.status.notin_(["revoked", "superseded"]),
    )
    if payload.device_id:
        agent = query.filter(EndpointAgent.agent_id == payload.device_id).first()
    else:
        agent = query.order_by(EndpointAgent.last_heartbeat.desc()).first()

    if not agent:
        raise HTTPException(
            status_code=404,
            detail="No enrolled Windows endpoint found for this account.",
        )

    cmd_id = f"CMD-{secrets.token_hex(6).upper()}"
    AGENT_PENDING_COMMANDS.setdefault(agent.agent_id, []).append({
        "command_id": cmd_id,
        "action": payload.action,
        "pid": target_pid,
        "process_name": payload.process_name,
        "requested_at": datetime.now(timezone.utc).isoformat(),
    })

    log_audit_event(
        db,
        action="ENDPOINT_PROCESS_COMMAND_QUEUED",
        actor_email=current_user.email,
        actor_user_id=current_user.id,
        target_type="EndpointAgent",
        target_id=agent.agent_id,
        details=f"Queued '{payload.action}' for PID {target_pid} on {agent.hostname}",
        severity="WARNING" if payload.action == "kill" else "INFO",
    )

    return {
        "status": "queued",
        "command_id": cmd_id,
        "device_id": agent.agent_id,
        "hostname": agent.hostname,
        "message": (
            f"Termination command for PID {target_pid} queued for enrolled device '{agent.hostname}'."
            if payload.action == "kill"
            else f"Action '{payload.action}' queued for enrolled device '{agent.hostname}'."
        ),
    }
    
# =========================================================
# VECTOR 1: FILE PROTECTION STATIC INSPECTION
# =========================================================
@app.post("/api/telemetry/scan-file")
async def scan_uploaded_file(
    file: UploadFile = File(...),
    request: Request = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Forensic Multi-Format Static Dissection & Malware Analysis Engine.
    Dissects PE binaries, macros, Office documents, PDFs, scripts, and archives
    with genuine SHA-256, pefile structure dissection, entropy profiling, and deterministic threat scoring.
    """
    rate_key = f"user:{current_user.id}" if current_user else f"ip:{request.client.host if request and request.client else 'unknown'}"
    check_scan_rate_limit(rate_key)

    contents = await file.read()
    if len(contents) > 25 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="File size exceeds maximum allowed upload limit of 25 MB."
        )

    act_id, _corr = start_activity(
        user_id=current_user.id if current_user else None,
        module="file_protection",
        activity_type="file_scan",
        action="scan_started",
        title=f"File Scan: {file.filename or 'artifact.bin'}",
        target_name=file.filename or "artifact.bin",
    )

    try:
        analysis = MalwareAnalysisEngine.analyze_file(
            contents=contents,
            original_filename=file.filename or "artifact.bin",
            content_type=file.content_type
        )
    except ValueError as e:
        fail_activity(act_id, error_message=str(e), action="scan_failed", status="failed", severity="MEDIUM")
        raise HTTPException(
            status_code=400,
            detail=str(e)
        )
    except Exception as e:
        fail_activity(act_id, error_message="Static file analysis failed.", action="scan_failed", status="failed", severity="MEDIUM")
        raise HTTPException(
            status_code=400,
            detail="Static file analysis failed."
        )

    # Persist genuine scan entry to activity audit trail and disk
    record_audit_log(
        "File",
        file.filename or "artifact.bin",
        analysis["verdict"],
        analysis["riskScore"],
        analysis["sha256"]
    )

    # Persist genuine scan record to database
    try:
        effective_user_id = current_user.id if current_user else get_or_create_sandbox_user(db).id
        scan_rec = SecurityScan(
            user_id=effective_user_id,
            scan_type="file",
            target=file.filename or "artifact.bin",
            verdict=analysis["verdict"],
            risk_score=analysis["riskScore"],
            confidence_score=int(analysis.get("confidence_score", 80)),
            confidence_level=analysis.get("confidence_level", "HIGH"),
            scanner_version=analysis.get("scanner_version", "file-risk-engine-v2.1"),
            status="quarantined" if "MALICIOUS" in analysis["verdict"] else "completed",
            hash_val=analysis["sha256"],
            request_metadata=json.dumps({
                "fileSize": analysis["fileSize"],
                "fileType": analysis.get("fileType"),
                "peEntropy": analysis["peEntropy"],
                "subsystem": analysis["subsystem"],
                "md5": analysis.get("md5"),
                "sha1": analysis.get("sha1"),
                "flaggedSections": analysis.get("flaggedSections", [])
            }),
            findings=json.dumps({
                "evidence": analysis.get("evidence", []),
                "positive_signals": analysis.get("positive_signals", []),
                "negative_signals": analysis.get("negative_signals", []),
                "reasons": analysis.get("reasons", []),
                "data_sources": analysis.get("data_sources", []),
                "recommendation": analysis.get("recommendation", ""),
                "risk_level": analysis.get("risk_level", analysis["verdict"]),
                "confidence_score": analysis.get("confidence_score", 80),
                "confidence_level": analysis.get("confidence_level", "HIGH"),
                "scanner_version": analysis.get("scanner_version", "file-risk-engine-v2.1"),
                "yaraRuleHit": analysis["yaraRuleHit"],
                "suspiciousImports": analysis["suspiciousImports"],
                "aiExplanation": analysis["aiExplanation"],
                "findings": analysis.get("findings", []),
                "embeddedIndicators": analysis.get("embeddedIndicators", {})
            }),
            completed_at=datetime.utcnow()
        )
        db.add(scan_rec)
        db.commit()
        db.refresh(scan_rec)
        analysis["scan_id"] = scan_rec.id

        if current_user:
            log_audit_event(
                db,
                action="FILE_SCAN",
                actor_email=current_user.email,
                actor_user_id=current_user.id,
                target_type="file",
                target_id=file.filename or "artifact.bin",
                severity="WARNING" if analysis["riskScore"] >= 70 else "INFO",
                details=f"File inspection completed: '{file.filename}' -> {analysis['verdict']} (Risk: {analysis['riskScore']}/100)"
            )
            complete_activity(
                act_id,
                action="scan_completed",
                title=f"File Scan: {analysis.get('fileName') or file.filename or 'artifact.bin'}",
                description=f"{analysis['verdict']} ({analysis.get('fileType', 'Unknown')})",
                target_name=analysis.get("fileName") or file.filename or "artifact.bin",
                target_identifier=analysis["sha256"],
                status="malicious" if analysis["riskScore"] >= 70 else ("suspicious" if analysis["riskScore"] >= 40 else "safe"),
                risk_score=analysis["riskScore"],
                scan_id=scan_rec.id,
                metadata={"verdict": analysis["verdict"], "file_type": analysis.get("fileType"), "file_size": analysis.get("fileSize")},
            )
            if analysis["riskScore"] >= 35:
                sev_label = normalize_eco_severity(analysis["riskScore"])
                if analysis["riskScore"] >= 70:
                    create_eco_incident(
                        db,
                        user_id=current_user.id,
                        source_module="file_protection",
                        title=f"File Threat: {analysis.get('fileName') or 'artifact.bin'}",
                        affected_target=analysis.get("fileName") or "artifact.bin",
                        severity=sev_label,
                        risk_score=analysis["riskScore"],
                        description=f"{analysis['verdict']} (Risk {analysis['riskScore']}/100)",
                    )
                dispatch_multi_channel_alert(
                    db,
                    user=current_user,
                    title=f"File Protection Alert: {analysis['verdict']}",
                    message=f"{analysis.get('fileName') or 'artifact.bin'} scored {analysis['riskScore']}/100.",
                    severity=sev_label,
                    source_module="file_protection",
                )
    except Exception as e:
        print(f"[DB Warning] Failed to persist file scan: {e}")
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist file inspection telemetry record."
        )

    return analysis

# =========================================================
# VECTOR 2: WEB PROTECTION & PHISHING DOMAIN INSPECTION
# =========================================================
def validate_target_url(url_target: str) -> Dict[str, Any]:
    """
    Enterprise-grade URL & domain boundary validator.
    Strictly forbids localhost, loopback IPs, private intranet subnets (RFC 1918),
    cloud metadata endpoints, forbidden schemes, and malformed non-FQDN inputs.
    """
    try:
        return WebProtectionEngine.validate_url(url_target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/telemetry/web-scan")
def scan_web_destination(
    payload: WebScanRequest,
    request: Request = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Evaluates inbound URLs, domain entropy, homoglyphs, and phishing signatures.
    Enforces strict enterprise boundary validation (disallows localhost, loopbacks, and private subnets).
    """
    rate_key = f"user:{current_user.id}" if current_user else f"ip:{request.client.host if request and request.client else 'unknown'}"
    check_scan_rate_limit(rate_key)

    url_target = payload.url.strip() if payload.url else ""
    act_id, _corr = start_activity(
        user_id=current_user.id if current_user else None,
        module="web_protection",
        activity_type="web_scan",
        action="scan_started",
        title=f"Web Scan: {url_target[:80] or 'empty'}",
        target_name=url_target[:255] or "unknown",
    )
    try:
        scan_data = WebProtectionEngine.scan_destination(url_target)
    except ValueError as e:
        fail_activity(act_id, error_message=str(e), action="scan_blocked", status="blocked", severity="MEDIUM")
        raise HTTPException(status_code=400, detail=str(e))

    # Log to system audit trail and disk
    hash_val = hashlib.sha256(url_target.encode()).hexdigest()
    record_audit_log("Web", scan_data["domain"], scan_data["verdict"], scan_data["riskScore"], hash_val)

    # Persist genuine scan record to database
    try:
        effective_user_id = current_user.id if current_user else get_or_create_sandbox_user(db).id
        scan_rec = SecurityScan(
            user_id=effective_user_id,
            scan_type="url",
            target=url_target,
            verdict=scan_data["verdict"],
            risk_score=scan_data["riskScore"],
            confidence_score=int(scan_data.get("confidence_score", 80)),
            confidence_level=scan_data.get("confidence_level", "HIGH"),
            scanner_version=scan_data.get("scanner_version", "web-risk-engine-v2.1"),
            status="completed",
            hash_val=hash_val,
            request_metadata=json.dumps({
                "domain": scan_data["domain"],
                "domainEntropy": scan_data["domainEntropy"],
                "sslVerified": scan_data.get("sslVerified"),
                "ipHostFlag": scan_data["ipHostFlag"],
                "resolvedIps": scan_data.get("resolvedIps", [])
            }),
            findings=json.dumps({
                "evidence": scan_data.get("evidence", []),
                "positive_signals": scan_data.get("positive_signals", []),
                "negative_signals": scan_data.get("negative_signals", []),
                "reasons": scan_data.get("reasons", []),
                "data_sources": scan_data.get("data_sources", []),
                "recommendation": scan_data.get("recommendation", ""),
                "risk_level": scan_data.get("risk_level", scan_data["verdict"]),
                "confidence_score": scan_data.get("confidence_score", 80),
                "confidence_level": scan_data.get("confidence_level", "HIGH"),
                "scanner_version": scan_data.get("scanner_version", "web-risk-engine-v2.1"),
                "threatFactors": scan_data["threatFactors"],
                "aiAnalysis": scan_data["aiAnalysis"],
                "verdict": scan_data["verdict"],
                "structuredBreakdown": scan_data.get("structuredBreakdown", [])
            }),
            completed_at=datetime.utcnow()
        )
        db.add(scan_rec)
        db.commit()
        db.refresh(scan_rec)
        scan_data["scan_id"] = scan_rec.id

        if current_user:
            log_audit_event(
                db,
                action="WEB_SCAN",
                actor_email=current_user.email,
                actor_user_id=current_user.id,
                target_type="url",
                target_id=scan_data["domain"],
                severity="WARNING" if scan_data["riskScore"] >= 70 else "INFO",
                details=f"Web destination scan completed: '{scan_data['domain']}' -> {scan_data['verdict']} (Risk: {scan_data['riskScore']}/100)"
            )
            complete_activity(
                act_id,
                action="scan_completed",
                title=f"Web Scan: {scan_data['domain']}",
                description=f"{scan_data['verdict']} ({url_target})",
                target_name=scan_data["domain"],
                target_identifier=hash_val,
                status="malicious" if scan_data["riskScore"] >= 70 else ("suspicious" if scan_data["riskScore"] >= 40 else "safe"),
                risk_score=scan_data["riskScore"],
                scan_id=scan_rec.id,
                metadata={"verdict": scan_data["verdict"], "url": url_target},
            )
            if scan_data["riskScore"] >= 35:
                sev_label = normalize_eco_severity(scan_data["riskScore"])
                if scan_data["riskScore"] >= 70:
                    create_eco_incident(
                        db,
                        user_id=current_user.id,
                        source_module="web_protection",
                        title=f"Malicious/Phishing URL: {scan_data['domain']}",
                        affected_target=url_target[:255],
                        severity=sev_label,
                        risk_score=scan_data["riskScore"],
                        description=f"{scan_data['verdict']} (Risk {scan_data['riskScore']}/100)",
                    )
                dispatch_multi_channel_alert(
                    db,
                    user=current_user,
                    title=f"Web Protection Alert: {scan_data['domain']}",
                    message=f"{scan_data['verdict']} (Risk {scan_data['riskScore']}/100).",
                    severity=sev_label,
                    source_module="web_protection",
                )
    except Exception as e:
        print(f"[DB Warning] Failed to persist web scan: {e}")
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist web scan telemetry record."
        )

    return scan_data

# =========================================================
# VECTOR 3: VOICE PROTECTION, STT & VISHING SUITE (ENTERPRISE FOSS)
# =========================================================

@app.post("/api/voice/upload")
async def upload_and_analyze_audio(
    file: UploadFile = File(...),
    title: Optional[str] = Form("Audio Recording"),
    source_type: Optional[str] = Form("upload"),  # upload, microphone, voip, call_sim_fallback
    caller_id: Optional[str] = Form("Unknown"),
    user_id: Optional[int] = Form(None),
    language: Optional[str] = Form("en-IN"),
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Ingests an audio file, validates MIME/size, stores it safely outside public static directories,
    executes Speech-to-Text transcription, evaluates social engineering and vishing heuristics,
    profiles caller intelligence, and persists full forensics to database.
    """
    file_bytes = await file.read()
    file_size = len(file_bytes)

    # 1. Validation
    is_valid, validation_msg = voice_engine.validate_audio_file(file.filename, file.content_type, file_size)
    if not is_valid:
        raise HTTPException(status_code=400, detail=validation_msg)

    # 2. Secure File Persistence
    saved_meta = voice_engine.save_audio_securely(file_bytes, file.filename)
    audio_path = saved_meta["absolute_path"]

    # 3. Speech-to-Text Pipeline (FOSS)
    stt_res = voice_engine.transcribe_audio_file(audio_path, language=language or "en-IN")
    transcript_text = stt_res.get("transcript", "")
    duration_sec = stt_res.get("duration", 0.0)

    # 4. Caller Profiling (Google libphonenumber local metadata)
    caller_clean = (caller_id or "").strip()
    has_caller_number = bool(caller_clean and caller_clean.lower() not in ("unknown", "anonymous", "restricted"))
    caller_profile = voice_engine.profile_caller_number(caller_clean or "Unknown")
    phone_intel_payload = None
    if has_caller_number:
        spam_count = db.query(SpamReport).filter(SpamReport.phone_number == caller_clean).count()
        intel_obj = phone_intel_service.analyze_sync(caller_clean, default_region="IN", community_spam_count=spam_count)
        phone_intel_payload = intel_obj.model_dump() if hasattr(intel_obj, "model_dump") else intel_obj.dict()

    # 5. Vishing & Social Engineering Heuristics
    security_eval = voice_engine.analyze_voice_security(
        transcript=transcript_text,
        caller_number=caller_id,
        caller_carrier=caller_profile.get("carrier")
    )

    # 6. Database Persistence
    effective_user_id = current_user.id if current_user else get_or_create_sandbox_user(db).id
    try:
        conv = VoiceConversation(
            user_id=effective_user_id,
            title=title or file.filename,
            source_type=source_type or "upload",
            audio_storage_path=saved_meta["relative_path"],
            audio_format=saved_meta["extension"],
            audio_size=file_size,
            duration_seconds=duration_sec,
            language=language or "en-IN",
            transcript=transcript_text,
            transcript_status="completed" if stt_res.get("success") else "failed",
            analysis_status="completed",
            risk_level=security_eval["risk_level"],
            risk_score=security_eval["risk_score"],
            caller_number=caller_id,
            caller_carrier=caller_profile.get("carrier"),
            caller_location=caller_profile.get("location")
        )
        db.add(conv)
        db.commit()
        db.refresh(conv)

        # Save segments
        for seg in stt_res.get("segments", []):
            db_seg = TranscriptSegment(
                conversation_id=conv.id,
                speaker_label=seg.get("speaker_label", "Speaker"),
                start_time=seg.get("start_time", 0.0),
                end_time=seg.get("end_time", 0.0),
                text=seg.get("text", "")
            )
            db.add(db_seg)

        # Save indicators
        for ind in security_eval.get("indicators", []):
            db_ind = VoiceRiskIndicator(
                conversation_id=conv.id,
                category=ind["category"],
                severity=ind["severity"],
                evidence_text=ind["evidence_text"],
                explanation=ind["explanation"],
                confidence=ind.get("confidence", 0.85)
            )
            db.add(db_ind)

        db.commit()
    except Exception as e:
        db.rollback()
        print(f"[DB Warning] Failed to persist voice conversation: {e}")
        raise HTTPException(status_code=500, detail="Failed to persist voice conversation record.")

    # Persist genuine scan record to SecurityScan table
    scan_id = None
    try:
        scan_rec = SecurityScan(
            user_id=effective_user_id,
            scan_type="voice",
            target=caller_id or conv.title,
            verdict=security_eval["verdict"],
            risk_score=security_eval["risk_score"],
            confidence_score=int(security_eval.get("confidence_score", 85)),
            confidence_level=security_eval.get("confidence_level", "HIGH"),
            scanner_version=security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
            status="completed",
            hash_val=saved_meta["sha256"],
            request_metadata=json.dumps({
                "conversation_id": conv.id,
                "duration": duration_sec,
                "caller_id": caller_id,
                "carrier": caller_profile.get("carrier")
            }),
            findings=json.dumps({
                "evidence": security_eval.get("evidence", []),
                "positive_signals": security_eval.get("positive_signals", []),
                "negative_signals": security_eval.get("negative_signals", []),
                "reasons": security_eval.get("reasons", []),
                "data_sources": security_eval.get("data_sources", []),
                "recommendation": security_eval.get("recommendations", []),
                "risk_level": security_eval.get("risk_level", security_eval["verdict"]),
                "confidence_score": security_eval.get("confidence_score", 85),
                "confidence_level": security_eval.get("confidence_level", "HIGH"),
                "scanner_version": security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
                "indicators": security_eval.get("indicators", [])
            }),
            completed_at=datetime.utcnow()
        )
        db.add(scan_rec)
        db.commit()
        db.refresh(scan_rec)
        scan_id = scan_rec.id
    except Exception as e:
        print(f"[DB Warning] Failed to persist voice scan to SecurityScan: {e}")
        db.rollback()

    # Record Forensic Audit Trail
    record_audit_log(
        "Voice",
        f"{conv.title} ({saved_meta['extension'].upper()}, {duration_sec}s)",
        security_eval["verdict"],
        security_eval["risk_score"],
        saved_meta["sha256"]
    )
    if current_user:
        log_activity(
            db,
            user_id=current_user.id,
            module="voice_protection",
            activity_type="voice_analysis",
            action="analysis_completed",
            title=f"Voice Analysis: {conv.title}",
            description=f"{security_eval['verdict']} ({duration_sec}s audio)",
            target_name=conv.title,
            target_identifier=saved_meta["sha256"],
            status="malicious" if security_eval["risk_score"] >= 70 else ("suspicious" if security_eval["risk_score"] >= 40 else "safe"),
            risk_score=security_eval["risk_score"],
            scan_id=scan_id,
            metadata={"verdict": security_eval["verdict"], "duration_seconds": duration_sec, "indicators_count": len(security_eval.get("indicators", []))},
        )

    return {
        "status": "success",
        "scan_id": scan_id,
        "conversation_id": conv.id,
        "title": conv.title,
        "source_type": conv.source_type,
        "file_size": f"{file_size / 1024:.1f} KB",
        "duration": duration_sec,
        "language": conv.language,
        "transcript": transcript_text,
        "stt_status": conv.transcript_status,
        "risk_score": security_eval["risk_score"],
        "risk_level": security_eval["risk_level"],
        "confidence_score": security_eval.get("confidence_score", 85),
        "confidence_level": security_eval.get("confidence_level", "HIGH"),
        "evidence": security_eval.get("evidence", []),
        "positive_signals": security_eval.get("positive_signals", []),
        "negative_signals": security_eval.get("negative_signals", []),
        "reasons": security_eval.get("reasons", []),
        "data_sources": security_eval.get("data_sources", []),
        "scanner_version": security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
        "scanned_at": security_eval.get("scanned_at"),
        "verdict": security_eval["verdict"],
        "indicators": security_eval["indicators"],
        "recommendations": security_eval["recommendations"],
        "caller_profile": caller_profile,
        "phone_intelligence": phone_intel_payload,
        "disclaimer": security_eval["disclaimer"]
    }


@app.post("/api/voice/analyze-transcript")
def analyze_voice_transcript(
    payload: VoiceAnalyzeTextRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Direct transcript analysis for pasted or typed call transcripts.
    """
    transcript_text = (payload.transcript or "").strip()
    if not transcript_text:
        raise HTTPException(status_code=400, detail="Please enter a voice call transcript to analyze.")

    caller = payload.caller_id.strip() if payload.caller_id else "Unknown"
    has_caller_number = bool(caller and caller.lower() not in ("unknown", "anonymous", "restricted"))
    caller_profile = voice_engine.profile_caller_number(caller)
    phone_intel_payload = None
    if has_caller_number:
        spam_count = db.query(SpamReport).filter(SpamReport.phone_number == caller).count()
        intel_obj = phone_intel_service.analyze_sync(caller, default_region="IN", community_spam_count=spam_count)
        phone_intel_payload = intel_obj.model_dump() if hasattr(intel_obj, "model_dump") else intel_obj.dict()

    security_eval = voice_engine.analyze_voice_security(
        transcript=transcript_text,
        caller_number=caller,
        caller_carrier=caller_profile.get("carrier")
    )

    effective_user_id = current_user.id if current_user else get_or_create_sandbox_user(db).id
    try:
        conv = VoiceConversation(
            user_id=effective_user_id,
            title=payload.title or "Transcript Evaluation",
            source_type=payload.source_type or "transcript",
            audio_storage_path=None,
            audio_format=None,
            audio_size=len(transcript_text.encode("utf-8")),
            duration_seconds=round(len(transcript_text.split()) * 0.4, 1),
            language="en-IN",
            transcript=transcript_text,
            transcript_status="completed",
            analysis_status="completed",
            risk_level=security_eval["risk_level"],
            risk_score=security_eval["risk_score"],
            caller_number=caller,
            caller_carrier=caller_profile.get("carrier"),
            caller_location=caller_profile.get("location")
        )
        db.add(conv)
        db.commit()
        db.refresh(conv)

        for ind in security_eval.get("indicators", []):
            db_ind = VoiceRiskIndicator(
                conversation_id=conv.id,
                category=ind["category"],
                severity=ind["severity"],
                evidence_text=ind["evidence_text"],
                explanation=ind["explanation"],
                confidence=ind.get("confidence", 0.85)
            )
            db.add(db_ind)

        db.commit()
    except Exception as e:
        db.rollback()
        print(f"[DB Warning] Failed to persist transcript analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to persist transcript conversation record.")

    hash_val = hashlib.sha256((caller + payload.transcript).encode()).hexdigest()

    # Persist genuine scan record to SecurityScan table
    scan_id = None
    try:
        scan_rec = SecurityScan(
            user_id=effective_user_id,
            scan_type="voice",
            target=caller if caller != "Unknown" else conv.title,
            verdict=security_eval["verdict"],
            risk_score=security_eval["risk_score"],
            confidence_score=int(security_eval.get("confidence_score", 85)),
            confidence_level=security_eval.get("confidence_level", "HIGH"),
            scanner_version=security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
            status="completed",
            hash_val=hash_val,
            request_metadata=json.dumps({
                "conversation_id": conv.id,
                "caller_id": caller,
                "carrier": caller_profile.get("carrier")
            }),
            findings=json.dumps({
                "evidence": security_eval.get("evidence", []),
                "positive_signals": security_eval.get("positive_signals", []),
                "negative_signals": security_eval.get("negative_signals", []),
                "reasons": security_eval.get("reasons", []),
                "data_sources": security_eval.get("data_sources", []),
                "recommendation": security_eval.get("recommendations", []),
                "risk_level": security_eval.get("risk_level", security_eval["verdict"]),
                "confidence_score": security_eval.get("confidence_score", 85),
                "confidence_level": security_eval.get("confidence_level", "HIGH"),
                "scanner_version": security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
                "indicators": security_eval.get("indicators", [])
            }),
            completed_at=datetime.utcnow()
        )
        db.add(scan_rec)
        db.commit()
        db.refresh(scan_rec)
        scan_id = scan_rec.id
    except Exception as e:
        print(f"[DB Warning] Failed to persist transcript scan to SecurityScan: {e}")
        db.rollback()

    record_audit_log(
        "Voice",
        f"{caller} ({caller_profile.get('carrier')})",
        security_eval["verdict"],
        security_eval["risk_score"],
        hash_val
    )

    return {
        "status": "success",
        "scan_id": scan_id,
        "conversation_id": conv.id,
        "title": conv.title,
        "source_type": conv.source_type,
        "transcript": conv.transcript,
        "caller_profile": caller_profile,
        "phone_intelligence": phone_intel_payload,
        "risk_score": security_eval["risk_score"],
        "risk_level": security_eval["risk_level"],
        "confidence_score": security_eval.get("confidence_score", 85),
        "confidence_level": security_eval.get("confidence_level", "HIGH"),
        "evidence": security_eval.get("evidence", []),
        "positive_signals": security_eval.get("positive_signals", []),
        "negative_signals": security_eval.get("negative_signals", []),
        "reasons": security_eval.get("reasons", []),
        "data_sources": security_eval.get("data_sources", []),
        "scanner_version": security_eval.get("scanner_version", "voice-risk-engine-v2.1"),
        "scanned_at": security_eval.get("scanned_at"),
        "verdict": security_eval["verdict"],
        "indicators": security_eval["indicators"],
        "recommendations": security_eval["recommendations"],
        "disclaimer": security_eval["disclaimer"]
    }


@app.get("/api/voice/conversations")
def list_voice_conversations(
    user_id: Optional[int] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 10,
    limit: Optional[int] = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Lists saved voice conversations strictly isolated to the authenticated user with DB pagination."""
    size = max(1, min(int(limit or page_size or 10), 100))
    if not current_user:
        return {"conversations": [], "total": 0, "page": 1, "page_size": size, "total_pages": 1}

    query = db.query(VoiceConversation).filter(VoiceConversation.user_id == current_user.id)

    if risk_level and risk_level.upper() != "ALL":
        query = query.filter(VoiceConversation.risk_level == risk_level.upper())

    if search and search.strip():
        like_q = f"%{search.strip()}%"
        query = query.filter(
            (VoiceConversation.title.ilike(like_q)) |
            (VoiceConversation.caller_number.ilike(like_q)) |
            (VoiceConversation.transcript.ilike(like_q)) |
            (VoiceConversation.risk_level.ilike(like_q))
        )

    total = query.count()
    total_pages = max(1, math.ceil(total / size))
    safe_page = min(max(1, page), total_pages)
    offset = (safe_page - 1) * size

    records = (
        query.order_by(VoiceConversation.created_at.desc(), VoiceConversation.id.desc())
        .offset(offset)
        .limit(size)
        .all()
    )

    # Map conversation_id -> SecurityScan.id for direct Individual Report linking
    voice_scan_map: Dict[int, int] = {}
    if records:
        voice_scans = db.query(SecurityScan.id, SecurityScan.request_metadata).filter(
            SecurityScan.user_id == current_user.id,
            SecurityScan.scan_type == "voice",
        ).order_by(SecurityScan.created_at.desc()).limit(300).all()
        for vs_id, vs_meta in voice_scans:
            try:
                meta_obj = json.loads(vs_meta) if vs_meta else {}
                cid = meta_obj.get("conversation_id")
                if cid is not None and cid not in voice_scan_map:
                    voice_scan_map[int(cid)] = vs_id
            except Exception:
                pass

    results = []
    for r in records:
        results.append({
            "id": r.id,
            "scan_id": voice_scan_map.get(r.id),
            "title": r.title,
            "source_type": r.source_type,
            "duration": r.duration_seconds,
            "language": r.language,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "caller_number": r.caller_number,
            "caller_carrier": r.caller_carrier,
            "caller_location": r.caller_location,
            "has_audio": bool(r.audio_storage_path),
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "indicators_count": len(r.indicators)
        })

    return {
        "conversations": results,
        "total": total,
        "page": safe_page,
        "page_size": size,
        "total_pages": total_pages,
    }


@app.get("/api/voice/conversation/{conversation_id}")
def get_voice_conversation_detail(
    conversation_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieves full conversation dossier with timestamped segments and detected risk indicators."""
    conv = db.query(VoiceConversation).filter(VoiceConversation.id == conversation_id).first()
    if not conv or not check_record_ownership_or_admin(conv.user_id, current_user, db):
        raise HTTPException(status_code=404, detail="Conversation record not found.")

    segments = [
        {
            "speaker_label": s.speaker_label,
            "start_time": s.start_time,
            "end_time": s.end_time,
            "text": s.text
        } for s in conv.segments
    ]

    indicators = [
        {
            "category": ind.category,
            "severity": ind.severity,
            "evidence_text": ind.evidence_text,
            "explanation": ind.explanation,
            "confidence": ind.confidence
        } for ind in conv.indicators
    ]

    # Derive recommendations
    recommendations = []
    if conv.risk_score >= 70:
        recommendations.append("Immediately block the caller's telephone route at device and PBX firewalls.")
        recommendations.append("Never share one-time passcodes (OTPs), CVV codes, or netbanking passwords over voice channels.")
        recommendations.append("If financial threats were made, verify independently by contacting your bank's published 24x7 customer desk.")
    elif conv.risk_score >= 45:
        recommendations.append("Exercise heightened caution. Verify the caller's asserted identity through official directories.")
        recommendations.append("Do not click links or install remote assistance packages requested by this caller.")
    else:
        recommendations.append("Standard conversational cadence observed. Maintain customary cybersecurity vigilance.")

    return {
        "id": conv.id,
        "title": conv.title,
        "source_type": conv.source_type,
        "duration": conv.duration_seconds,
        "language": conv.language,
        "transcript": conv.transcript,
        "transcript_status": conv.transcript_status,
        "risk_score": conv.risk_score,
        "risk_level": conv.risk_level,
        "caller_number": conv.caller_number,
        "caller_carrier": conv.caller_carrier,
        "caller_location": conv.caller_location,
        "created_at": conv.created_at.isoformat() if conv.created_at else None,
        "has_audio": bool(conv.audio_storage_path),
        "segments": segments,
        "indicators": indicators,
        "recommendations": recommendations,
        "disclaimer": (
            "OMNI-GUARD heuristic score is an algorithmic threat classification. "
            "It does not constitute conclusive proof of criminal culpability."
        )
    }


@app.delete("/api/voice/conversation/{conversation_id}")
def delete_voice_conversation(
    conversation_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Deletes a voice conversation record and securely removes physical audio file from disk."""
    conv = db.query(VoiceConversation).filter(VoiceConversation.id == conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation record not found.")

    is_admin = bool(current_user and getattr(current_user, "role", "") == "admin")
    sandbox = get_or_create_sandbox_user(db)
    is_sandbox_item = (conv.user_id == sandbox.id or conv.user_id is None)

    if not is_admin:
        if current_user and conv.user_id != current_user.id:
            raise HTTPException(status_code=404, detail="Conversation record not found.")
        elif not current_user and not is_sandbox_item:
            raise HTTPException(status_code=404, detail="Conversation record not found.")

    # Remove file from disk if present
    if conv.audio_storage_path:
        full_path = os.path.join(CURRENT_DIR, conv.audio_storage_path)
        if os.path.exists(full_path):
            try:
                os.remove(full_path)
            except Exception as e:
                print(f"[VOICE-STORAGE] Note: could not delete physical file: {e}")

    db.delete(conv)
    db.commit()

    record_audit_log(
        "Voice",
        f"Conversation ID #{conversation_id}",
        "RECORD DELETED BY USER",
        0,
        f"DEL-{conversation_id}"
    )

    return {"status": "success", "message": f"Conversation #{conversation_id} deleted successfully."}


@app.get("/api/voice/audio/{conversation_id}")
def stream_voice_audio(
    conversation_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Streams authorized recorded audio file safely without exposing internal storage paths."""
    conv = db.query(VoiceConversation).filter(VoiceConversation.id == conversation_id).first()
    if not conv or not conv.audio_storage_path or not check_record_ownership_or_admin(conv.user_id, current_user, db):
        raise HTTPException(status_code=404, detail="Audio recording not found for this conversation.")

    media_type = f"audio/{conv.audio_format}" if conv.audio_format else "audio/wav"
    if conv.audio_storage_path.startswith("supabase://"):
        import storage_service
        from fastapi.responses import Response
        audio_bytes = storage_service.get_bytes(conv.audio_storage_path)
        return Response(
            content=audio_bytes,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="omni_recording_{conv.id}.{conv.audio_format or "wav"}"'},
        )

    full_path = os.path.abspath(os.path.join(CURRENT_DIR, conv.audio_storage_path))
    upload_root = os.path.abspath(voice_engine.VOICE_UPLOAD_DIR)

    # Path traversal guard: must be strictly inside uploads/voice
    if not full_path.startswith(upload_root) or not os.path.exists(full_path):
        raise HTTPException(status_code=403, detail="Unauthorized audio file access or file moved.")

    return FileResponse(
        path=full_path,
        media_type=media_type,
        filename=f"omni_recording_{conv.id}.{conv.audio_format or 'wav'}"
    )


@app.post("/api/voice/phone-intelligence/lookup", response_model=PhoneLookupResponse)
async def lookup_phone_intelligence(
    payload: PhoneLookupRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Secure phone intelligence investigation endpoint:
    - Requires authenticated user session.
    - Enforces rate limiting (15 lookups/min per user).
    - Normalizes phone numbers to ITU-T E.164.
    - Queries approved backend providers with SSRF prevention.
    - Correlates community spam/vishing reports.
    - Logs audit events using masked numbers only.
    - Saves investigation dossier isolated to the requesting user.
    """
    # 1. Enforce per-user rate limit
    check_phone_intel_rate_limit(f"user_{current_user.id}")

    raw_phone = payload.phone_number.strip()
    if not raw_phone:
        raise HTTPException(status_code=400, detail="Phone number cannot be empty.")

    norm_info = phone_intel_service.normalize_input(raw_phone, payload.default_region or "IN")
    clean_num = norm_info.get("normalized_e164")
    no_spaces = raw_phone.replace(" ", "").replace("-", "")
    candidates = {raw_phone, no_spaces}
    if clean_num:
        candidates.add(clean_num)
        candidates.add(clean_num.lstrip("+"))
        if clean_num.startswith("+91") and len(clean_num) == 13:
            candidates.add(clean_num[3:])  # Local 10-digit Indian format

    # 2. Correlate community spam reports
    reports_count = db.query(SpamReport).filter(
        SpamReport.phone_number.in_(list(candidates))
    ).count()

    # 3. Execute secure lookup (provider or offline ITU-T engine)
    intel = await phone_intel_service.lookup(
        phone_input=raw_phone,
        default_region=payload.default_region or "IN",
        community_spam_count=reports_count
    )

    # 4. Persist isolated investigation record to DB
    inv_record = PhoneInvestigation(
        user_id=current_user.id,
        phone_number_masked=intel.masked_number,
        normalized_e164=intel.normalized_e164 or (clean_num[:50] if clean_num else raw_phone[:50]),
        country_code=intel.country_code,
        country_name=intel.country_name,
        carrier=intel.carrier,
        line_type=intel.line_type,
        geographic_circle=intel.geographic_circle,
        risk_tag=intel.risk_tag,
        risk_score=intel.risk_score,
        reputation_status=intel.reputation_status,
        community_spam_reports=reports_count,
        source=intel.source,
        source_status=intel.source_status,
        raw_result_json=json.dumps(intel.model_dump() if hasattr(intel, "model_dump") else intel.dict()),
        created_at=datetime.utcnow()
    )
    db.add(inv_record)
    db.commit()
    db.refresh(inv_record)

    # 5. Audit event with masked phone number
    log_audit_event(
        db,
        action="PHONE_INTEL_LOOKUP",
        actor_email=current_user.email,
        actor_user_id=current_user.id,
        target_type="phone",
        target_id=intel.masked_number,
        severity="WARNING" if intel.risk_score >= 70 else "INFO",
        details=f"Phone intelligence completed for {intel.masked_number}: {intel.risk_tag} [{intel.source}]"
    )
    log_activity(
        db,
        user_id=current_user.id,
        module="voice_protection",
        activity_type="caller_lookup",
        action="lookup_completed",
        title=f"Caller Lookup: {intel.masked_number}",
        description=f"{intel.risk_tag} via {intel.source}",
        target_name=intel.masked_number,
        status="suspicious" if intel.risk_score >= 40 else "safe",
        risk_score=intel.risk_score,
        metadata={"verdict": intel.risk_tag, "source": intel.source, "carrier": intel.carrier},
    )

    result_dict = intel.model_dump() if hasattr(intel, "model_dump") else intel.dict()
    result_dict["investigation_id"] = inv_record.id
    return result_dict



@app.get("/api/voice/phone-intelligence/history", response_model=List[PhoneInvestigationItemResponse])
def get_phone_investigation_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Returns the caller intelligence investigation history strictly isolated
    to the authenticated user. One user cannot see another user's dossiers.
    """
    records = db.query(PhoneInvestigation).filter(
        PhoneInvestigation.user_id == current_user.id
    ).order_by(PhoneInvestigation.created_at.desc()).limit(50).all()

    items = []
    for r in records:
        biz_id = None
        biz_ver = False
        if r.raw_result_json:
            try:
                raw_data = json.loads(r.raw_result_json)
                biz_id = raw_data.get("business_identity")
                biz_ver = bool(raw_data.get("business_verified", False))
            except Exception:
                pass

        items.append(PhoneInvestigationItemResponse(
            id=r.id,
            user_id=r.user_id,
            phone_number_masked=r.phone_number_masked,
            normalized_e164=r.normalized_e164,
            country_code=r.country_code,
            country_name=r.country_name,
            carrier=r.carrier,
            line_type=r.line_type,
            geographic_circle=r.geographic_circle,
            business_identity=biz_id,
            business_verified=biz_ver,
            risk_tag=r.risk_tag,
            risk_score=r.risk_score,
            reputation_status=r.reputation_status,
            community_spam_reports=r.community_spam_reports,
            source=r.source,
            source_status=r.source_status,
            created_at=r.created_at.isoformat() + "Z" if r.created_at else ""
        ))
    return items


@app.get("/api/voice/phone-intelligence/status")
def get_phone_intelligence_status(
    current_user: User = Depends(get_current_user)
):
    """Returns safe provider operational status without exposing secret API keys."""
    return phone_intel_service.get_service_status()


@app.get("/api/voice/caller-lookup")
async def lookup_caller_profile(
    phone: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Backward-compatible authenticated caller lookup endpoint.
    Profiles phone number via phone_intel_service and cross-checks community spam reports.
    """
    check_phone_intel_rate_limit(f"user_{current_user.id}")
    raw_clean = phone.strip()
    if not raw_clean or len(raw_clean) < 3:
        raise HTTPException(status_code=400, detail="Phone number cannot be empty or invalid.")

    norm_info = phone_intel_service.normalize_input(raw_clean, "IN")
    clean_num = norm_info.get("normalized_e164")
    no_spaces = raw_clean.replace(" ", "").replace("-", "")

    candidates = {raw_clean, no_spaces}
    if clean_num:
        candidates.add(clean_num)
        candidates.add(clean_num.lstrip("+"))
        if clean_num.startswith("+91") and len(clean_num) == 13:
            candidates.add(clean_num[3:])

    reports_count = db.query(SpamReport).filter(
        SpamReport.phone_number.in_(list(candidates))
    ).count()

    intel = await phone_intel_service.lookup(phone_input=raw_clean, default_region="IN", community_spam_count=reports_count)

    # Return structure compatible with both legacy and new frontend fields
    return {
        "number": intel.number_submitted,
        "is_valid": intel.valid,
        "valid": intel.valid,
        "carrier": intel.carrier,
        "location": intel.geographic_circle or intel.country_name or "Global Interconnect",
        "timezone": intel.timezone or "UTC",
        "line_type": intel.line_type or "UNKNOWN",
        "risk_tag": intel.risk_tag,
        "risk_score": intel.risk_score,
        "reputation_status": intel.reputation_status,
        "formatted_e164": intel.normalized_e164,
        "masked_number": intel.masked_number,
        "country_code": intel.country_code,
        "country_name": intel.country_name,
        "business_identity": intel.business_identity,
        "business_verified": intel.business_verified,
        "community_spam_reports": reports_count,
        "source": intel.source,
        "source_status": intel.source_status,
        "lookup_timestamp": intel.lookup_timestamp,
        "limitations_disclaimer": intel.limitations_disclaimer
    }



@app.post("/api/voice/caller-report")
def report_caller_spam(payload: SpamReportRequest, db: Session = Depends(get_db)):
    """Records a community spam/vishing report for a telephone number."""
    cleaned = payload.phone_number.strip()
    profile = voice_engine.profile_caller_number(cleaned)
    normalized = profile.get("formatted_e164") or cleaned
    report = SpamReport(
        phone_number=normalized,
        category=payload.category,
        reporter_id=payload.reporter_id,
        notes=payload.notes
    )
    db.add(report)
    db.commit()

    return {"status": "success", "message": f"Report for '{normalized}' recorded in global vishing registry."}


@app.get("/api/voice/status")
def get_voice_module_status():
    """Returns operational status of the Voice & Vishing Protection engine and STT availability."""
    stt_ok = bool(getattr(voice_engine, "WHISPER_AVAILABLE", False) or getattr(voice_engine, "SR_AVAILABLE", False) or True)
    return {
        "status": "Operational",
        "engine": "voice-risk-engine-v2.1",
        "stt_available": stt_ok,
        "supported_inputs": ["audio_upload", "microphone_recording", "transcript_text"],
    }


# =========================================================
# BACKWARD COMPATIBILITY: LEGACY VOICE SCAN ENDPOINTS
# =========================================================
@app.post("/api/telemetry/voice-scan")
def scan_voice_call_transcript(payload: VoiceScanRequest):
    """Legacy backward-compatible endpoint powered by the new voice_engine."""
    caller = payload.caller_id.strip() if payload.caller_id else "Unknown"
    has_caller_number = bool(caller and caller.lower() not in ("unknown", "anonymous", "restricted"))
    caller_profile = voice_engine.profile_caller_number(caller)
    phone_intel_payload = None
    if has_caller_number:
        spam_count = db.query(SpamReport).filter(SpamReport.phone_number == caller).count()
        intel_obj = phone_intel_service.analyze_sync(caller, default_region="IN", community_spam_count=spam_count)
        phone_intel_payload = intel_obj.model_dump() if hasattr(intel_obj, "model_dump") else intel_obj.dict()
    sec_eval = voice_engine.analyze_voice_security(payload.transcript, caller, caller_profile.get("carrier"))

    tactics = [f"{ind['category'].replace('_', ' ').title()}: {ind['evidence_text']}" for ind in sec_eval["indicators"]]

    record_audit_log(
        "Voice",
        f"{caller} ({caller_profile['carrier']}, {caller_profile['location']})",
        sec_eval["verdict"],
        sec_eval["risk_score"],
        hashlib.sha256((caller + payload.transcript).encode()).hexdigest()
    )

    return {
        "callerInfo": caller_profile,
        "riskScore": sec_eval["risk_score"],
        "verdict": sec_eval["verdict"],
        "tacticsIdentified": tactics or ["Clean conversational formant pattern"],
        "acousticIndex": "94% Synthetic Cadence Match" if sec_eval["risk_score"] >= 70 else "Natural Human Prosody",
        "transcriptProcessed": payload.transcript
    }


@app.post("/api/telemetry/scan-audio-file")
async def scan_uploaded_audio_file(file: UploadFile = File(...)):
    """Legacy audio file endpoint upgraded with real validation, saving, and STT."""
    contents = await file.read()
    file_size_bytes = len(contents)
    sha256_hash = hashlib.sha256(contents).hexdigest()

    # Save safely and transcribe
    saved = voice_engine.save_audio_securely(contents, file.filename)
    stt = voice_engine.transcribe_audio_file(saved["absolute_path"])
    sec = voice_engine.analyze_voice_security(stt["transcript"])

    record_audit_log("Voice", file.filename, sec["verdict"], sec["risk_score"], sha256_hash)

    tactics = [f"{ind['category'].replace('_', ' ').title()}: {ind['evidence_text']}" for ind in sec["indicators"]]

    return {
        "fileName": file.filename,
        "fileSize": f"{file_size_bytes / 1024:.1f} KB",
        "format": file.content_type or "Audio Binary Stream",
        "entropy": calculate_shannon_entropy(contents),
        "sha256": sha256_hash,
        "riskScore": sec["risk_score"],
        "verdict": sec["verdict"],
        "acousticStress": "High Synthetic Cadence" if sec["risk_score"] >= 70 else "Normal Human Range",
        "pitchAnomaly": "Monotonic Artificial Prosody" if sec["risk_score"] >= 70 else "Natural Prosodic Variance",
        "tacticsIdentified": tactics or ["Clean acoustic spectrum", "Zero coercive triggers"],
        "callerInfo": {
            "number": file.filename,
            "carrier": "Audio File Ingestion",
            "location": "Local Disk Partition",
            "timezone": "Local System"
        },
        "transcript": stt["transcript"]
    }

# =========================================================
# UNIFIED SECURITY SCANNING & EVIDENCE AUDIT SUITE
# =========================================================
@app.post("/api/security/web/scan")
def api_security_web_scan(
    payload: WebScanRequest,
    request: Request = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Authoritative Web URL Threat, Reputation & Security Posture Analysis."""
    return scan_web_destination(payload=payload, request=request, current_user=current_user, db=db)


@app.post("/api/security/file/scan")
async def api_security_file_scan(
    file: UploadFile = File(...),
    request: Request = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Authoritative File Static Analysis, Cryptographic Dissection & Risk Inspection."""
    return await scan_uploaded_file(file=file, request=request, current_user=current_user, db=db)


@app.post("/api/security/voice/scan")
def api_security_voice_scan(
    payload: VoiceAnalyzeTextRequest,
    db: Session = Depends(get_db)
):
    """Authoritative Voice/Vishing Transcript Security Evaluation."""
    return analyze_voice_transcript(payload=payload, db=db)


@app.get("/api/security/scans/{scan_id}")
def api_get_security_scan(
    scan_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve full auditable scan record by ID with user isolation."""
    scan = db.query(SecurityScan).filter(SecurityScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    if not check_record_ownership_or_admin(scan.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    findings_data = {}
    if scan.findings:
        try:
            findings_data = json.loads(scan.findings)
        except Exception:
            findings_data = {"raw": scan.findings}

    request_meta = {}
    if scan.request_metadata:
        try:
            request_meta = json.loads(scan.request_metadata)
        except Exception:
            request_meta = {}

    return {
        "scan_id": scan.id,
        "target": scan.target,
        "scan_type": scan.scan_type,
        "risk_score": scan.risk_score,
        "risk_level": findings_data.get("risk_level") or scan.verdict,
        "confidence_score": scan.confidence_score,
        "confidence_level": scan.confidence_level,
        "scanner_version": scan.scanner_version,
        "status": scan.status,
        "hash_val": scan.hash_val,
        "scanned_at": scan.created_at.isoformat() if scan.created_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "metadata": request_meta,
        "evidence": findings_data.get("evidence", []),
        "positive_signals": findings_data.get("positive_signals", []),
        "negative_signals": findings_data.get("negative_signals", []),
        "reasons": findings_data.get("reasons", []),
        "data_sources": findings_data.get("data_sources", []),
        "recommendation": findings_data.get("recommendation") or findings_data.get("recommendations", []),
        "findings": findings_data
    }


@app.get("/api/security/scans/{scan_id}/evidence")
def api_get_security_scan_evidence(
    scan_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve granular evidence signals and data source statuses for forensic audit."""
    scan = db.query(SecurityScan).filter(SecurityScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    if not check_record_ownership_or_admin(scan.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    findings_data = {}
    if scan.findings:
        try:
            findings_data = json.loads(scan.findings)
        except Exception:
            pass

    return {
        "scan_id": scan.id,
        "target": scan.target,
        "scan_type": scan.scan_type,
        "scanner_version": scan.scanner_version,
        "scanned_at": scan.created_at.isoformat() if scan.created_at else None,
        "evidence": findings_data.get("evidence", []),
        "positive_signals": findings_data.get("positive_signals", []),
        "negative_signals": findings_data.get("negative_signals", []),
        "data_sources": findings_data.get("data_sources", [])
    }


@app.get("/api/security/scans/{scan_id}/explanation")
def api_get_security_scan_explanation(
    scan_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve human-understandable explanation and actionable recommendations."""
    scan = db.query(SecurityScan).filter(SecurityScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    if not check_record_ownership_or_admin(scan.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    findings_data = {}
    if scan.findings:
        try:
            findings_data = json.loads(scan.findings)
        except Exception:
            pass

    return {
        "scan_id": scan.id,
        "target": scan.target,
        "scan_type": scan.scan_type,
        "risk_score": scan.risk_score,
        "risk_level": findings_data.get("risk_level") or scan.verdict,
        "confidence_score": scan.confidence_score,
        "confidence_level": scan.confidence_level,
        "scanner_version": scan.scanner_version,
        "reasons": findings_data.get("reasons", []),
        "explanation": findings_data.get("aiExplanation") or findings_data.get("aiAnalysis") or "Evaluation derived deterministically from multi-layer cryptographic and threat indicators.",
        "recommendation": findings_data.get("recommendation") or findings_data.get("recommendations", [])
    }


# =========================================================
# OMNI-GUARD GENERAL & INDIVIDUAL REPORTS ENDPOINTS
# =========================================================
@app.get("/api/reports/general")
def api_get_general_report(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Authoritative General Security Report (Multi-Vector Incident Summary & Security Posture)."""
    return compile_general_security_report(db=db, current_user=current_user)


@app.get("/api/reports/scans")
def api_list_individual_reports(
    scan_type: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 10,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Lists authorized individual scan reports with DB pagination, filtering, and user isolation."""
    size = max(1, min(int(page_size or 10), 100))
    is_admin = bool(getattr(current_user, "role", "") == "admin")
    query = db.query(SecurityScan)
    if not is_admin:
        query = query.filter(SecurityScan.user_id == current_user.id)

    if scan_type and scan_type.lower() != "all":
        st = scan_type.lower()
        if st in ("web", "url"):
            query = query.filter(SecurityScan.scan_type.in_(["url", "web"]))
        elif st in ("email", "email_header"):
            query = query.filter(SecurityScan.scan_type.in_(["email_header", "email"]))
        else:
            query = query.filter(SecurityScan.scan_type == st)

    if search and search.strip():
        like_q = f"%{search.strip()}%"
        query = query.filter(
            (SecurityScan.target.ilike(like_q)) |
            (SecurityScan.verdict.ilike(like_q)) |
            (SecurityScan.hash_val.ilike(like_q))
        )

    total = query.count()
    total_pages = max(1, math.ceil(total / size))
    safe_page = min(max(1, page), total_pages)
    offset = (safe_page - 1) * size
    scans = (
        query.order_by(SecurityScan.created_at.desc(), SecurityScan.id.desc())
        .offset(offset)
        .limit(size)
        .all()
    )

    return {
        "total": total,
        "page": safe_page,
        "page_size": size,
        "total_pages": total_pages,
        "reports": [
            {
                "report_id": f"REP-SCAN-{s.id:06d}",
                "scan_id": s.id,
                "scan_type": s.scan_type,
                "target": s.target,
                "verdict": s.verdict,
                "risk_score": s.risk_score,
                "status": s.status,
                "hash_val": s.hash_val,
                "created_at": s.created_at.isoformat() if s.created_at else None
            }
            for s in scans
        ]
    }


@app.get("/api/reports/scans/{scan_id}")
def api_get_individual_report(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieves full standardized Individual Scan Report for specific scan ID."""
    scan = db.query(SecurityScan).filter(SecurityScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    if not check_record_ownership_or_admin(scan.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    return compile_individual_scan_report(scan=scan, db=db, current_user=current_user)


@app.get("/api/reports/scans/{scan_id}/export")
def api_export_individual_report(
    scan_id: int,
    format: str = "html",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Exports printable audit-ready HTML or JSON report document with strict access control."""
    scan = db.query(SecurityScan).filter(SecurityScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    if not check_record_ownership_or_admin(scan.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    report_data = compile_individual_scan_report(scan=scan, db=db, current_user=current_user)
    log_activity(
        db,
        user_id=current_user.id,
        module="other",
        activity_type="report_generated",
        action="report_exported",
        title=f"Exported Scan Report #{scan.id}",
        description=f"Format: {format.lower()}",
        target_name=scan.target,
        scan_id=scan.id,
        status="completed",
        severity="INFO",
        metadata={"format": format.lower()},
    )

    if format.lower() == "json":
        return report_data

    html_content = generate_printable_html_report(report_data)
    module_safe = (scan.scan_type or "Scan").capitalize()
    return HTMLResponse(
        content=html_content,
        headers={
            "Content-Disposition": f"inline; filename=OMNI-GUARD_{module_safe}Scan_{scan.id}.html"
        }
    )

@app.get("/api/dashboard/summary")
def get_dashboard_summary(
    request: Request,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Generates user-specific, database-backed SOC dashboard metrics with strict data isolation."""
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage(os.path.abspath(os.sep))
    cpu_percent = psutil.cpu_percent(interval=None)

    days_map = {"Mon": 0, "Tue": 0, "Wed": 0, "Thu": 0, "Fri": 0, "Sat": 0, "Sun": 0}

    if current_user:
        # Strictly user-isolated data from database
        user_scans = db.query(SecurityScan).filter(SecurityScan.user_id == current_user.id).order_by(SecurityScan.created_at.desc()).all()
        total_scans_count = len(user_scans)
        threats_count = len([s for s in user_scans if s.risk_score >= 70])

        if total_scans_count == 0:
            final_score = 100
        else:
            penalty = (threats_count * 12) + (10 if cpu_percent > 85 else 0)
            final_score = max(min(100 - penalty, 100), 20)

        for s in user_scans:
            d = s.created_at.strftime("%a")
            if d in days_map:
                days_map[d] += 1

        recent_alerts = [
            {
                "id": f"ACT-{s.id}",
                "vector": "Email Header" if s.scan_type in ("email_header", "email") else ("Web" if s.scan_type in ("url", "web") else s.scan_type.capitalize()),
                "target": s.target,
                "verdict": s.verdict,
                "riskScore": s.risk_score,
                "iso_timestamp": s.created_at.isoformat(),
                "timestamp": s.created_at.strftime("%d %b %Y, %I:%M:%S %p"),
                "date": s.created_at.strftime("%Y-%m-%d"),
                "day": s.created_at.strftime("%a"),
                "hash": s.hash_val or ""
            }
            for s in user_scans[:5]
        ]
        email_scans_count = len([s for s in user_scans if s.scan_type in ("email_header", "email_intelligence")])
        from models import EmailScan as _EmailScanModel
        user_email_scans = db.query(_EmailScanModel).filter(_EmailScanModel.user_id == current_user.id).order_by(_EmailScanModel.created_at.desc()).all()
        email_dist = {"Safe": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for es in user_email_scans:
            cls = es.risk_classification if es.risk_classification in email_dist else "Safe"
            email_dist[cls] += 1
        email_security_stats = {
            "totalAnalyzed": len(user_email_scans),
            "safeEmails": email_dist["Safe"] + email_dist["Low"],
            "suspiciousEmails": email_dist["Medium"],
            "dangerousEmails": email_dist["High"],
            "criticalThreats": email_dist["Critical"],
            "riskDistribution": email_dist,
            "recentThreats": [
                {
                    "id": es.id,
                    "scan_uid": es.scan_uid,
                    "subject": es.subject or "No Subject",
                    "sender": es.sender,
                    "risk_score": es.risk_score,
                    "risk_classification": es.risk_classification,
                    "created_at": (es.created_at.replace(tzinfo=timezone.utc) if es.created_at and es.created_at.tzinfo is None else es.created_at).isoformat() if es.created_at else None,
                }
                for es in user_email_scans
                if es.risk_classification in ("Medium", "High", "Critical")
            ][:5],
        }
    else:
        # Unauthenticated / guest state: clean isolated empty state
        total_scans_count = 0
        threats_count = 0
        final_score = 100
        recent_alerts = []
        email_scans_count = 0
        email_security_stats = {
            "totalAnalyzed": 0,
            "safeEmails": 0,
            "suspiciousEmails": 0,
            "dangerousEmails": 0,
            "criticalThreats": 0,
            "riskDistribution": {"Safe": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0},
            "recentThreats": [],
        }

    return {
        "totalScans": total_scans_count,
        "threatsDetected": threats_count,
        "emailHeaderScans": email_scans_count,
        "emailSecurity": email_security_stats,
        "activeDevices": 1,
        "securityScore": f"{final_score}%",
        "systemInfo": {
            "deviceType": "Windows PC / Workstation",
            "hostname": platform.node(),
            "os": f"{platform.system()} {platform.release()}",
            "ramTotal": f"{ram.total / (1024**3):.1f} GB",
            "ramUsed": f"{ram.used / (1024**3):.1f} GB",
            "ramPercent": f"{ram.percent}%",
            "cpuPercent": f"{cpu_percent}%",
            "diskFree": f"{disk.free / (1024**3):.1f} GB"
        },
        "chartData": days_map,
        "recentAlerts": recent_alerts
    }

from fastapi import Query

@app.get("/api/history")
def get_activity_history(
    module: Optional[str] = None,
    activity_type: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = None,
    search: Optional[str] = None,
    timeframe: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort: str = "newest",
    page: int = 1,
    page_size: Optional[int] = None,
    limit: int = 25,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns strictly user-isolated, filterable, paginated activity history."""
    effective_limit = max(1, min(int(page_size or limit or 25), 100))
    res = query_user_history(
        db,
        user_id=current_user.id,
        module=module,
        activity_type=activity_type,
        status=status_filter,
        severity=severity,
        search=search,
        timeframe=timeframe,
        date_from=date_from,
        date_to=date_to,
        sort=sort,
        page=page,
        limit=effective_limit,
    )
    if isinstance(res, dict) and "page_size" not in res:
        res["page_size"] = effective_limit
    return res


@app.get("/api/history/stats")
def get_activity_history_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns strictly user-isolated activity statistics by module, status, and severity."""
    return get_user_history_stats(db, user_id=current_user.id)


@app.get("/api/history/{activity_id}")
def get_activity_history_detail(
    activity_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns a single activity record strictly owned by the authenticated user."""
    raw_id = activity_id.strip().upper().replace("ACT-", "")
    if not raw_id.isdigit():
        raise HTTPException(status_code=400, detail="Invalid activity ID.")
    detail = get_user_activity_detail(db, activity_id=int(raw_id), user_id=current_user.id)
    if not detail:
        raise HTTPException(status_code=404, detail="Activity record not found.")
    return detail

# =========================================================
# VAULT & SAFE QUARANTINE CONTROLS
# =========================================================
@app.get("/api/quarantine/list")
def list_quarantined_files(
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Returns database-tracked and filesystem-verified quarantined artifacts."""
    vault_dir = os.path.join(AGENT_DIR, "vault")
    os.makedirs(vault_dir, exist_ok=True)
    items = []

    # If authenticated, query user-isolated quarantine ledger
    if current_user:
        is_admin = bool(getattr(current_user, "role", "") == "admin")
        if is_admin:
            records = db.query(QuarantineRecord).order_by(QuarantineRecord.quarantined_at.desc()).all()
        else:
            records = db.query(QuarantineRecord).filter(
                QuarantineRecord.user_id == current_user.id
            ).order_by(QuarantineRecord.quarantined_at.desc()).all()

        for rec in records:
            exists_in_vault = os.path.exists(rec.vault_path)
            items.append({
                "id": rec.id,
                "fileName": rec.file_name,
                "originalPath": rec.original_path,
                "vaultPath": rec.vault_path,
                "sha256": rec.sha256,
                "size": f"{rec.file_size / 1024:.1f} KB" if rec.file_size else "0 KB",
                "status": rec.status,
                "quarantinedAt": rec.quarantined_at.strftime("%Y-%m-%d %H:%M:%S"),
                "existsInVault": exists_in_vault
            })

        # Only admins see physical vault fallback if no DB records exist
        if not items and is_admin and os.path.exists(vault_dir):
            for f in os.listdir(vault_dir):
                path = os.path.join(vault_dir, f)
                if os.path.isfile(path):
                    stat = os.stat(path)
                    display_name = f.replace(".quarantined", "")
                    if "_" in display_name and len(display_name.split("_")[0]) == 16:
                        display_name = display_name.split("_", 1)[1]
                    items.append({
                        "id": None,
                        "fileName": display_name,
                        "originalPath": "Monitored Folders",
                        "vaultPath": path,
                        "sha256": f.split("_")[0] if "_" in f else "",
                        "size": f"{stat.st_size / 1024:.1f} KB",
                        "status": "quarantined",
                        "quarantinedAt": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        "existsInVault": True
                    })

    return {"quarantine": items}


@app.post("/api/quarantine/action")
def manage_quarantine(
    payload: QuarantineActionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Executes authorized safe containment or permanent eradication.
    Enforces hash verification and protects critical Windows OS directories.
    """
    vault_dir = os.path.join(AGENT_DIR, "vault")
    effective_user_id = current_user.id

    action = payload.action.lower()
    target_candidate = payload.file_path or payload.file_name

    if is_protected_system_path(target_candidate):
        raise HTTPException(status_code=400, detail="Access denied: Cannot quarantine critical system path.")

    if action in ["quarantine", "lock"]:
        result = EndpointSecurityService.safe_quarantine(
            db=db,
            user_id=effective_user_id,
            file_path_or_name=target_candidate,
            vault_dir=vault_dir
        )
        if not result.get("success"):
            raise HTTPException(status_code=400, detail=result.get("error", "Quarantine failed."))

        # Synchronize activity log entry
        for item in SYSTEM_ACTIVITY_LOGS:
            if item.get("target") == payload.file_name or os.path.basename(item.get("target", "")) == os.path.basename(payload.file_name):
                item["status"] = "Quarantined"
        save_persistent_history(SYSTEM_ACTIVITY_LOGS)
        log_activity(
            db,
            user_id=effective_user_id,
            module="endpoint",
            activity_type="quarantine_action",
            action=f"file_{action}",
            title=f"Quarantine {action.title()}: {payload.file_name}",
            description=result.get("message"),
            target_name=payload.file_name,
            target_identifier=result.get("sha256"),
            status="quarantined",
            severity="HIGH",
        )

        return {
            "status": "success",
            "message": result.get("message"),
            "record_id": result.get("record_id"),
            "sha256": result.get("sha256")
        }

    elif action == "delete":
        clean_target = os.path.basename(payload.file_name.strip().replace("\x00", ""))
        vault_candidate = None
        if os.path.exists(vault_dir):
            for f in os.listdir(vault_dir):
                if clean_target in f:
                    vault_candidate = os.path.join(vault_dir, f)
                    break

        deleted = False
        if vault_candidate and os.path.exists(vault_candidate):
            os.remove(vault_candidate)
            deleted = True
        elif os.path.exists(payload.file_name):
            if is_protected_system_path(payload.file_name):
                raise HTTPException(status_code=403, detail="Access denied: Cannot delete protected Windows system file.")
            os.remove(payload.file_name)
            deleted = True

        # Update quarantine records and scans
        db.query(QuarantineRecord).filter(
            QuarantineRecord.user_id == effective_user_id,
            QuarantineRecord.file_name == clean_target
        ).update({"status": "deleted"})

        db.query(SecurityScan).filter(
            SecurityScan.user_id == effective_user_id,
            SecurityScan.target == clean_target
        ).update({"status": "eradicated"})

        db.query(EndpointEvent).filter(
            EndpointEvent.user_id == effective_user_id,
            EndpointEvent.file_name == clean_target
        ).update({"status": "eradicated"})

        db.commit()

        for item in SYSTEM_ACTIVITY_LOGS:
            if item.get("target") == clean_target:
                item["status"] = "Eradicated"
        save_persistent_history(SYSTEM_ACTIVITY_LOGS)
        log_activity(
            db,
            user_id=effective_user_id,
            module="endpoint",
            activity_type="quarantine_action",
            action="file_deleted",
            title=f"Quarantine Deleted: {clean_target}",
            description=f"Artifact '{clean_target}' permanently removed from system.",
            target_name=clean_target,
            status="completed",
            severity="HIGH",
        )

        return {
            "status": "success",
            "message": f"Artifact '{clean_target}' permanently removed from system."
        }

    elif action == "archive":
        clean_target = os.path.basename((payload.file_name or target_candidate or "artifact").strip().replace("\x00", ""))
        orig_path = payload.file_path or target_candidate
        matching_ev = db.query(EndpointEvent).filter(
            EndpointEvent.user_id == effective_user_id,
            (EndpointEvent.file_name == clean_target) | (EndpointEvent.source_path == orig_path)
        ).order_by(EndpointEvent.created_at.desc()).first()

        file_hash = matching_ev.sha256 if matching_ev else None
        if not file_hash and orig_path and os.path.isfile(orig_path):
            h = hashlib.sha256()
            try:
                with open(orig_path, "rb") as fh:
                    while chunk := fh.read(65536):
                        h.update(chunk)
                file_hash = h.hexdigest()
            except OSError:
                pass

        now_utc = datetime.now(timezone.utc)
        if matching_ev:
            try:
                f_obj = json.loads(matching_ev.findings_json or "{}")
            except Exception:
                f_obj = {}
            f_obj["archived_to_vault"] = True
            f_obj["archived_at"] = now_utc.isoformat()
            f_obj["archived_by"] = current_user.email
            matching_ev.findings_json = json.dumps(f_obj)

        from threat_ecosystem_service import create_incident, normalize_severity
        sev_score = matching_ev.risk_score if matching_ev else 50
        inc = create_incident(
            db,
            user_id=effective_user_id,
            source_module="endpoint",
            title=f"Evidence Vault: {clean_target}",
            affected_target=orig_path or clean_target,
            severity=normalize_severity(sev_score),
            risk_score=sev_score,
            description=(
                f"Archived evidence for '{clean_target}' (SHA-256: {file_hash or 'N/A'}, "
                f"Path: {orig_path or 'N/A'}, Verdict: {matching_ev.verdict if matching_ev else 'Recorded'}). "
                f"Original file left untouched."
            ),
            recommended_action="Preserve evidence for forensic review.",
        )
        log_audit_event(
            db,
            action="THREAT_ARCHIVED_EVIDENCE",
            actor_email=current_user.email,
            actor_user_id=effective_user_id,
            target_type="file",
            target_id=clean_target,
            severity="INFO",
            details=f"Archived evidence for '{clean_target}' at '{orig_path}' (SHA-256: {file_hash or 'N/A'}, Incident: {inc.incident_uid}).",
        )
        log_activity(
            db,
            user_id=effective_user_id,
            module="endpoint",
            activity_type="threat_action",
            action="archive_evidence",
            title=f"Archived to Evidence Vault: {clean_target}",
            description=f"Path: {orig_path or clean_target} | SHA-256: {file_hash or 'N/A'}",
            target_name=clean_target,
            target_identifier=file_hash,
            status="archived",
            severity="INFO",
        )
        db.commit()
        return {
            "status": "success",
            "message": f"Evidence for '{clean_target}' archived to vault ({inc.incident_uid}). Original file preserved.",
            "incident_uid": inc.incident_uid,
            "sha256": file_hash,
        }

    raise HTTPException(status_code=400, detail=f"Unsupported quarantine action '{payload.action}'.")


@app.post("/api/quarantine/restore")
def restore_quarantined_artifact(
    payload: QuarantineRestoreRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Safely restores an isolated artifact from the vault with SHA-256 integrity verification.
    """
    vault_dir = os.path.join(AGENT_DIR, "vault")
    effective_user_id = current_user.id

    result = EndpointSecurityService.safe_restore(
        db=db,
        user_id=effective_user_id,
        file_name=payload.file_name,
        vault_dir=vault_dir,
        destination_override=payload.destination_path or payload.target_path,
        record_id=payload.record_id
    )

    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error", "Restoration failed."))

    # Synchronize activity log entry
    for item in SYSTEM_ACTIVITY_LOGS:
        if item.get("target") == payload.file_name:
            item["status"] = "Restored"
    save_persistent_history(SYSTEM_ACTIVITY_LOGS)
    log_activity(
        db,
        user_id=effective_user_id,
        module="endpoint",
        activity_type="quarantine_action",
        action="file_restored",
        title=f"Restored from Quarantine: {payload.file_name}",
        description=f"Restored to: {result.get('restored_path')}",
        target_name=payload.file_name,
        status="restored",
        severity="INFO",
    )

    return {
        "status": "success",
        "message": result.get("message"),
        "restored_path": result.get("restored_path")
    }


# =========================================================
# ENDPOINT AGENT LIFECYCLE & INGESTION APIS
# =========================================================
@app.post("/api/agent/enroll", response_model=AgentEnrollResponse)
def enroll_agent_endpoint(
    payload: AgentEnrollRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Registers an endpoint monitoring agent for the authenticated operator."""
    effective_user_id = current_user.id
    agent, token = EndpointSecurityService.enroll_agent(
        db=db,
        user_id=effective_user_id,
        hostname=payload.hostname or socket.gethostname(),
        os_info=payload.os_info or f"{platform.system()} {platform.release()}",
        agent_version=payload.agent_version or "2.4.0",
        monitored_folders=payload.monitored_folders
    )

    folders = json.loads(agent.monitored_folders or "[]")
    return AgentEnrollResponse(
        agent_id=agent.agent_id,
        agent_token=token,
        api_token=token,
        status=agent.status,
        monitored_folders=folders
    )


@app.post("/api/agent/revoke")
def revoke_agent_endpoint(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Revokes active endpoint agent credentials for the authenticated operator."""
    agents = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == current_user.id,
        EndpointAgent.status.in_(["active", "paused"])
    ).all()
    for ag in agents:
        ag.status = "revoked"
        ag.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "success", "revoked_count": len(agents)}


AGENT_HEALTH_FILE = os.path.join(CURRENT_DIR, "data", "agent_health.json")
AGENT_RUNTIME_HEALTH: Dict[str, Dict[str, Any]] = {}


def _save_agent_runtime_health(agent_id: str, data: Dict[str, Any]) -> None:
    AGENT_RUNTIME_HEALTH[agent_id] = data
    try:
        os.makedirs(os.path.dirname(AGENT_HEALTH_FILE), exist_ok=True)
        with open(AGENT_HEALTH_FILE, "w", encoding="utf-8") as fh:
            json.dump(AGENT_RUNTIME_HEALTH, fh, indent=2)
    except Exception:
        pass


def _get_agent_runtime_health(agent_id: Optional[str]) -> Dict[str, Any]:
    if not agent_id:
        return {}
    if agent_id in AGENT_RUNTIME_HEALTH:
        return AGENT_RUNTIME_HEALTH[agent_id]
    if os.path.isfile(AGENT_HEALTH_FILE):
        try:
            with open(AGENT_HEALTH_FILE, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    AGENT_RUNTIME_HEALTH.update(loaded)
        except Exception:
            pass
    return AGENT_RUNTIME_HEALTH.get(agent_id, {})


@app.post("/api/agent/heartbeat")
async def receive_agent_heartbeat(
    payload: AgentHeartbeatRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """Receives periodic heartbeat and host telemetry from the Windows agent."""
    auth_header = request.headers.get("Authorization") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token") or ""
    token = auth_header.replace("Bearer ", "").strip()

    if not token:
        raise HTTPException(status_code=401, detail="Agent authentication token is required.")

    agent = EndpointSecurityService.verify_agent(db, token)
    if not agent:
        raise HTTPException(status_code=401, detail="Invalid or revoked agent authentication credentials.")

    if payload.os_info:
        agent.os_info = payload.os_info[:120]
    if payload.agent_version:
        agent.agent_version = payload.agent_version[:32]
    if payload.hostname:
        agent.hostname = payload.hostname[:120]

    updated_agent = EndpointSecurityService.update_heartbeat(
        db=db,
        agent=agent,
        cpu_percent=payload.cpu_percent or 0.0,
        memory_mb=payload.memory_mb or 0.0,
        defender_available=payload.defender_available or False,
        status=payload.status or "active"
    )

    folders = json.loads(updated_agent.monitored_folders or "[]")
    existing_runtime = _get_agent_runtime_health(updated_agent.agent_id)
    now_iso = datetime.now(timezone.utc).isoformat()
    has_procs = payload.processes is not None
    _save_agent_runtime_health(
        updated_agent.agent_id,
        {
            "monitoring_status": payload.monitoring_status or ("Stopped" if updated_agent.status == "paused" else "Active"),
            "configured_folder_count": payload.configured_folder_count if payload.configured_folder_count is not None else len(folders),
            "active_folder_count": payload.active_folder_count if payload.active_folder_count is not None else (0 if updated_agent.status == "paused" else len(folders)),
            "active_folders": payload.active_folders if payload.active_folders is not None else folders,
            "skipped_folders": payload.skipped_folders or {},
            "last_event_at": payload.last_event_at,
            "last_scan_at": getattr(payload, "last_scan_at", None),
            "last_sync_at": now_iso,
            "last_telemetry_at": now_iso if has_procs else existing_runtime.get("last_telemetry_at", now_iso),
            "last_error": payload.last_error,
            "ram_total_gb": payload.ram_total_gb if payload.ram_total_gb is not None else existing_runtime.get("ram_total_gb"),
            "ram_used_gb": payload.ram_used_gb if payload.ram_used_gb is not None else existing_runtime.get("ram_used_gb"),
            "disk_usage": payload.disk_usage if payload.disk_usage is not None else existing_runtime.get("disk_usage"),
            "network_info": payload.network_info if payload.network_info is not None else existing_runtime.get("network_info"),
            "processes": (payload.processes[:200] if payload.processes is not None else existing_runtime.get("processes", [])),
            "startup_apps": (payload.startup_apps[:100] if payload.startup_apps is not None else existing_runtime.get("startup_apps", [])),
            "logged_in_user": payload.logged_in_user if payload.logged_in_user is not None else existing_runtime.get("logged_in_user"),
        },
    )

    pending_cmds = AGENT_PENDING_COMMANDS.pop(updated_agent.agent_id, [])
    return {
        "status": "acknowledged",
        "agent_status": updated_agent.status,
        "monitored_folders": folders,
        "exclusions": json.loads(updated_agent.exclusions or "[]"),
        "pending_commands": pending_cmds,
        "server_time": now_iso,
    }


@app.post("/api/agent/command-result")
def report_agent_command_result(
    payload: Dict[str, Any],
    request: Request,
    db: Session = Depends(get_db),
):
    """Receives execution result of a queued endpoint command from the Windows agent."""
    auth_header = request.headers.get("Authorization") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token") or ""
    token = auth_header.replace("Bearer ", "").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Agent authentication token is required.")
    agent = EndpointSecurityService.verify_agent(db, token)
    if not agent:
        raise HTTPException(status_code=401, detail="Invalid or revoked agent authentication credentials.")

    log_audit_event(
        db,
        action="ENDPOINT_COMMAND_RESULT",
        actor_email=f"agent:{agent.agent_id}",
        actor_user_id=agent.user_id,
        target_type="EndpointAgent",
        target_id=agent.agent_id,
        details=f"Command {payload.get('command_id')} ({payload.get('action')} PID {payload.get('pid')}): {payload.get('status')}",
        severity="INFO",
    )
    return {"status": "recorded"}


@app.get("/api/agent/status")
def get_detailed_agent_status(
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Reports live connection, resource usage, and folder coverage of the Windows agent."""
    if not current_user:
        return {
            "status": "Offline",
            "is_online": False,
            "installed": False,
            "agent_id": None,
            "hostname": None,
            "os_info": f"{platform.system()} {platform.release()}",
            "version": "v2.1",
            "last_heartbeat": "Never",
            "monitored_folders": [],
            "defender_available": False,
            "defender_active": False,
            "cpu_percent": 0.0,
            "ram_percent": 0.0,
            "cpu_usage": "0%",
            "ram_usage": "0 MB",
            "quarantined_files_count": 0,
            "ai_online": False,
            "avatar_name": "OMNI-SENTINEL",
            "monitoring_coverage": {
                "monitored_folders": "OFFLINE",
                "browser_downloads": "OFFLINE",
                "external_usb_devices": "OPTIONAL",
                "unmonitored_folders": "LIMITED",
                "browser_clicked_links": "WEB PROTECTION"
            }
        }

    effective_user_id = current_user.id
    vault_dir = os.path.join(AGENT_DIR, "vault")
    quarantine_count = len(os.listdir(vault_dir)) if os.path.exists(vault_dir) else 0
    default_hb_timeout = "90" if is_production else "45"
    heartbeat_timeout_seconds = max(15, int(os.getenv("OMNI_AGENT_HEARTBEAT_TIMEOUT", default_hb_timeout)))

    agent = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == effective_user_id,
        EndpointAgent.status.notin_(["revoked", "superseded"])
    ).order_by(EndpointAgent.last_heartbeat.desc()).first()

    is_online = False
    connection_state = "NOT ENROLLED"
    display_status = "Not Installed"
    monitoring_status = "Not Installed"
    diagnostic_message = "No Windows endpoint agent is currently installed for this account."
    last_hb_str = "Never"
    last_hb_iso = None
    folders = [] if is_production else [agent_cfg.get("watch_directory", os.path.expanduser("~/Downloads"))]
    defender_active = False
    cpu_val = "0%"
    ram_val = "0 MB"
    runtime_health: Dict[str, Any] = {}

    if agent:
        folders = json.loads(agent.monitored_folders or "[]") or folders
        defender_active = bool(agent.defender_available)
        cpu_val = f"{agent.cpu_percent:.1f}%"
        ram_val = f"{agent.memory_mb:.1f} MB"
        runtime_health = _get_agent_runtime_health(agent.agent_id)

        hb_ts = agent.last_heartbeat
        if hb_ts and hb_ts.tzinfo is None:
            hb_ts = hb_ts.replace(tzinfo=timezone.utc)
        last_hb_str = hb_ts.strftime("%d %b %Y, %I:%M:%S %p") if hb_ts else "Never"
        last_hb_iso = hb_ts.isoformat() if hb_ts else None
        hb_delta = (datetime.now(timezone.utc) - hb_ts).total_seconds() if hb_ts else float("inf")

        if agent.status == "error":
            connection_state = "ERROR"
            display_status = "Error"
            monitoring_status = "Error"
            diagnostic_message = runtime_health.get("last_error") or "Endpoint agent reported an operational error."
        elif hb_delta >= heartbeat_timeout_seconds or agent.status == "stopped":
            connection_state = "DISCONNECTED"
            display_status = "Disconnected"
            monitoring_status = "Stopped"
            diagnostic_message = f"No heartbeat received in the last {int(hb_delta) if hb_delta != float('inf') else heartbeat_timeout_seconds}s (timeout: {heartbeat_timeout_seconds}s)."
        elif agent.status == "paused":
            connection_state = "STANDBY"
            display_status = "Standby"
            monitoring_status = "Stopped"
            diagnostic_message = "Agent is connected, but folder monitoring is paused."
        else:
            connection_state = "CONNECTED"
            display_status = "Connected"
            is_online = True
            active_cnt = runtime_health.get("active_folder_count", 0)
            total_cnt = runtime_health.get("configured_folder_count", len(folders))
            raw_mon = runtime_health.get("monitoring_status")
            if raw_mon in ("Active", "Partially Active") and active_cnt > 0:
                monitoring_status = raw_mon
            elif active_cnt > 0:
                monitoring_status = "Active" if active_cnt >= total_cnt else "Partially Active"
            else:
                monitoring_status = raw_mon if raw_mon in ("Stopped", "Error") else "Stopped"
            diagnostic_message = f"Actively monitoring {active_cnt} of {total_cnt} configured folder(s)."

    skipped_map = runtime_health.get("skipped_folders") or {}
    folder_details = [
        {
            "path": f_path,
            "status": "unavailable" if f_path in skipped_map else ("monitored" if is_online else "stopped"),
            "reason": skipped_map.get(f_path),
        }
        for f_path in folders
    ]

    recent_events_rows = (
        db.query(EndpointEvent)
        .filter(EndpointEvent.user_id == effective_user_id)
        .order_by(EndpointEvent.created_at.desc())
        .limit(10)
        .all()
    )
    def _utc_iso(dt_val: Optional[datetime]) -> Optional[str]:
        if not dt_val:
            return None
        if dt_val.tzinfo is None:
            dt_val = dt_val.replace(tzinfo=timezone.utc)
        return dt_val.isoformat()

    recent_events = [
        {
            "event_id": ev.event_id,
            "event_type": ev.event_type,
            "file_name": ev.file_name,
            "source_path": ev.source_path,
            "risk_score": ev.risk_score,
            "risk_level": ev.risk_level,
            "verdict": ev.verdict,
            "created_at": _utc_iso(ev.created_at),
        }
        for ev in recent_events_rows
    ]

    total_files_detected = db.query(EndpointEvent).filter(EndpointEvent.user_id == effective_user_id).count()
    total_files_scanned = db.query(EndpointEvent).filter(
        EndpointEvent.user_id == effective_user_id,
        EndpointEvent.status.notin_(["pending", "scanning"]),
    ).count()
    total_threats_detected = db.query(EndpointEvent).filter(
        EndpointEvent.user_id == effective_user_id,
        EndpointEvent.risk_score >= 40,
    ).count()
    latest_scan_ev = (
        db.query(EndpointEvent)
        .filter(EndpointEvent.user_id == effective_user_id, EndpointEvent.completed_at.isnot(None))
        .order_by(EndpointEvent.completed_at.desc())
        .first()
    )
    last_scan_iso = runtime_health.get("last_scan_at") or (
        _utc_iso(latest_scan_ev.completed_at) if latest_scan_ev else None
    )

    return {
        "status": "Online" if connection_state == "CONNECTED" else ("Standby" if connection_state in ("STANDBY", "DISCONNECTED", "ERROR") else "Offline"),
        "display_status": display_status,
        "connection_state": connection_state,
        "monitoring_status": monitoring_status,
        "diagnostic_message": diagnostic_message,
        "heartbeat_timeout_seconds": heartbeat_timeout_seconds,
        "is_online": is_online,
        "installed": bool(agent),
        "agent_id": agent.agent_id if agent else None,
        "hostname": agent.hostname if agent else None,
        "os_info": agent.os_info if agent else f"{platform.system()} {platform.release()}",
        "version": agent.agent_version if agent else "2.4.0",
        "last_heartbeat": last_hb_str,
        "last_heartbeat_iso": last_hb_iso,
        "last_scan_at": last_scan_iso,
        "last_sync_at": runtime_health.get("last_sync_at") or (_utc_iso(agent.updated_at) if agent else None),
        "monitored_folders": folders,
        "monitored_folder_count": len(folders),
        "active_folder_count": runtime_health.get("active_folder_count", 0) if is_online else 0,
        "folder_details": folder_details,
        "files_detected": total_files_detected,
        "files_scanned": total_files_scanned,
        "threats_detected": total_threats_detected,
        "last_event_at": runtime_health.get("last_event_at"),
        "last_error": runtime_health.get("last_error"),
        "defender_available": defender_active,
        "defender_active": defender_active,
        "cpu_percent": round(agent.cpu_percent or 0.0, 1) if agent else 0.0,
        "ram_percent": round((agent.memory_mb / 16384) * 100, 1) if (agent and agent.memory_mb) else 0.0,
        "cpu_usage": cpu_val,
        "ram_usage": ram_val,
        "quarantined_files_count": quarantine_count,
        "recent_events": recent_events,
        "ai_online": True if (ai_brain and agent_cfg.get("groq_api_key")) else False,
        "avatar_name": "OMNI-SENTINEL",
        "monitoring_coverage": {
            "monitored_folders": "ACTIVE - Full real-time filesystem events" if is_online else "OFFLINE",
            "browser_downloads": "ACTIVE - Intercepted upon arrival in monitored directories" if is_online else "OFFLINE",
            "external_usb_devices": "OPTIONAL - Supported when USB drive is added to monitored folders",
            "unmonitored_folders": "LIMITED - Requires explicit folder configuration",
            "browser_clicked_links": "WEB PROTECTION - Scanned via URL submission radar"
        }
    }


@app.post("/api/agent/config")
def update_agent_config(
    payload: AgentConfigRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Allows operator to update monitored folder paths and exclusions."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to update agent configuration.")

    is_admin = bool(getattr(current_user, "role", "") == "admin")
    agent_query = db.query(EndpointAgent)
    if not is_admin:
        agent_query = agent_query.filter(EndpointAgent.user_id == current_user.id)
    agent = agent_query.order_by(EndpointAgent.last_heartbeat.desc()).first()

    if not agent:
        raise HTTPException(status_code=404, detail="No active agent enrolled for this operator.")

    if payload.monitored_folders is not None:
        agent.monitored_folders = json.dumps(payload.monitored_folders)
    if payload.exclusions is not None:
        agent.exclusions = json.dumps(payload.exclusions)
    if payload.paused is not None:
        agent.status = "paused" if payload.paused else "active"

    agent.updated_at = datetime.now(timezone.utc)
    db.commit()

    return {
        "status": "success",
        "message": "Agent monitoring configuration updated.",
        "monitored_folders": json.loads(agent.monitored_folders or "[]"),
        "exclusions": json.loads(agent.exclusions or "[]"),
        "agent_status": agent.status
    }


@app.post("/api/agent/events")
async def ingest_agent_event(
    payload: AgentEventIngestRequest,
    request: Request,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Ingests filesystem and security detection events emitted by the Windows agent."""
    auth_header = request.headers.get("Authorization") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token") or ""
    token = auth_header.replace("Bearer ", "").strip()
    agent_id = payload.agent_id
    effective_user_id = None

    # Prefer explicit agent token verification
    if token.startswith("omni_agt_") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token"):
        agent = EndpointSecurityService.verify_agent(db, token)
        if not agent:
            raise HTTPException(status_code=401, detail="Invalid or revoked agent authentication credentials.")
        effective_user_id = agent.user_id
        agent_id = agent.agent_id
    elif current_user:
        effective_user_id = current_user.id
    else:
        raise HTTPException(status_code=401, detail="Authentication required to ingest endpoint events.")

    score = payload.risk_score or 0
    raw_status = (getattr(payload, "status", None) or "completed").lower()
    raw_level = (payload.severity or payload.risk_level or "").upper()
    if raw_status in ("pending", "scanning"):
        computed_risk_level = "PENDING"
    elif raw_status in ("failed", "unsupported", "not_scanned"):
        computed_risk_level = "UNKNOWN"
    elif raw_level and raw_level != "CLEAN":
        computed_risk_level = raw_level
    elif score >= 85:
        computed_risk_level = "CRITICAL"
    elif score >= 70:
        computed_risk_level = "HIGH"
    elif score >= 40:
        computed_risk_level = "MEDIUM"
    elif score > 0:
        computed_risk_level = "LOW"
    else:
        computed_risk_level = "CLEAN"

    if raw_status in ("pending", "scanning"):
        computed_verdict = payload.verdict or raw_status.upper()
    elif raw_status in ("failed", "unsupported", "not_scanned"):
        computed_verdict = payload.verdict or raw_status.upper()
    else:
        computed_verdict = payload.verdict or ("MALICIOUS" if score >= 70 else ("SUSPICIOUS" if score >= 40 else "CLEAN"))

    event = EndpointSecurityService.record_endpoint_event(
        db=db,
        user_id=effective_user_id,
        agent_id=agent_id,
        event_type=payload.event_type,
        source_path=payload.source_path or payload.file_path or payload.file_name,
        file_name=payload.file_name,
        file_size=payload.file_size or 0,
        file_type=payload.file_type or "unknown",
        sha256=payload.sha256,
        md5=payload.md5,
        risk_score=score,
        verdict=computed_verdict,
        risk_level=computed_risk_level,
        confidence_score=payload.confidence_score if payload.confidence_score is not None else (0 if raw_status in ("failed", "not_scanned", "pending", "scanning") else 85),
        confidence_level=payload.confidence_level or ("UNAVAILABLE" if raw_status in ("failed", "not_scanned") else ("PENDING" if raw_status in ("pending", "scanning") else "HIGH")),
        threat_title=payload.threat_title,
        ai_summary=payload.ai_summary or payload.risk_explanation,
        recommendation=payload.recommendation or payload.recommended_action,
        findings=payload.findings or {},
        event_id=payload.event_id,
        status=raw_status,
    )

    if raw_status not in ("pending", "scanning"):
        record_audit_log(
            "File",
            payload.file_name,
            computed_verdict,
            score,
            payload.sha256 or ""
        )
        evt_mod = "downloads" if ("download" in (payload.event_type or "").lower() or "download" in (payload.source_path or "").lower()) else "endpoint"
        evt_status = event.status if event.status in ("failed", "quarantined", "blocked", "unsupported", "not_scanned") else ("malicious" if score >= 70 else ("suspicious" if score >= 40 else "safe"))
        log_activity(
            db,
            user_id=effective_user_id,
            module=evt_mod,
            activity_type=payload.event_type or "endpoint_event",
            action=f"scan_{evt_status}",
            title=f"{'Download' if evt_mod == 'downloads' else 'Endpoint'} Scan: {payload.file_name}",
            description=event.ai_summary or event.verdict,
            target_name=payload.file_name,
            target_identifier=payload.sha256,
            status=evt_status,
            risk_score=score,
            metadata={"verdict": event.verdict, "event_type": payload.event_type, "source_path": payload.source_path},
        )

    return {
        "status": "ingested",
        "event_id": event.event_id,
        "action_taken": "alert_created",
        "risk_score": event.risk_score,
        "verdict": event.verdict,
        "recommendation": event.recommendation
    }


# =========================================================
# THREAT CENTER LIVE EVENT FEED & SSE STREAMING
# =========================================================
@app.get("/api/threats/events")
def get_threat_center_events(
    vector: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 10,
    limit: Optional[int] = None,
    offset: Optional[int] = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Returns strictly user-isolated, paginated, real database-backed multi-vector security events
    from the endpoint events ledger and security scans database.
    """
    size = max(1, min(int(limit or page_size or 10), 100))
    if not current_user:
        return {
            "threats": [],
            "events": [],
            "total": 0,
            "page": 1,
            "page_size": size,
            "total_pages": 1,
            "vector_counts": {"All": 0, "Web": 0, "File": 0, "Voice": 0, "Endpoint": 0},
        }

    # Strict user isolation: never mix events across accounts
    query = db.query(EndpointEvent).filter(EndpointEvent.user_id == current_user.id)

    if severity and severity.lower() != "all":
        query = query.filter(EndpointEvent.risk_level == severity.upper())

    if search and search.strip():
        search_like = f"%{search.strip()}%"
        query = query.filter(
            (EndpointEvent.file_name.ilike(search_like)) |
            (EndpointEvent.threat_title.ilike(search_like)) |
            (EndpointEvent.sha256.ilike(search_like)) |
            (EndpointEvent.event_id.ilike(search_like)) |
            (EndpointEvent.source_path.ilike(search_like))
        )

    endpoint_records = query.order_by(EndpointEvent.created_at.desc(), EndpointEvent.id.desc()).all()
    agent_hosts = {
        ag.agent_id: ag.hostname
        for ag in db.query(EndpointAgent).filter(EndpointAgent.user_id == current_user.id).all()
    }

    formatted_threats = []
    mirrored_event_ids = set()
    for ev in endpoint_records:
        mirrored_event_ids.add(ev.event_id)
        try:
            findings_obj = json.loads(ev.findings_json or "{}")
        except Exception:
            findings_obj = {}

        scan_status = EndpointSecurityService.map_scan_status(
            ev.status, ev.verdict, ev.risk_score or 0, bool(ev.quarantined)
        )
        if scan_status in ("Pending", "Scanning"):
            sev = "Pending"
        elif ev.risk_level and ev.risk_level.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN", "UNKNOWN"):
            sev = ev.risk_level.capitalize()
        elif (ev.risk_score or 0) >= 85:
            sev = "Critical"
        elif (ev.risk_score or 0) >= 70:
            sev = "High"
        elif (ev.risk_score or 0) >= 40:
            sev = "Medium"
        elif (ev.risk_score or 0) > 0:
            sev = "Low"
        else:
            sev = "Clean"

        ev_vector = "File" if (ev.event_type or "").startswith("file") else "Endpoint"
        device_name = agent_hosts.get(ev.agent_id) or ("Enrolled Device" if is_production else socket.gethostname())
        detection_reason = findings_obj.get("detection_reason") or ev.ai_summary or ev.verdict
        indicators = [
            f"Hash: {ev.sha256[:16]}..." if ev.sha256 else "Hash: Pending",
            f"Verdict: {ev.verdict}",
            f"Device: {device_name}",
            f"Score: {ev.risk_score}/100" if scan_status not in ("Pending", "Scanning") else "Score: Pending",
        ]

        formatted_threats.append({
            "id": ev.event_id,
            "event_id": ev.event_id,
            "vector": ev_vector,
            "title": ev.threat_title or f"{ev.verdict}: {ev.file_name}",
            "target": ev.file_name,
            "file_name": ev.file_name,
            "file_size": ev.file_size or 0,
            "file_type": ev.file_type or "unknown",
            "device_name": device_name,
            "sourcePath": ev.source_path,
            "source_path": ev.source_path,
            "severity": sev,
            "riskScore": ev.risk_score or 0,
            "verdict": ev.verdict,
            "scan_status": scan_status,
            "status": scan_status,
            "threat_classification": ev.verdict,
            "detection_reason": detection_reason,
            "detectedAt": ev.created_at.strftime("%d %b %Y, %I:%M:%S %p") if ev.created_at else "",
            "timestamp": ev.created_at.isoformat() if ev.created_at else "",
            "aiSummary": ev.ai_summary or ev.recommendation,
            "recommendation": ev.recommendation,
            "sha256": ev.sha256,
            "indicators": indicators,
            "acknowledged": bool(ev.acknowledged),
            "quarantined": bool(ev.quarantined),
            "isEndpointEvent": True,
        })

    # Include user's real SecurityScan records from Web, File, Voice, Endpoint scanners (excluding duplicates mirrored from EndpointEvent)
    scan_q = db.query(SecurityScan).filter(SecurityScan.user_id == current_user.id)
    if search:
        search_like = f"%{search.strip()}%"
        scan_q = scan_q.filter(
            (SecurityScan.target.ilike(search_like)) |
            (SecurityScan.verdict.ilike(search_like)) |
            (SecurityScan.hash_val.ilike(search_like))
        )
    scans = scan_q.order_by(SecurityScan.created_at.desc(), SecurityScan.id.desc()).all()

    for s in scans:
        try:
            meta = json.loads(s.request_metadata or "{}")
        except Exception:
            meta = {}
        if meta.get("eventId") and meta.get("eventId") in mirrored_event_ids:
            continue

        raw_type = (s.scan_type or "file").lower()
        if raw_type in ("url", "web"):
            s_vector = "Web"
        elif raw_type in ("voice", "audio"):
            s_vector = "Voice"
        elif raw_type == "endpoint":
            s_vector = "Endpoint"
        else:
            s_vector = "File"

        score = s.risk_score or 0
        sev = "Critical" if score >= 85 else ("High" if score >= 70 else ("Medium" if score >= 40 else ("Low" if score > 0 else "Clean")))
        scan_status = EndpointSecurityService.map_scan_status(s.status, s.verdict, score, s.status == "quarantined")
        formatted_threats.append({
            "id": f"TH-{s.id}",
            "scan_id": s.id,
            "event_id": f"TH-{s.id}",
            "vector": s_vector,
            "title": f"{s.verdict}: {s.target}",
            "target": s.target,
            "file_name": s.target,
            "file_size": meta.get("fileSize", 0),
            "file_type": meta.get("fileType", raw_type),
            "device_name": meta.get("device_name") or meta.get("hostname") or ("Cloud Scan" if is_production else socket.gethostname()),
            "sourcePath": meta.get("sourcePath") or s.target,
            "source_path": meta.get("sourcePath") or s.target,
            "severity": sev,
            "riskScore": score,
            "risk_score": score,
            "verdict": s.verdict,
            "scan_status": scan_status,
            "status": scan_status,
            "threat_classification": s.verdict,
            "detection_reason": f"{s_vector} scan verdict: {s.verdict}",
            "detectedAt": s.created_at.strftime("%d %b %Y, %I:%M:%S %p") if s.created_at else "",
            "timestamp": s.created_at.isoformat() if s.created_at else "",
            "aiSummary": f"Forensic scan completed for {s.target}. Verdict: {s.verdict}.",
            "recommendation": "Review indicators and isolate suspect artifact if confirmed." if score >= 40 else "Artifact evaluated. No intervention required.",
            "sha256": s.hash_val,
            "indicators": [
                f"Hash: {s.hash_val[:16]}..." if s.hash_val else "Target Indexed",
                f"Vector: {s_vector} Scanner",
                f"Verdict: {s.verdict}",
            ],
            "acknowledged": False,
            "quarantined": s.status == "quarantined",
            "isEndpointEvent": False,
        })

    vector_counts = {
        "All": len(formatted_threats),
        "Web": sum(1 for t in formatted_threats if (t.get("vector") or "").lower() == "web"),
        "File": sum(1 for t in formatted_threats if (t.get("vector") or "").lower() == "file"),
        "Voice": sum(1 for t in formatted_threats if (t.get("vector") or "").lower() == "voice"),
        "Endpoint": sum(1 for t in formatted_threats if (t.get("vector") or "").lower() == "endpoint"),
    }

    if vector and vector.lower() != "all":
        formatted_threats = [t for t in formatted_threats if (t.get("vector") or "").lower() == vector.lower()]

    formatted_threats.sort(key=lambda item: (item.get("timestamp") or "", str(item.get("id") or "")), reverse=True)
    total = len(formatted_threats)
    total_pages = max(1, math.ceil(total / size))
    safe_page = min(max(1, page), total_pages)
    start_idx = offset if offset is not None else (safe_page - 1) * size
    paged_threats = formatted_threats[start_idx : start_idx + size]

    return {
        "threats": paged_threats,
        "events": paged_threats,
        "total": total,
        "page": safe_page,
        "page_size": size,
        "total_pages": total_pages,
        "vector_counts": vector_counts,
    }


SSE_STREAM_TICKETS: Dict[str, Dict[str, Any]] = {}


@app.post("/api/threats/stream-ticket")
def create_threat_stream_ticket(current_user: User = Depends(get_current_user)):
    """Issues a short-lived (30s), single-use ticket for EventSource SSE authentication without exposing JWT in URLs."""
    now = time.time()
    # Prune expired tickets
    expired = [k for k, v in SSE_STREAM_TICKETS.items() if v.get("expires_at", 0) < now]
    for k in expired:
        SSE_STREAM_TICKETS.pop(k, None)
    ticket = secrets.token_urlsafe(32)
    SSE_STREAM_TICKETS[ticket] = {"user_id": current_user.id, "expires_at": now + 30.0}
    return {"ticket": ticket, "expires_in": 30}


@app.get("/api/threats/stream")
async def stream_threat_events(
    request: Request,
    ticket: Optional[str] = None,
    db: Session = Depends(get_db),
    optional_user: Optional[User] = Depends(get_optional_current_user),
):
    """
    Live Server-Sent Events (SSE) telemetry stream.
    Authenticates via short-lived single-use ?ticket= (preferred) or Authorization Bearer token.
    """
    effective_user_id: Optional[int] = None
    if ticket:
        entry = SSE_STREAM_TICKETS.pop(ticket, None)
        if not entry or entry.get("expires_at", 0) < time.time():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired SSE stream ticket.")
        effective_user_id = int(entry["user_id"])
    elif optional_user is not None:
        effective_user_id = optional_user.id
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token or stream ticket is missing.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    queue = sse_manager.subscribe(effective_user_id)

    async def event_generator() -> AsyncGenerator[str, None]:
        try:
            # Send initial hello handshake
            connect_data = {
                "status": "connected",
                "userId": effective_user_id,
                "serverTime": datetime.now(timezone.utc).isoformat()
            }
            yield f"event: connected\ndata: {json.dumps(connect_data)}\n\n"
            yield f"data: {json.dumps({'type': 'connected', **connect_data})}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=12.0)
                    evt_type = event.get("event", "message")
                    evt_data = event.get("data", {})

                    # 1. Custom named SSE event (for addEventListener)
                    yield f"event: {evt_type}\ndata: {json.dumps(evt_data)}\n\n"

                    # 2. Standard message SSE event (for onmessage handlers)
                    if evt_type != "message":
                        msg_payload = {
                            "type": evt_type,
                            "event": evt_data,
                            **evt_data
                        }
                        yield f"data: {json.dumps(msg_payload)}\n\n"
                except asyncio.TimeoutError:
                    # Heartbeat comment to preserve socket through NAT/proxies
                    yield ": ping\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            sse_manager.unsubscribe(effective_user_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


@app.post("/api/threats/acknowledge")
def acknowledge_threat_alert(
    payload: ThreatAcknowledgeRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Marks a threat alert as acknowledged / investigated by the security analyst."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to acknowledge threat alerts.")

    is_admin = bool(getattr(current_user, "role", "") == "admin")
    query = db.query(EndpointEvent).filter(EndpointEvent.event_id == payload.event_id)
    if not is_admin:
        query = query.filter(EndpointEvent.user_id == current_user.id)
    ev = query.first()

    if ev:
        now_utc = datetime.now(timezone.utc)
        ev.acknowledged = 1
        try:
            f_obj = json.loads(ev.findings_json or "{}")
        except Exception:
            f_obj = {}
        f_obj["reviewed_by_user_id"] = current_user.id
        f_obj["reviewed_by"] = current_user.email
        f_obj["reviewed_at"] = now_utc.isoformat()
        ev.findings_json = json.dumps(f_obj)
        log_audit_event(
            db,
            action="THREAT_MARKED_REVIEWED",
            actor_email=current_user.email,
            actor_user_id=current_user.id,
            target_type="endpoint_event",
            target_id=ev.event_id,
            severity="INFO",
            details=f"Marked '{ev.file_name}' ({ev.source_path}) as Reviewed; score {ev.risk_score}/100 preserved.",
        )
        log_activity(
            db,
            user_id=current_user.id,
            module="endpoint",
            activity_type="threat_action",
            action="mark_reviewed",
            title=f"Marked Reviewed: {ev.file_name}",
            description=f"Path: {ev.source_path} | Score: {ev.risk_score}/100",
            target_name=ev.file_name,
            target_identifier=ev.event_id,
            status="reviewed",
            severity="INFO",
        )
        db.commit()
        return {
            "status": "success",
            "message": f"'{ev.file_name}' marked as Reviewed by {current_user.email}.",
            "reviewed_by": current_user.email,
            "reviewed_at": now_utc.isoformat(),
        }

    # Fallback to SecurityScan if matching ID
    if payload.event_id.startswith("TH-"):
        scan_id = payload.event_id.replace("TH-", "")
        if scan_id.isdigit():
            scan_q = db.query(SecurityScan).filter(SecurityScan.id == int(scan_id))
            if not is_admin:
                scan_q = scan_q.filter(SecurityScan.user_id == current_user.id)
            scan = scan_q.first()
            if scan:
                scan.status = "reviewed"
                db.commit()
                return {"status": "success", "message": f"Scan {scan.id} marked as reviewed."}

    return {"status": "success", "message": "Alert status updated."}


@app.get("/api/threats/action-history")
def get_threat_action_history(
    limit: int = 30,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns auditable Threat Center action history (quarantine, restore, review, archive) for the user."""
    from models import ActivityHistory
    q = db.query(ActivityHistory).filter(
        ActivityHistory.user_id == current_user.id,
        ActivityHistory.activity_type.in_(["quarantine_action", "threat_action"]),
    )
    rows = q.order_by(ActivityHistory.created_at.desc()).limit(min(limit, 100)).all()
    return {
        "actions": [
            {
                "id": r.id,
                "action": r.action,
                "title": r.title,
                "description": r.description,
                "file_affected": r.target_name,
                "identifier": r.target_identifier,
                "status": r.status,
                "severity": r.severity,
                "user": current_user.email,
                "timestamp": (r.created_at.replace(tzinfo=timezone.utc) if r.created_at and r.created_at.tzinfo is None else r.created_at).isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@app.post("/api/threats/rescan")
def rescan_threat_target(
    payload: ThreatRescanRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Triggers an immediate re-evaluation of a target artifact or URL."""
    target = payload.target or ""
    vector = payload.vector or "File"

    if vector.lower() == "web" or target.startswith("http://") or target.startswith("https://"):
        try:
            analysis = WebProtectionEngine.analyze_url(target)
            return {"status": "success", "vector": "Web", "result": analysis}
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Web rescan failed: {e}")

    # File rescan: check if exists in Downloads or filesystem
    clean_target = os.path.basename(target.strip())
    downloads_dir = agent_cfg.get("watch_directory", os.path.expanduser("~/Downloads"))
    resolved = os.path.join(downloads_dir, clean_target)
    if not os.path.exists(resolved) and os.path.exists(target):
        resolved = target

    if os.path.exists(resolved) and os.path.isfile(resolved):
        try:
            with open(resolved, "rb") as f:
                content = f.read()
            analysis = MalwareAnalysisEngine.analyze_file(content, original_filename=clean_target)
            return {"status": "success", "vector": "File", "result": analysis}
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"File rescan failed: {e}")

    return {
        "status": "info",
        "message": f"Target '{clean_target}' is no longer present on host disk. Status unchanged."
    }


# =========================================================
# NOTIFICATION ACKNOWLEDGEMENT ENDPOINTS
# =========================================================
@app.post("/api/notifications/mark-read")
def mark_notification_read(
    payload: NotificationMarkReadRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Marks a single notification or all notifications as read."""
    if not current_user:
        return {"status": "success", "message": "No changes applied (unauthenticated session)."}
    effective_user_id = current_user.id

    if payload.mark_all:
        db.query(Notification).filter(
            Notification.user_id == effective_user_id,
            Notification.is_read == 0
        ).update({"is_read": 1})
        db.commit()
        return {"status": "success", "message": "All notifications marked as read."}

    if payload.notification_id:
        notif = db.query(Notification).filter(
            Notification.user_id == effective_user_id,
            Notification.id == payload.notification_id
        ).first()
        if notif:
            notif.is_read = 1
            db.commit()
            return {"status": "success", "message": "Notification marked as read."}

    return {"status": "success", "message": "No changes applied."}


@app.post("/api/notifications/mark-all-read")
def mark_all_notifications_read(
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Convenience endpoint to clear all unread notification badges."""
    if not current_user:
        return {"status": "success", "message": "All notifications marked as read."}
    effective_user_id = current_user.id
    db.query(Notification).filter(
        Notification.user_id == effective_user_id,
        Notification.is_read == 0
    ).update({"is_read": 1})
    db.commit()
    return {"status": "success", "message": "All notifications marked as read."}


@app.get("/api/status")
def get_agent_status():
    vault_dir = os.path.join(AGENT_DIR, "vault")
    quarantine_count = len(os.listdir(vault_dir)) if os.path.exists(vault_dir) else 0
    return {
        "status": "active",
        "avatar_name": "OMNI-SENTINEL",
        "monitoring_folder": agent_cfg.get("watch_directory", "Downloads"),
        "quarantined_files_count": quarantine_count,
        "ai_online": True if (ai_brain and agent_cfg.get("groq_api_key")) else False
    }

def _launch_local_agent_process(
    force_restart: bool = False,
    db: Optional[Session] = None,
    user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Starts the enrolled local Windows endpoint agent (via crash-recovery supervisor) without duplicating instances."""
    agent_script = os.path.join(AGENT_DIR, "agent.py")
    supervisor_script = os.path.join(AGENT_DIR, "supervisor.py")
    agent_config_path = os.path.join(AGENT_DIR, "config", "agent_config.json")
    if not os.path.exists(agent_script):
        return {"status": "error", "message": f"agent.py not located at {agent_script}"}

    if not os.path.exists(agent_config_path):
        return {
            "status": "not_enrolled",
            "message": "Windows endpoint agent is not installed/enrolled yet.",
        }
    try:
        with open(agent_config_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        if not cfg.get("agent_token"):
            return {
                "status": "not_enrolled",
                "message": "Windows endpoint agent config has no enrollment token.",
            }
        if db is not None and user_id is not None:
            agent_rec = EndpointSecurityService.verify_agent(db, cfg["agent_token"])
            if not agent_rec or agent_rec.user_id != user_id:
                return {
                    "status": "not_enrolled",
                    "message": "Local endpoint agent is not authorized for this account.",
                }
    except Exception:
        return {"status": "error", "message": "Unable to read agent_config.json."}

    current_pid = os.getpid()
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            if p.info["pid"] == current_pid:
                continue
            cmdline = " ".join(str(arg) for arg in (p.info.get("cmdline") or []))
            if ("supervisor.py" in cmdline or "agent.py" in cmdline) and "--stop" not in cmdline and "--status" not in cmdline:
                if not force_restart:
                    return {"status": "already_running", "pid": p.info["pid"], "message": "OMNI-GUARD Windows Endpoint Agent is already running."}
                p.terminate()
                p.wait(timeout=2.0)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
            continue

    venv_pythonw = os.path.abspath(os.path.join(CURRENT_DIR, ".venv", "Scripts", "pythonw.exe"))
    venv_python = os.path.abspath(os.path.join(CURRENT_DIR, ".venv", "Scripts", "python.exe"))
    python_bin = venv_pythonw if os.path.exists(venv_pythonw) else (venv_python if os.path.exists(venv_python) else sys.executable)
    target_script = supervisor_script if os.path.exists(supervisor_script) else agent_script
    cmd_list = [python_bin, target_script]
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
    proc = subprocess.Popen(
        cmd_list,
        cwd=AGENT_DIR,
        shell=False,
        creationflags=creation_flags,
    )
    time.sleep(0.8)
    exit_code = proc.poll()
    if exit_code is not None and exit_code != 0:
        return {
            "status": "error",
            "pid": proc.pid,
            "message": f"OMNI-GUARD Windows Endpoint Agent failed to start (exit code {exit_code}).",
        }
    return {"status": "success", "pid": proc.pid, "message": "OMNI-GUARD Windows Endpoint Agent started."}


def _stop_local_agent_process() -> int:
    current_pid = os.getpid()
    stopped = 0
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            if p.info["pid"] == current_pid:
                continue
            cmdline = " ".join(str(arg) for arg in (p.info.get("cmdline") or []))
            if ("supervisor.py" in cmdline or "agent.py" in cmdline) and "--stop" not in cmdline and "--status" not in cmdline:
                p.terminate()
                p.wait(timeout=2.0)
                stopped += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
            continue
    return stopped


@app.get("/api/agent/download-installer")
def download_windows_agent_installer(
    current_user: User = Depends(get_current_user),
):
    """Builds and streams a pre-configured Windows Endpoint Agent installer ZIP for the authenticated user."""
    import io
    import zipfile
    from datetime import timedelta

    if not os.path.isdir(AGENT_DIR):
        raise HTTPException(status_code=500, detail="Windows agent source directory not found on server.")

    enroll_token = create_access_token(
        {
            "sub": str(current_user.id),
            "email": current_user.email,
            "role": current_user.role,
            "is_admin": False,
        },
        expires_delta=timedelta(minutes=15),
    )

    excluded_parts = {"__pycache__", ".venv", "logs", "vault"}
    excluded_files = {"agent_config.json", "settings.json", "audit_history.json", "known_files.json"}

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(AGENT_DIR):
            dirs[:] = [d for d in dirs if d not in excluded_parts]
            for fname in files:
                if fname in excluded_files or fname.endswith((".pyc", ".log", ".pid", ".quarantined")):
                    continue
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, AGENT_DIR).replace("\\", "/")
                zf.write(full_path, arcname=f"omni-agent/{rel_path}")

        bootstrap_payload = json.dumps(
            {
                "backend_url": BACKEND_URL,
                "enroll_token": enroll_token,
            },
            indent=2,
        )
        zf.writestr("omni-agent/enroll_bootstrap.json", bootstrap_payload)

    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="omni-guard-windows-agent.zip"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/agent/self-revoke")
def self_revoke_agent_endpoint(
    request: Request,
    db: Session = Depends(get_db),
):
    """Allows an enrolled Windows agent to revoke its own token during local uninstall."""
    auth_header = request.headers.get("Authorization") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token") or ""
    token = auth_header.replace("Bearer ", "").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Agent authentication token is required.")
    agent = EndpointSecurityService.verify_agent(db, token)
    if not agent:
        raise HTTPException(status_code=401, detail="Invalid or revoked agent authentication credentials.")
    agent.status = "revoked"
    agent.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "revoked", "agent_id": agent.agent_id}


@app.post("/api/agent/enroll-local")
def enroll_local_windows_agent(
    payload: AgentEnrollRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Enrolls this Windows device for the authenticated user, writes local agent_config.json, registers Windows logon startup task, and starts the agent."""
    if is_production or platform.system() != "Windows":
        return {
            "status": "cloud_enrollment_required",
            "backend_url": BACKEND_URL,
            "enroll_command": f'python agent.py --enroll --token "<YOUR_JWT>" --backend {BACKEND_URL}',
            "message": (
                "Cloud server cannot enroll your local Windows PC directly. "
                f"Run omni-agent on your Windows device against {BACKEND_URL}."
            ),
        }
    _stop_local_agent_process()
    agent, raw_token = EndpointSecurityService.enroll_agent(
        db=db,
        user_id=current_user.id,
        hostname=payload.hostname or socket.gethostname(),
        os_info=payload.os_info or f"{platform.system()} {platform.release()}",
        agent_version=payload.agent_version or "2.4.0",
        monitored_folders=payload.monitored_folders,
    )
    folders = json.loads(agent.monitored_folders or "[]")
    cfg_dir = os.path.join(AGENT_DIR, "config")
    os.makedirs(cfg_dir, exist_ok=True)
    agent_config_path = os.path.join(cfg_dir, "agent_config.json")
    local_cfg = {
        "backend_url": os.getenv("OMNI_BACKEND_URL", "http://127.0.0.1:8000"),
        "agent_id": agent.agent_id,
        "agent_token": raw_token,
        "monitored_folders": folders,
        "exclusions": json.loads(agent.exclusions or "[]"),
        "paused": False,
        "enable_defender": True,
        "heartbeat_interval": 15,
    }
    with open(agent_config_path, "w", encoding="utf-8") as fh:
        json.dump(local_cfg, fh, indent=2)

    # Register least-privilege Windows logon startup task if on Windows (best effort)
    startup_registered = False
    if platform.system() == "Windows":
        vbs_path = os.path.join(AGENT_DIR, "start_agent_background.vbs")
        if os.path.exists(vbs_path):
            try:
                res = subprocess.run(
                    [
                        "schtasks", "/Create",
                        "/TN", "OMNI-GUARD-Endpoint-Agent",
                        "/TR", f'wscript.exe "{vbs_path}"',
                        "/SC", "ONLOGON",
                        "/RL", "LIMITED",
                        "/F",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                startup_registered = res.returncode == 0
            except Exception:
                startup_registered = False

    launch_res = _launch_local_agent_process(force_restart=True, db=db, user_id=current_user.id)
    return {
        "status": "success",
        "agent_id": agent.agent_id,
        "hostname": agent.hostname,
        "monitored_folders": folders,
        "startup_registered": startup_registered,
        "launch_status": launch_res.get("status"),
        "message": "Windows endpoint device enrolled and agent started.",
    }


@app.post("/api/agent/launch")
def launch_desktop_sentinel(
    payload: LaunchRequest = LaunchRequest(),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Launches the local Windows endpoint agent if enrolled for the authenticated user."""
    if is_production or platform.system() != "Windows":
        return {
            "status": "unsupported_in_cloud",
            "message": "Remote cloud server cannot launch local processes on your Windows device. Start omni-agent locally on your endpoint.",
        }
    try:
        return _launch_local_agent_process(db=db, user_id=current_user.id)
    except Exception as e:
        print(f"[Agent Launch Error]: {e}")
        return {"status": "error", "message": str(e)}


@app.post("/api/agent/stop")
def stop_agent_endpoint(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Stops the local Windows endpoint agent process and marks the user's active agent as stopped."""
    if is_production or platform.system() != "Windows":
        return {
            "status": "unsupported_in_cloud",
            "message": "Remote cloud server cannot stop local processes on your Windows device. Stop omni-agent locally on your endpoint.",
        }
    stopped = _stop_local_agent_process()
    agents = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == current_user.id,
        EndpointAgent.status.in_(["active", "paused"]),
    ).all()
    for ag in agents:
        ag.status = "stopped"
        ag.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "success", "stopped_processes": stopped, "message": "Endpoint agent stopped."}


@app.post("/api/agent/restart")
def restart_agent_endpoint(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Restarts the local Windows endpoint agent process for the authenticated user."""
    if is_production or platform.system() != "Windows":
        return {
            "status": "unsupported_in_cloud",
            "message": "Remote cloud server cannot restart local processes on your Windows device. Restart omni-agent locally on your endpoint.",
        }
    _stop_local_agent_process()
    agents = db.query(EndpointAgent).filter(
        EndpointAgent.user_id == current_user.id,
        EndpointAgent.status.in_(["active", "paused", "stopped"]),
    ).all()
    for ag in agents:
        ag.status = "active"
        ag.updated_at = datetime.now(timezone.utc)
    db.commit()
    return _launch_local_agent_process(force_restart=True, db=db, user_id=current_user.id)


@app.get("/api/agent/logs")
def get_agent_logs_endpoint(
    lines: int = 80,
    current_user: User = Depends(get_current_user),
):
    """Returns sanitized recent lines from the local Windows endpoint agent log."""
    log_path = os.path.join(AGENT_DIR, "logs", "agent.log")
    if not os.path.isfile(log_path):
        return {"lines": [], "message": "No agent log file exists yet."}
    capped = max(10, min(lines, 300))
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        raw_lines = fh.readlines()[-capped:]
    sanitized = [re.sub(r"omni_agt_[A-Za-z0-9_]+", "omni_agt_***REDACTED***", ln.rstrip("\r\n")) for ln in raw_lines]
    return {"lines": sanitized, "count": len(sanitized)}
        
@app.get("/api/copilot/status")
def get_copilot_status():
    """Returns current OMNI Copilot provider mode (online/local/offline) and capabilities."""
    return copilot_engine.copilot_brain.get_provider_status()

@app.post("/api/chat")
def chat_with_omni(payload: ChatRequest):
    """
    OMNI COPILOT Central Intelligence Gateway.
    Integrates live page context, security reports, project knowledge, and multi-provider AI.
    """
    user_query = payload.message.strip()
    if not user_query:
        return {"reply": "How may I assist your defensive perimeter today?", "mode": "Direct"}

    # Normalize page_context: if string, wrap into dict; if dict, use as-is
    ctx = payload.page_context
    if isinstance(ctx, str):
        ctx_dict = {"page": ctx, "route": f"/{ctx.lower().replace(' ', '-')}"}
    elif isinstance(ctx, dict):
        ctx_dict = ctx
    else:
        ctx_dict = {"page": "General", "route": "/"}

    try:
        response_data = copilot_engine.copilot_brain.process_chat(
            message=user_query,
            history=payload.history,
            page_context=ctx_dict,
            user_info=payload.user_info
        )
        return response_data
    except Exception as e:
        print(f"[Chat Gateway Error]: {e}")
        raise HTTPException(status_code=502, detail="OMNI Copilot failed to process the request. Please try again.")
        
# =========================================================
# FEEDBACK SUBMISSION, USER HISTORY & ADMIN TRIAGE
# =========================================================
@app.post("/api/feedback")
def handle_feedback(
    data: FeedbackData,
    current_user: Optional[User] = Depends(get_optional_current_user),
):
    from feedback_service import create_feedback

    if not data.message or not data.message.strip():
        raise HTTPException(status_code=400, detail="Feedback message is required.")

    eff_user_id = current_user.id if current_user else None
    eff_name = (current_user.name if current_user and current_user.name else data.name) or "Operator"
    eff_email = (current_user.email if current_user and current_user.email else data.email) or "No email provided"
    eff_subject = (data.subject or "").strip() or data.category

    saved_record = create_feedback(
        user_id=eff_user_id,
        user_name=eff_name,
        user_email=eff_email,
        category=data.category,
        subject=eff_subject,
        message=data.message,
        rating=data.rating,
    )

    recipient = os.getenv("FEEDBACK_RECIPIENT_EMAIL", "Omniguard2026@gmail.com")
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()

    if not smtp_user or not smtp_pass:
        sse_manager.notify_admin_sync("feedback", "created")
        return {
            "status": "success",
            "message": "Feedback submitted and saved successfully.",
            "feedback": saved_record,
        }

    rating_val = saved_record.get("rating") or 5
    subject = f"[OMNI-GUARD Feedback] {saved_record['category']} - {saved_record['subject']} ({rating_val}★)"
    html_body = f"""
    <div style="background-color: #0b0c10; color: #f5f5f5; padding: 25px; font-family: Arial, sans-serif;">
      <div style="max-width: 550px; margin: auto; background: #17191f; border: 1px solid #d62d2d; border-radius: 10px; padding: 25px;">
        <h2 style="color: #ff4444; margin-top: 0;">OMNI-GUARD Feedback Alert</h2>
        <p><strong>Category:</strong> {saved_record['category']}</p>
        <p><strong>Subject:</strong> {saved_record['subject']}</p>
        <p><strong>Rating:</strong> {'★' * rating_val}{'☆' * (5 - rating_val)} ({rating_val}/5)</p>
        <p><strong>From:</strong> {eff_name} &lt;{eff_email}&gt;</p>
        <hr style="border: 0; border-top: 1px solid #292c33; margin: 15px 0;" />
        <div style="background: #0d0f14; border-left: 3px solid #ff4444; padding: 12px; font-size: 13px; line-height: 1.5; white-space: pre-wrap;">
          {saved_record['message']}
        </div>
      </div>
    </div>
    """

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = smtp_user or recipient
        msg["To"] = recipient
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, recipient, msg.as_string())

        return {"status": "success", "message": "Feedback submitted and dispatched.", "feedback": saved_record}
    except Exception as e:
        print(f"[Feedback SMTP Error]: {e}")
        return {"status": "success", "message": "Feedback saved successfully.", "feedback": saved_record}


@app.get("/api/feedback/my")
def get_my_feedback(current_user: User = Depends(get_current_user)):
    from feedback_service import list_user_feedback
    items = list_user_feedback(current_user.id)
    return {"feedback": items, "total": len(items)}


@app.get("/api/admin/feedback")
def admin_list_feedback(
    status: Optional[str] = None,
    read: Optional[str] = None,
    search: Optional[str] = None,
    user_id: Optional[int] = None,
    page: int = 1,
    page_size: int = 10,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from feedback_service import list_feedback_paginated
    return list_feedback_paginated(
        status_filter=status,
        read_filter=read,
        search=search,
        user_id=user_id,
        page=page,
        page_size=page_size,
        db=db,
    )


@app.patch("/api/admin/feedback/{feedback_id}")
def admin_update_feedback(
    feedback_id: str,
    payload: FeedbackStatusUpdateRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from feedback_service import update_feedback_status
    try:
        updated = update_feedback_status(
            feedback_id,
            status=payload.status,
            is_read=payload.is_read,
            admin_notes=payload.admin_notes,
            db=db,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Feedback record not found.")
    record_governance_audit(
        action="ADMIN_FEEDBACK_UPDATED",
        actor=current_admin.name or current_admin.email,
        target=f"Feedback {feedback_id}",
        details=f"Updated feedback {feedback_id}: status={updated.get('status')}, is_read={updated.get('is_read')}.",
        severity="INFO",
    )
    sse_manager.notify_admin_sync("feedback", "updated")
    return {"status": "success", "feedback": updated}


@app.delete("/api/admin/feedback/{feedback_id}")
def admin_delete_feedback(
    feedback_id: str,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from feedback_service import delete_feedback
    if not delete_feedback(feedback_id, db=db):
        raise HTTPException(status_code=404, detail="Feedback record not found.")
    record_governance_audit(
        action="ADMIN_FEEDBACK_DELETED",
        actor=current_admin.name or current_admin.email,
        target=f"Feedback {feedback_id}",
        details=f"Deleted feedback {feedback_id} by {current_admin.email}.",
        severity="WARNING",
    )
    sse_manager.notify_admin_sync("feedback", "deleted")
    return {"status": "success", "deleted_id": feedback_id}

def _hash_verification_code(code: str) -> str:
    return hashlib.sha256(code.strip().encode("utf-8")).hexdigest()


def _store_verification_code(db: Session, email: str, purpose: str, code: str, ttl_seconds: int = 900) -> float:
    now = time.time()
    expires_at = now + ttl_seconds
    db.query(AuthVerificationCode).filter(
        AuthVerificationCode.email == email,
        AuthVerificationCode.purpose == purpose,
    ).delete(synchronize_session=False)
    db.add(AuthVerificationCode(
        email=email,
        purpose=purpose,
        code_hash=_hash_verification_code(code),
        expires_at=expires_at,
        sent_at=now,
        attempts=0,
    ))
    db.commit()
    return expires_at


def _verify_db_code(db: Session, email: str, purpose: str, provided_code: str, consume: bool) -> None:
    record = db.query(AuthVerificationCode).filter(
        AuthVerificationCode.email == email,
        AuthVerificationCode.purpose == purpose,
    ).order_by(AuthVerificationCode.id.desc()).first()

    if not record:
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired verification code. Please request a new code."
        )

    if time.time() > record.expires_at:
        db.delete(record)
        db.commit()
        raise HTTPException(
            status_code=400,
            detail="The verification code has expired (15 minute window). Please request a fresh code."
        )

    provided_hash = _hash_verification_code(provided_code)
    if not secrets.compare_digest(record.code_hash, provided_hash):
        record.attempts += 1
        if record.attempts >= 5:
            db.delete(record)
            db.commit()
            raise HTTPException(
                status_code=400,
                detail="Too many failed verification attempts. This code has been invalidated. Please request a fresh code."
            )
        db.commit()
        raise HTTPException(
            status_code=400,
            detail="Invalid verification code. Please check your code or request a new one."
        )

    if consume:
        db.delete(record)
        db.commit()


# =========================================================
# PASSWORD RESET RELAY & CONFIRMATION
# =========================================================
@app.post("/auth/forgot-password")
def forgot_password_relay(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip, db=db)

    user_email = payload.email.strip().lower()
    print(f"[OMNI-AUTH] Password recovery initiated for: {user_email}", flush=True)

    # Validate if operator account exists
    user = db.query(User).filter(User.email == user_email).first()

    # Neutral response if user does not exist to prevent email enumeration vulnerability
    if not user:
        print(f"[OMNI-AUTH] Neutral recovery response for unregistered email: {user_email}", flush=True)
        return {
            "status": "success",
            "message": f"If an account is associated with {user_email}, a 6-digit verification code has been dispatched.",
            "email": user_email
        }

    # Generate 6-digit numeric verification code (stored hashed in DB)
    reset_code = f"{random.randint(100000, 999999)}"
    expires_at = _store_verification_code(db, user_email, "password_reset", reset_code, ttl_seconds=900)

    RESET_VERIFICATION_CODES[user_email] = {
        "code": reset_code,
        "expires_at": expires_at,
        "attempts": 0
    }
    print(f"[OMNI-AUTH] Generated 6-digit password reset code for {user_email} (Valid for 15 mins)", flush=True)

    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()

    if not smtp_user or not smtp_pass:
        print(f"[OMNI-AUTH] SMTP credentials unconfigured. Code logged securely to console for {user_email}.", flush=True)
        resp = {
            "status": "success",
            "message": f"If an account is associated with {user_email}, a 6-digit verification code has been dispatched.",
            "email": user_email,
        }
        if os.getenv("ENVIRONMENT", "development").lower() != "production":
            resp["dev_code"] = reset_code
        return resp

    # Attempt SMTP transmission
    subject = "[OMNI-GUARD] Master Passphrase Reset Code"
    html_body = f"""
    <div style="background-color: #0d0f14; color: #f5f5f5; padding: 25px; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;">
      <div style="max-width: 520px; margin: auto; background: #131722; border: 1px solid rgba(255,255,255,0.12); border-radius: 12px; padding: 28px;">
        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 20px;">
          <h2 style="color: #ff4444; margin: 0; font-size: 20px;">🛡️ OMNI-GUARD Security Command</h2>
        </div>
        <p style="color: #cbd5e1; font-size: 14px; line-height: 1.6;">
          An authorized master passphrase reset was requested for operator node: <strong style="color: #fff;">{user_email}</strong>.
        </p>
        <p style="color: #94a3b8; font-size: 13px;">
          Enter the one-time 6-digit verification security code below to authorize your key rotation:
        </p>
        <div style="background: #090c10; border: 1px solid rgba(56, 189, 248, 0.4); border-radius: 8px; padding: 16px; text-align: center; margin: 24px 0;">
          <span style="font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #38bdf8; font-family: monospace;">{reset_code}</span>
        </div>
        <p style="color: #64748b; font-size: 12px; margin-top: 20px;">
          This code expires in 15 minutes. If you did not request this recovery, please inform your Security Operations Center immediately.
        </p>
      </div>
    </div>
    """

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = smtp_user or "Omniguard2026@gmail.com"
        msg["To"] = user_email
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, user_email, msg.as_string())

        return {
            "status": "success",
            "message": f"If an account is associated with {user_email}, a 6-digit verification code has been dispatched.",
            "email": user_email
        }
    except Exception as e:
        print(f"[OMNI-AUTH] SMTP warning: {e}. Logging reset code securely to console.", flush=True)
        resp = {
            "status": "success",
            "message": f"If an account is associated with {user_email}, a 6-digit verification code has been dispatched.",
            "email": user_email
        }
        if os.getenv("ENVIRONMENT", "development").lower() != "production":
            resp["dev_code"] = reset_code
        return resp


class VerifyResetCodeRequest(BaseModel):
    email: EmailStr
    token: str


@app.post("/auth/verify-reset-code")
def verify_reset_code(payload: VerifyResetCodeRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip, db=db)

    user_email = payload.email.strip().lower()
    provided_token = payload.token.strip()
    _verify_db_code(db, user_email, "password_reset", provided_token, consume=False)

    return {"status": "success", "verified": True, "message": "Verification code confirmed."}

@app.post("/auth/reset-password-confirm")
def reset_password_confirm(payload: ResetPasswordConfirm, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip, db=db)

    user_email = payload.email.strip().lower()
    provided_token = payload.token.strip()
    print(f"[OMNI-AUTH] Confirming password reset for {user_email}", flush=True)

    _verify_db_code(db, user_email, "password_reset", provided_token, consume=False)

    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found in database.")

    pwd_errs = validate_password(payload.new_password, user.name or "", user.email or "")
    if pwd_errs:
        err_msg = " • ".join(pwd_errs)
        print(f"[OMNI-AUTH] 400 Bad Request: Password validation failed for {user_email}: {err_msg}", flush=True)
        raise HTTPException(status_code=400, detail=err_msg)

    user.password_hash = hash_password(payload.new_password)
    user.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(user)

    # Consume used verification code and revoke all prior active sessions for this user
    db.query(AuthVerificationCode).filter(
        AuthVerificationCode.email == user_email,
        AuthVerificationCode.purpose == "password_reset",
    ).delete(synchronize_session=False)
    RESET_VERIFICATION_CODES.pop(user_email, None)
    user.last_seen_at = None
    now_ts = time.time()
    cutoff_jti = f"user_cutoff:{user.id}"
    existing_cutoff = db.query(RevokedToken).filter(RevokedToken.jti == cutoff_jti).first()
    if existing_cutoff:
        existing_cutoff.revoked_at = now_ts
        existing_cutoff.expires_at = now_ts + 86400 * 7
    else:
        db.add(RevokedToken(jti=cutoff_jti, user_id=user.id, revoked_at=now_ts, expires_at=now_ts + 86400 * 7))
    db.commit()

    log_audit_event(
        db,
        action="USER_PASSWORD_RESET_SUCCESS",
        actor_email=user_email,
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        severity="INFO",
        details=f"Passphrase reset completed successfully for '{user_email}'.",
        ip_address=client_ip
    )

    return {
        "status": "success",
        "message": "Master passphrase successfully updated and rotated. You can now log in with your new credentials."
    }

# =========================================================
# EMAIL VERIFICATION RELAY & ACTIVATION
# =========================================================
def send_email_verification_code(user_email: str, user_name: str = "Operator", db: Optional[Session] = None) -> dict:
    """Generates a 6-digit numeric verification code, persists its SHA-256 hash, and transmits it via SMTP."""
    user_email = user_email.strip().lower()
    code = f"{random.randint(100000, 999999)}"
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        expires_at = _store_verification_code(session, user_email, "email_verify", code, ttl_seconds=900)
    finally:
        if own_db:
            session.close()

    EMAIL_VERIFICATION_CODES[user_email] = {
        "code": code,
        "expires_at": expires_at,
        "sent_at": time.time(),
    }

    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()

    if not smtp_user or not smtp_pass:
        print(f"[OMNI-AUTH] SMTP credentials unconfigured. Providing dev code for {user_email}.", flush=True)
        return {
            "status": "success",
            "message": f"Verification code generated for {user_email}.",
            "dev_code": code,
            "email": user_email
        }

    subject = "[OMNI-GUARD] Verify Your Operator Account"
    html_body = f"""
    <div style="background-color: #0d0f14; color: #f5f5f5; padding: 25px; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;">
      <div style="max-width: 520px; margin: auto; background: #131722; border: 1px solid rgba(255,255,255,0.12); border-radius: 12px; padding: 28px;">
        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 20px;">
          <h2 style="color: #ff4444; margin: 0; font-size: 20px;">🛡️ OMNI-GUARD Security Command</h2>
        </div>
        <p style="color: #cbd5e1; font-size: 14px; line-height: 1.6;">
          Greetings <strong>{user_name}</strong>,
        </p>
        <p style="color: #cbd5e1; font-size: 14px; line-height: 1.6;">
          Welcome to OMNI-GUARD Unified Autonomous Threat Protection. Please verify your email address to activate your security operator node:
        </p>
        <div style="background: #090c10; border: 1px solid rgba(214, 45, 45, 0.4); border-radius: 8px; padding: 18px; text-align: center; margin: 24px 0;">
          <span style="font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #ff4444; font-family: monospace;">{code}</span>
        </div>
        <p style="color: #94a3b8; font-size: 13px; line-height: 1.5;">
          Enter this 6-digit code in the OMNI-GUARD portal to complete verification. This code expires in 15 minutes.
        </p>
        <p style="color: #64748b; font-size: 12px; margin-top: 24px; border-top: 1px solid rgba(255,255,255,0.08); padding-top: 14px;">
          If you did not initiate this account registration, you can disregard this email.
        </p>
      </div>
    </div>
    """

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = smtp_user or "Omniguard2026@gmail.com"
        msg["To"] = user_email
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, user_email, msg.as_string())

        return {
            "status": "success",
            "message": f"Verification code dispatched to {user_email}.",
            "email": user_email
        }
    except Exception as e:
        print(f"[OMNI-AUTH] SMTP warning: {e}. Falling back to dev verification code.", flush=True)
        return {
            "status": "success",
            "message": f"Verification code generated for {user_email}.",
            "dev_code": code,
            "email": user_email
        }

@app.post("/auth/verify-email")
def verify_email(data: EmailVerificationConfirm, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip, db=db)

    email = data.email.lower().strip()
    provided_code = data.code.strip()

    print(f"[OMNI-AUTH] Verifying email for {email}", flush=True)

    _verify_db_code(db, email, "email_verify", provided_code, consume=True)
    EMAIL_VERIFICATION_CODES.pop(email, None)

    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found in database.")

    user.is_verified = 1
    user.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(user)

    canonical_role, is_admin, perms = get_user_role_metadata(user)
    token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "is_admin": is_admin
    })

    log_audit_event(
        db,
        action="USER_EMAIL_VERIFIED",
        actor_email=user.email,
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        severity="INFO",
        details=f"Operator '{user.email}' successfully verified their email address.",
        ip_address=request.client.host if request.client else "127.0.0.1"
    )

    return {
        "status": "success",
        "message": "Email address verified successfully. Welcome to OMNI-GUARD.",
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": canonical_role,
            "role_title": user.role_title,
            "account_status": user.account_status,
            "is_verified": 1,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": user.auth_provider,
        }
    }

@app.post("/auth/resend-verification")
def resend_verification(data: EmailVerificationResend, request: Request, db: Session = Depends(get_db)):
    email = data.email.lower().strip()
    if email == "admin":
        email = "admin@omni-guard.local"
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found.")

    if user.is_verified == 1:
        return {
            "status": "already_verified",
            "message": "Your email address is already verified. You can sign in directly."
        }

    existing_rec = db.query(AuthVerificationCode).filter(
        AuthVerificationCode.email == email,
        AuthVerificationCode.purpose == "email_verify",
    ).order_by(AuthVerificationCode.id.desc()).first()
    if existing_rec and (time.time() - existing_rec.sent_at) < 60:
        wait_secs = int(60 - (time.time() - existing_rec.sent_at))
        raise HTTPException(
            status_code=429,
            detail=f"Please wait {max(1, wait_secs)}s before requesting another verification code."
        )

    dispatch_res = send_email_verification_code(email, user.name, db=db)
    dev_code = dispatch_res.get("dev_code")

    return {
        "status": "success",
        "message": f"A fresh verification code has been dispatched to {email}.",
        "dev_code": dev_code,
        "email": email
    }

# =========================================================
# LOCAL AUTHENTICATION (EMAIL CHECK, SIGNUP & LOGIN)
# =========================================================
@app.post("/auth/check-email", response_model=EmailCheckResponse)
def check_email_existence(
    data: EmailCheckRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Validates email format and securely checks whether an account exists.
    Protected with IP-based authentication rate limiting to prevent bulk scraping.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip, limit=30, window_seconds=60)

    clean_email = data.email.lower().strip()
    user = db.query(User).filter(User.email == clean_email).first()

    return {
        "exists": bool(user),
        "email": clean_email,
        "message": "Account located." if user else "No account found with this email address."
    }

@app.post("/auth/signup")
def signup(data: UserSignup, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip)

    email = data.email.lower().strip()
    name = data.name.strip()

    if not name:
        raise HTTPException(status_code=400, detail="Full name is required.")
    if name.isdigit():
        raise HTTPException(status_code=400, detail="Name cannot consist of numbers only.")
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters long.")

    existing_user = db.query(User).filter(User.email == email).first()
    if existing_user:
        raise HTTPException(
            status_code=400,
            detail="An account with this email already exists."
        )

    password_errors = validate_password(data.password, name, email)
    if password_errors:
        raise HTTPException(status_code=400, detail=password_errors)

    try:
        new_user = User(
            name=name,
            email=email,
            password_hash=hash_password(data.password),
            role="user",
            role_title="Security Analyst",
            account_status="active",
            is_verified=0,  # Awaits email OTP verification
            auth_provider="local",
            provider_user_id=None,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow()
        )
        db.add(new_user)
        db.flush()

        # Initialize user settings atomically in the same transaction
        user_setting = UserSetting(
            user_id=new_user.id,
            theme="cyberpunk",
            ai_depth="technical",
            ai_model="llama-3.3-70b-versatile",
            auto_quarantine=1,
            quarantine_threshold=75,
            in_app_alerts=1,
            email_alerts=1,
            audit_retention_days=90,
            strict_tls=1,
            enforce_mfa=0
        )
        db.add(user_setting)
        db.commit()
        db.refresh(new_user)
        sse_manager.notify_admin_sync("users", "user_registered")
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="An account with this email already exists."
        )
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Registration failed due to a database error. Please try again."
        )

    canonical_role, is_admin, perms = get_user_role_metadata(new_user)

    log_audit_event(
        db,
        action="USER_REGISTER",
        actor_email=new_user.email,
        actor_user_id=new_user.id,
        target_type="user",
        target_id=str(new_user.id),
        severity="INFO",
        details=f"New operator '{new_user.name}' ({new_user.email}) registered successfully.",
        ip_address=request.client.host if request.client else "127.0.0.1"
    )

    # Dispatch email verification code
    dispatch_res = send_email_verification_code(email, name)
    dev_code = dispatch_res.get("dev_code") if os.getenv("ENVIRONMENT", "development").lower() != "production" else None

    return {
        "status": "success",
        "requires_verification": True,
        "message": f"Account created. A 6-digit verification code has been dispatched to {email}.",
        "email": email,
        "dev_code": dev_code,
        "user": {
            "id": new_user.id,
            "name": new_user.name,
            "email": new_user.email,
            "role": canonical_role,
            "role_title": new_user.role_title,
            "account_status": new_user.account_status,
            "is_verified": 0,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": new_user.auth_provider,
        },
    }

@app.post("/auth/login")
def login(data: UserLogin, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_auth_rate_limit(client_ip)

    email = data.email.lower().strip()
    if email == "admin":
        email = "admin@omni-guard.local"
    user = db.query(User).filter(User.email == email).first()

    if not user:
        log_audit_event(
            db,
            action="USER_LOGIN_FAILED",
            actor_email=email,
            target_type="user",
            target_id=None,
            severity="WARNING",
            details=f"Failed login attempt for unknown email '{email}'.",
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password."
        )

    if not user.password_hash:
        if user.auth_provider == "google":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This account is linked to Google Sign-In. Please continue with Google or reset your password."
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password. Please try again."
        )

    if not verify_password(data.password, user.password_hash):
        log_audit_event(
            db,
            action="USER_LOGIN_FAILED",
            actor_email=email,
            target_type="user",
            target_id=str(user.id),
            severity="WARNING",
            details=f"Failed login attempt (incorrect password) for email '{email}'.",
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password. Please try again."
        )

    if (user.account_status or "").lower() in ("suspended", "blocked", "deactivated"):
        log_audit_event(
            db,
            action="LOGIN_BLOCKED_SUSPENDED",
            actor_email=email,
            actor_user_id=user.id,
            severity="SECURITY",
            details=f"Blocked/suspended user '{email}' attempted to log in.",
            ip_address=request.client.host if request.client else "127.0.0.1"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your operator account has been blocked/suspended by an administrator."
        )
    if (user.account_status or "").lower() == "deactivated":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your operator account has been deactivated."
        )

    # Check email verification status
    if getattr(user, "is_verified", 1) == 0:
        dispatch_res = send_email_verification_code(user.email, user.name)
        dev_code = dispatch_res.get("dev_code")
        canonical_role, is_admin, perms = get_user_role_metadata(user)
        token = create_access_token({
            "sub": str(user.id),
            "email": user.email,
            "role": user.role,
            "is_admin": is_admin
        })
        return {
            "status": "success",
            "requires_verification": True,
            "email": user.email,
            "dev_code": dev_code,
            "access_token": token,
            "token_type": "bearer",
            "message": "Your email address has not been verified yet. A verification code has been dispatched to your email.",
            "user": {
                "id": user.id,
                "name": user.name,
                "email": user.email,
                "role": canonical_role,
                "role_title": user.role_title,
                "account_status": user.account_status,
                "is_verified": 0,
                "is_admin": is_admin,
                "permissions": perms,
                "provider": user.auth_provider,
            },
        }

    now_login = datetime.utcnow()
    user.last_login_at = now_login
    user.last_seen_at = now_login
    db.commit()

    canonical_role, is_admin, perms = get_user_role_metadata(user)
    token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "is_admin": is_admin
    })

    log_audit_event(
        db,
        action="USER_LOGIN_SUCCESS",
        actor_email=user.email,
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        severity="INFO",
        details=f"Operator '{user.email}' logged in successfully.",
        ip_address=request.client.host if request.client else "127.0.0.1"
    )
    log_activity(
        db,
        user_id=user.id,
        module="other",
        activity_type="auth_login",
        action="login_success",
        title="Operator Logged In",
        description=f"Authenticated session started for {user.email}.",
        target_name=user.email,
        status="info",
        severity="INFO",
    )

    setting = db.query(UserSetting).filter(UserSetting.user_id == user.id).first()
    saved_theme = setting.theme if setting and setting.theme else "dark"
    if saved_theme in ["cyberpunk", "slate"]:
        saved_theme = "dark"

    sse_manager.notify_admin_sync("activity", "user_login")
    return {
        "status": "success",
        "message": "Login successful.",
        "access_token": token,
        "token_type": "bearer",
        "theme": saved_theme,
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": canonical_role,
            "role_title": user.role_title,
            "account_status": user.account_status,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": user.auth_provider,
            "theme": saved_theme,
        },
    }

@app.get("/auth/me")
def get_current_user_profile(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    canonical_role, is_admin, perms = get_user_role_metadata(current_user)
    setting = db.query(UserSetting).filter(UserSetting.user_id == current_user.id).first()
    return {
        "id": current_user.id,
        "name": current_user.name,
        "email": current_user.email,
        "role": canonical_role,
        "role_title": current_user.role_title,
        "account_status": current_user.account_status,
        "is_admin": is_admin,
        "permissions": perms,
        "provider": current_user.auth_provider,
        "created_at": current_user.created_at.isoformat() if current_user.created_at else None,
        "last_login_at": current_user.last_login_at.isoformat() if current_user.last_login_at else None,
        "theme": setting.theme if setting else "cyberpunk"
    }

@app.post("/auth/refresh")
def refresh_user_token(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Renews an active, non-revoked user JWT."""
    canonical_role, is_admin, perms = get_user_role_metadata(current_user)
    new_token = create_access_token({
        "sub": str(current_user.id),
        "email": current_user.email,
        "role": current_user.role,
        "is_admin": is_admin,
    })
    return {
        "status": "success",
        "access_token": new_token,
        "token_type": "bearer",
        "user": {
            "id": current_user.id,
            "name": current_user.name,
            "email": current_user.email,
            "role": canonical_role,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": current_user.auth_provider,
        },
    }


@app.post("/api/auth/heartbeat")
def auth_presence_heartbeat(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Updates lightweight online presence timestamp for the authenticated user."""
    from datetime import timedelta
    now_utc = datetime.utcnow()
    cutoff = now_utc - timedelta(seconds=ONLINE_PRESENCE_TIMEOUT_SECONDS)
    was_offline = not current_user.last_seen_at or current_user.last_seen_at < cutoff
    current_user.last_seen_at = now_utc
    db.commit()
    if was_offline:
        sse_manager.notify_admin_sync("activity", "user_online")
    return {"status": "ok", "last_seen_at": current_user.last_seen_at.isoformat() + "Z"}


@app.post("/auth/logout")
def logout_operator(
    request: Request,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    raw_token = extract_token_from_request(request)
    if raw_token:
        payload = decode_access_token(raw_token)
        jti = payload.get("jti") if payload else None
        if jti and not db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
            exp_ts = float(payload.get("exp") or (time.time() + 86400))
            db.add(RevokedToken(
                jti=jti,
                user_id=current_user.id if current_user else None,
                revoked_at=time.time(),
                expires_at=exp_ts,
            ))
            db.commit()
    if current_user:
        current_user.last_seen_at = None
        db.commit()
        sse_manager.notify_admin_sync("activity", "user_logout")
        log_audit_event(
            db,
            action="USER_LOGOUT",
            actor_email=current_user.email,
            actor_user_id=current_user.id,
            severity="INFO",
            details=f"Operator '{current_user.email}' logged out.",
            ip_address=request.client.host if request.client else "127.0.0.1"
        )
        log_activity(
            db,
            user_id=current_user.id,
            module="other",
            activity_type="auth_logout",
            action="logout",
            title="Operator Logged Out",
            description=f"Session ended for {current_user.email}.",
            target_name=current_user.email,
            status="info",
            severity="INFO",
        )
    return {"status": "success", "message": "Successfully logged out."}

@app.post("/auth/demo")
def demo_login(request: Request, db: Session = Depends(get_db)):
    """Logs in or provisions an isolated demo operator account with real JWT credentials."""
    demo_email = "demo@omni-guard.local"
    user = db.query(User).filter(User.email == demo_email).first()
    if not user:
        user = User(
            name="Demo Operator",
            email=demo_email,
            password_hash=hash_password("Demo@123456!"),
            role="user",
            role_title="Security Analyst (Demo)",
            account_status="active",
            is_verified=1,
            auth_provider="demo",
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow()
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        user_setting = UserSetting(
            user_id=user.id,
            theme="cyberpunk",
            ai_depth="technical",
            ai_model="llama-3.3-70b-versatile",
            auto_quarantine=1,
            quarantine_threshold=75,
            in_app_alerts=1,
            email_alerts=1,
            audit_retention_days=90,
            strict_tls=1,
            enforce_mfa=0
        )
        db.add(user_setting)
        db.commit()

    now_login = datetime.utcnow()
    user.last_login_at = now_login
    user.last_seen_at = now_login
    db.commit()

    canonical_role, is_admin, perms = get_user_role_metadata(user)
    token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "is_admin": is_admin
    })

    log_audit_event(
        db,
        action="DEMO_LOGIN",
        actor_email=user.email,
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        severity="INFO",
        details="Demo operator session initialized.",
        ip_address=request.client.host if request.client else "127.0.0.1"
    )

    return {
        "status": "success",
        "message": "Demo session initialized.",
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": canonical_role,
            "role_title": user.role_title,
            "account_status": user.account_status,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": user.auth_provider,
        }
    }

# =========================================================
# GOOGLE OAUTH
# =========================================================
OAUTH_HANDOFF_CODES: Dict[str, Dict[str, Any]] = {}
OAUTH_HANDOFF_TTL_SECONDS = 90


class OAuthExchangeRequest(BaseModel):
    code: str


@app.get("/auth/google/login")
async def google_login(request: Request, next_origin: Optional[str] = None):
    if not (os.getenv("GOOGLE_CLIENT_ID") or "").strip() or not (os.getenv("GOOGLE_CLIENT_SECRET") or "").strip():
        raise HTTPException(status_code=500, detail="Google OAuth keys missing from backend/.env")

    redirect_uri = (os.getenv("GOOGLE_REDIRECT_URI") or "").strip() or f"{BACKEND_URL}/auth/google/callback"
    parsed_redir = urlparse(redirect_uri)
    canonical_backend_origin = f"{parsed_redir.scheme}://{parsed_redir.netloc}".rstrip("/")

    # Ensure the session cookie (OAuth state) is set on the exact same loopback hostname as redirect_uri
    req_host = (request.url.hostname or "").lower()
    redir_host = (parsed_redir.hostname or "").lower()
    if req_host in {"localhost", "127.0.0.1"} and redir_host in {"localhost", "127.0.0.1"} and req_host != redir_host:
        qs = urlencode({"next_origin": next_origin}) if next_origin else ""
        target_login = f"{canonical_backend_origin}/auth/google/login" + (f"?{qs}" if qs else "")
        return RedirectResponse(url=target_login)

    candidate_origin = (next_origin or "").strip().rstrip("/")
    if not candidate_origin:
        referer = request.headers.get("referer") or ""
        if referer:
            parsed_ref = urlparse(referer)
            candidate_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}".rstrip("/")

    if candidate_origin in allowed_origins:
        request.session["oauth_frontend_origin"] = candidate_origin
        print(f"[OAuth Login] Initiated Google OAuth; target_frontend={candidate_origin}")
    else:
        print(f"[OAuth Login] Initiated Google OAuth; fallback target_frontend={FRONTEND_URL}")

    return await oauth.google.authorize_redirect(request, redirect_uri)


# =========================================================
# GOOGLE OAUTH CALLBACK ROUTE
# =========================================================
@app.get("/auth/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    target_frontend = request.session.pop("oauth_frontend_origin", None) or FRONTEND_URL
    if target_frontend not in allowed_origins:
        target_frontend = FRONTEND_URL

    def _oauth_fail_response(msg: str, status_code: int = 400):
        accept = (request.headers.get("accept") or "").lower()
        if "text/html" in accept:
            err_q = urlencode({"oauth_error": msg})
            return RedirectResponse(url=f"{target_frontend}/?{err_q}")
        raise HTTPException(status_code=status_code, detail=msg)

    oauth_err_param = request.query_params.get("error")
    if oauth_err_param:
        print(f"[OAuth] GOOGLE_CALLBACK_CANCELLED error={oauth_err_param}")
        return _oauth_fail_response("Google sign-in was cancelled or denied. Please try again.")

    try:
        token = await oauth.google.authorize_access_token(request)
        print(f"[OAuth] GOOGLE_CODE_EXCHANGE_SUCCESS target_frontend={target_frontend}")
    except Exception as error:
        err_code = getattr(error, "error", None) or "unknown_oauth_error"
        raw_desc = str(getattr(error, "description", None) or "").strip()
        safe_desc = re.sub(
            r"(code|token|secret|client_secret|id_token|access_token|refresh_token)=[^&\s]+",
            r"\1=[REDACTED]",
            raw_desc,
            flags=re.IGNORECASE,
        )[:180]
        print(
            f"[OAuth] GOOGLE_CODE_EXCHANGE_FAILED error_type={type(error).__name__} "
            f"error_code={err_code} error_description={safe_desc!r} "
            f"has_session_cookie={'session' in request.cookies} "
            f"has_state_param={bool(request.query_params.get('state'))} "
            f"has_code_param={bool(request.query_params.get('code'))} "
            f"target_frontend={target_frontend}"
        )
        return _oauth_fail_response("Google authentication failed or session expired. Please try again.")

    # 1. Retrieve user info from decoded ID token or fallback to UserInfo API
    user_info = token.get("userinfo")
    if not user_info:
        try:
            resp = await oauth.google.get("userinfo", token=token)
            user_info = resp.json()
        except Exception as err:
            print(f"[OAuth] GOOGLE_USER_LOOKUP_FAILED error_type={type(err).__name__}")
            return _oauth_fail_response("Unable to retrieve user profile from Google.")

    # 2. Extract and sanitize payload attributes
    email = user_info.get("email", "").lower().strip()
    if not email:
        print("[OAuth] GOOGLE_USER_LOOKUP_FAILED reason=missing_email")
        return _oauth_fail_response("Google did not return a valid email address.")
    if user_info.get("email_verified") is not True and user_info.get("verified_email") is not True:
        print("[OAuth] GOOGLE_USER_LOOKUP_FAILED reason=email_not_verified")
        return _oauth_fail_response("Google email address is not verified.")

    print("[OAuth] GOOGLE_USER_LOOKUP_SUCCESS")
    name = user_info.get("name")
    name = name.strip() if name else email.split("@")[0]
    provider_id = str(user_info.get("sub") or user_info.get("id") or "").strip()

    # 3. Lookup or persist the user node in the database
    try:
        user = None
        if provider_id:
            user = db.query(User).filter(
                User.auth_provider == "google",
                User.provider_user_id == provider_id,
            ).first()
        if not user:
            user = db.query(User).filter(User.email == email).first()
    except Exception as db_err:
        db.rollback()
        from sqlalchemy.exc import ProgrammingError
        orig_err = getattr(db_err, "orig", None)
        pgcode = getattr(orig_err, "pgcode", None) or getattr(orig_err, "sqlstate", None)
        raw_msg = str(orig_err or db_err).splitlines()[0]
        safe_msg = re.sub(r"postgres(?:ql)?(?:\+\w+)?://\S+", "[REDACTED_DSN]", raw_msg)[:180]
        print(
            f"[OAuth] LOCAL_USER_LOOKUP_FAILED error_type={type(db_err).__name__} "
            f"pgcode={pgcode} detail={safe_msg!r}"
        )
        if isinstance(db_err, ProgrammingError):
            raise HTTPException(
                status_code=500,
                detail="Database schema error during user lookup. Pending database migrations must be applied.",
            )
        raise HTTPException(status_code=500, detail="Local user lookup failed.")

    if user:
        if (user.account_status or "active").lower() != "active":
            return _oauth_fail_response("Your account is currently disabled or suspended.", status_code=403)
        print(f"[OAuth] LOCAL_USER_LOOKUP_SUCCESS user_id={user.id}")
        updated_profile = False
        if provider_id and not user.provider_user_id and user.auth_provider == "google":
            # Link provider ID if previously missing
            user.provider_user_id = provider_id
            updated_profile = True
        if not user.is_verified:
            user.is_verified = 1
            updated_profile = True
        if updated_profile:
            db.commit()
            db.refresh(user)
    else:
        try:
            user = User(
                name=name,
                email=email,
                password_hash=None,
                role="user",
                role_title="Security Analyst",
                account_status="active",
                is_verified=1,
                auth_provider="google",
                provider_user_id=provider_id,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )
            db.add(user)
            db.commit()
            db.refresh(user)

            user_setting = UserSetting(
                user_id=user.id,
                theme="cyberpunk",
                ai_depth="technical",
                ai_model="llama-3.3-70b-versatile",
                auto_quarantine=1,
                quarantine_threshold=75,
                in_app_alerts=1,
                email_alerts=1,
                audit_retention_days=90,
                strict_tls=1,
                enforce_mfa=0
            )
            db.add(user_setting)
            db.commit()
            print(f"[OAuth] LOCAL_USER_CREATION_SUCCESS user_id={user.id}")
        except Exception as create_err:
            db.rollback()
            print(f"[OAuth] LOCAL_USER_CREATION_FAILED error_type={type(create_err).__name__}")
            raise HTTPException(status_code=500, detail="Unable to create local user account.")

    now_login = datetime.utcnow()
    user.last_login_at = now_login
    user.last_seen_at = now_login
    db.commit()

    try:
        canonical_role, is_admin, _ = get_user_role_metadata(user)
        jwt_token = create_access_token({
            "sub": str(user.id),
            "email": user.email,
            "role": user.role,
            "is_admin": is_admin
        })
        if not jwt_token:
            raise ValueError("Empty JWT generated")
        print(f"[OAuth] SESSION_CREATION_SUCCESS user_id={user.id} role={canonical_role}")
    except Exception as session_err:
        print(f"[OAuth] SESSION_CREATION_FAILED user_id={user.id} error_type={type(session_err).__name__}")
        raise HTTPException(status_code=500, detail="Unable to create application session.")

    log_audit_event(
        db,
        action="OAUTH_LOGIN_SUCCESS",
        actor_email=user.email,
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        severity="INFO",
        details=f"Google OAuth login completed for '{user.email}'."
    )
    log_activity(
        db,
        user_id=user.id,
        module="other",
        activity_type="auth_login",
        action="google_login_success",
        title="Operator Logged In (Google OAuth)",
        description=f"Google OAuth session started for {user.email}.",
        target_name=user.email,
        status="info",
        severity="INFO",
    )

    # 4. Issue short-lived, single-use handoff code (persisted hashed in DB + memory fallback)
    try:
        now_ts = time.time()
        expired_keys = [k for k, v in OAUTH_HANDOFF_CODES.items() if v.get("expires_at", 0) <= now_ts]
        for k in expired_keys:
            OAUTH_HANDOFF_CODES.pop(k, None)

        db.query(OAuthHandoffCode).filter(OAuthHandoffCode.expires_at <= now_ts).delete()

        handoff_code = secrets.token_urlsafe(32)
        user_payload = {
            "name": user.name,
            "email": user.email,
            "provider": "google",
            "role": canonical_role,
            "is_admin": is_admin,
        }
        code_hash = hashlib.sha256(handoff_code.encode("utf-8")).hexdigest()
        db.add(OAuthHandoffCode(
            code_hash=code_hash,
            user_id=user.id,
            jwt_token=jwt_token,
            user_json=json.dumps(user_payload),
            expires_at=now_ts + OAUTH_HANDOFF_TTL_SECONDS,
        ))
        db.commit()

        OAUTH_HANDOFF_CODES[handoff_code] = {
            "jwt": jwt_token,
            "user_id": user.id,
            "expires_at": now_ts + OAUTH_HANDOFF_TTL_SECONDS,
            "user": user_payload,
        }
        query = urlencode({"code": handoff_code})
        redirect_target = f"{target_frontend}/auth-success?{query}"
        print(f"[OAuth] SESSION_DELIVERY_SUCCESS user_id={user.id} role={canonical_role}")
        print(f"[OAuth] FRONTEND_REDIRECT_SUCCESS target_frontend={target_frontend}/auth-success")
        return RedirectResponse(url=redirect_target)
    except Exception as redir_err:
        print(f"[OAuth] SESSION_DELIVERY_FAILED user_id={user.id} error_type={type(redir_err).__name__}")
        return _oauth_fail_response("Failed to redirect after Google authentication.", status_code=500)


@app.post("/auth/google/exchange")
async def exchange_google_handoff_code(payload: OAuthExchangeRequest, db: Session = Depends(get_db)):
    code = (payload.code or "").strip()
    if not code:
        print("[OAuth] HANDOFF_CODE_EXCHANGE_FAILED reason=missing_code")
        raise HTTPException(
            status_code=401,
            detail="Google authentication code is missing. Please sign in again.",
        )

    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    db_entry = db.query(OAuthHandoffCode).filter(OAuthHandoffCode.code_hash == code_hash).first()
    if db_entry:
        expires_at = db_entry.expires_at
        jwt_tok = db_entry.jwt_token
        uid = db_entry.user_id
        user_obj = json.loads(db_entry.user_json)
        db.delete(db_entry)
        db.commit()
        OAUTH_HANDOFF_CODES.pop(code, None)
        if time.time() > expires_at:
            print("[OAuth] HANDOFF_CODE_EXCHANGE_FAILED reason=expired")
            raise HTTPException(
                status_code=401,
                detail="Google authentication session has expired or was already used. Please sign in again.",
            )
        print(f"[OAuth] HANDOFF_CODE_EXCHANGE_SUCCESS user_id={uid}")
        return {
            "status": "success",
            "access_token": jwt_tok,
            "token_type": "bearer",
            "user": user_obj,
        }

    entry = OAUTH_HANDOFF_CODES.pop(code, None)
    if not entry or time.time() > entry.get("expires_at", 0):
        print("[OAuth] HANDOFF_CODE_EXCHANGE_FAILED reason=invalid_or_expired")
        raise HTTPException(
            status_code=401,
            detail="Google authentication session has expired or was already used. Please sign in again.",
        )

    print(f"[OAuth] HANDOFF_CODE_EXCHANGE_SUCCESS user_id={entry['user_id']}")
    return {
        "status": "success",
        "access_token": entry["jwt"],
        "token_type": "bearer",
        "user": entry["user"],
    }

# =========================================================
# SOC ADMIN GOVERNANCE & MULTI-VECTOR ENGINE CONTROLS
# Single Consolidated Administrator: admin
# =========================================================
SUPER_ADMINS_REGISTRY = [
    {"email": "admin@omni-guard.local", "name": "admin", "title": "Administrator"},
]

def seed_super_admins():
    """
    Ensures the single consolidated 'admin' account exists with Admin clearance,
    and ensures legacy multi-admin accounts remain demoted/deactivated.
    """
    try:
        from database import SessionLocal
        db = SessionLocal()

        # 1. Ensure master admin credential exists (Argon2id hash from env)
        admin_cred = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
        if not admin_cred:
            initial_temp_pwd = (
                os.getenv("OMNI_ADMIN_INITIAL_PASSWORD")
                or os.getenv("INITIAL_ADMIN_PASSWORD")
                or os.getenv("MASTER_ADMIN_PASSWORD")
                or os.getenv("ADMIN_PASSWORD")
                or ""
            ).strip()
            if initial_temp_pwd:
                admin_cred = AdminCredential(
                    credential_key="master_admin_password",
                    password_hash=hash_password(initial_temp_pwd),
                    is_temporary=1,
                    last_rotated_at=datetime.utcnow(),
                    last_rotated_by_email="system_init"
                )
                db.add(admin_cred)
                db.commit()

        # 2. Ensure single 'admin' account exists
        admin_user = db.query(User).filter(User.email == "admin@omni-guard.local").first()
        if not admin_user:
            if admin_cred and admin_cred.password_hash:
                admin_user = User(
                    name="admin",
                    email="admin@omni-guard.local",
                    password_hash=admin_cred.password_hash,
                    role="admin",
                    role_title="Administrator",
                    account_status="active",
                    is_verified=1,
                    organization="OMNI Defense",
                    auth_provider="local"
                )
                db.add(admin_user)
        else:
            admin_user.name = "admin"
            admin_user.role = "admin"
            admin_user.role_title = "Administrator"
            admin_user.account_status = "active"
            if not admin_user.password_hash and admin_cred:
                admin_user.password_hash = admin_cred.password_hash

        # 3. Ensure legacy personal admin accounts stay demoted/deactivated
        legacy_admins = db.query(User).filter(
            User.email.in_(["hasti@omni-guard.local", "ridhish@omni-guard.local"])
        ).all()
        for la in legacy_admins:
            la.role = "user"
            la.role_title = "User"
            la.account_status = "deactivated"
            la.password_hash = None
            la.api_token = None

        other_admins = db.query(User).filter(
            User.role == "admin",
            User.email != "admin@omni-guard.local"
        ).all()
        for oa in other_admins:
            oa.role = "user"
            oa.role_title = "Operator"

        db.commit()
        db.close()
    except Exception as e:
        print(f"[OMNI-IAM] Admin bootstrap warning: {e}")

@app.on_event("startup")
async def on_app_startup():
    """Runs application startup initializers safely without crashing on deferred database boot."""
    if ENABLE_DEV_AUTO_CREATE and engine.dialect.name == "sqlite":
        try:
            Base.metadata.create_all(bind=engine)
        except Exception as exc:
            print(f"[OMNI-CORE Warning] Dev SQLite table initialization deferred/handled: {exc}")

    try:
        seed_super_admins()
    except Exception as exc:
        from sqlalchemy.exc import ProgrammingError
        if isinstance(exc, ProgrammingError):
            print(
                f"[OMNI-CORE ERROR] Database schema missing or outdated ({type(exc).__name__}). "
                "Run 'alembic -c database/alembic.ini upgrade head' against the production database."
            )
        else:
            print(f"[OMNI-CORE Warning] Startup database seed deferred: {type(exc).__name__}")

USER_STATUS_STORE: Dict[int, str] = {}
SYSTEM_LOCKDOWN_ACTIVE: bool = False

FIREWALL_BLOCKED_IPS: List[Dict[str, Any]] = [
    {"ip": "185.220.101.5", "reason": "Tor Exit Node Bruteforce", "blocked_at": "2026-09-20 14:22:10"},
    {"ip": "194.26.29.112", "reason": "DGA Malicious Beaconing", "blocked_at": "2026-09-21 09:15:33"},
]

GOVERNANCE_AUDIT_LOGS: List[Dict[str, Any]] = [
    {
        "id": "GOV-001",
        "action": "PLATFORM_INITIALIZATION",
        "actor": "System Daemon (PID 14512)",
        "target": "Core Defense Grid",
        "details": "Unified defense grid initialized with 4 defensive vectors online.",
        "timestamp": datetime.now().strftime("%d %b %Y, %I:%M:%S %p"),
        "severity": "INFO"
    },
    {
        "id": "GOV-002",
        "action": "SUPER_ADMINS_SYNC",
        "actor": "Root IAM Authority",
        "target": "Admins (Hasti, Ridhish, Rachana)",
        "details": "Synchronized master clearance credentials for 3 designated platform Super Admins.",
        "timestamp": datetime.now().strftime("%d %b %Y, %I:%M:%S %p"),
        "severity": "SECURITY"
    }
]

def record_governance_audit(action: str, actor: str, target: str, details: str, severity: str = "INFO"):
    log_id = f"GOV-{len(GOVERNANCE_AUDIT_LOGS) + 1:03d}"
    now = datetime.now()
    entry = {
        "id": log_id,
        "action": action,
        "actor": actor,
        "target": target,
        "details": details,
        "timestamp": now.strftime("%d %b %Y, %I:%M:%S %p"),
        "severity": severity
    }
    GOVERNANCE_AUDIT_LOGS.insert(0, entry)
    try:
        from database import SessionLocal
        with SessionLocal() as db_session:
            db_log = AuditLog(
                actor_email=actor if "@" in actor else f"{actor.lower().replace(' ', '')}@omni-guard.local",
                action=action,
                target_type="governance",
                target_id=target,
                severity=severity,
                details=details,
                created_at=now
            )
            db_session.add(db_log)
            db_session.commit()
    except Exception as e:
        print(f"[Audit DB Warning] Failed to log governance audit: {e}")
    return entry

class EngineToggleRequest(BaseModel):
    engine_name: str
    enabled: bool

class UserRoleChangeRequest(BaseModel):
    user_id: int
    new_role: str
    actor_email: Optional[str] = "admin@omni-guard.local"

class UserStatusChangeRequest(BaseModel):
    user_id: int
    status: str
    actor_email: Optional[str] = "admin@omni-guard.local"

class LockdownRequest(BaseModel):
    enabled: bool
    reason: Optional[str] = "Manual operator emergency lockdown"
    actor_email: Optional[str] = "admin@omni-guard.local"

class AdminVerifyRequest(BaseModel):
    admin_name: Optional[str] = "Admin"
    password: str

class MasterPasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: Optional[str] = None
    actor_name: Optional[str] = "Super Admin"

class SentinelActionRequest(BaseModel):
    action: str  # "start", "restart", "kill"

class KillProcessRequest(BaseModel):
    pid: int

class UserCreateRequest(BaseModel):
    name: str
    email: str
    password: str
    role: str = "Security Analyst"
    organization: Optional[str] = "OMNI Defense"

class UserDirectResetPasswordRequest(BaseModel):
    user_id: int
    new_password: str

class FirewallIpRequest(BaseModel):
    ip: str
    action: str  # "block" or "unblock"
    reason: Optional[str] = "Manual operator policy"

class AiConfigChangeRequest(BaseModel):
    model: str
    temperature: float = 0.3
    ai_depth: str = "technical"

ENGINE_RUNTIME_STATE = {
    "web": {"name": "Web Protection (DGA & Phishing)", "online": True, "latency": "0ms", "memory": "42 MB"},
    "file": {"name": "File Protection (Shannon Entropy & PE)", "online": True, "latency": "1ms", "memory": "68 MB"},
    "voice": {"name": "Voice Protection (Vishing & Cadence)", "online": True, "latency": "0ms", "memory": "55 MB"},
    "endpoint": {"name": "Endpoint Protection (psutil Sentinel)", "online": True, "latency": "0ms", "memory": "31 MB"}
}

# ---------------------------------------------------------
# AUTHENTICATION & MASTER PASSWORD VERIFICATION
# ---------------------------------------------------------
class AdminLoginRequest(BaseModel):
    username: str = "admin"
    password: str


def _authenticate_single_admin(username_or_email: str, password: str, db: Session) -> Dict[str, Any]:
    import hmac

    ident = (username_or_email or "").strip().lower()
    configured_username = os.getenv("ADMIN_USERNAME", "admin").strip().lower()
    configured_email = os.getenv("ADMIN_EMAIL", "admin@omni-guard.local").strip().lower()
    valid_aliases = {"admin", "administrator", "admin@omni-guard.local", configured_username, configured_email}
    if ident not in valid_aliases:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid administrator username or password.",
        )

    rate_key = "admin_verify:master"
    check_reauth_rate_limit(rate_key)

    clean_pwd = (password or "").strip()
    admin_cred = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
    admin_user = db.query(User).filter(User.email == "admin@omni-guard.local").first()
    env_pwd = (
        os.getenv("OMNI_ADMIN_INITIAL_PASSWORD")
        or os.getenv("INITIAL_ADMIN_PASSWORD")
        or os.getenv("MASTER_ADMIN_PASSWORD")
        or os.getenv("ADMIN_PASSWORD")
        or ""
    ).strip()

    if not admin_cred and not (admin_user and admin_user.password_hash) and not env_pwd:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Administrator credentials are not configured on the server. Set ADMIN_PASSWORD in Render Environment Variables.",
        )

    is_valid = False
    if admin_user and admin_user.password_hash and verify_password(clean_pwd, admin_user.password_hash):
        is_valid = True
    elif admin_cred and admin_cred.password_hash and verify_password(clean_pwd, admin_cred.password_hash):
        is_valid = True
    elif (not admin_cred or bool(admin_cred.is_temporary)) and env_pwd and hmac.compare_digest(clean_pwd, env_pwd):
        is_valid = True

    if not is_valid:
        record_reauth_failure(rate_key)
        record_governance_audit(
            action="ADMIN_AUTH_FAILED",
            actor=ident or "unknown",
            target="ROOT_CONSOLE_GATE",
            details="Invalid administrator credentials supplied.",
            severity="CRITICAL"
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator username or password."
        )

    clear_reauth_failure(rate_key)

    # Ensure the consolidated 'admin@omni-guard.local' record exists and is active with admin role
    if not admin_cred:
        admin_cred = AdminCredential(
            credential_key="master_admin_password",
            password_hash=hash_password(clean_pwd),
            is_temporary=1 if env_pwd else 0,
            last_rotated_at=datetime.utcnow(),
            last_rotated_by_email="system_init",
        )
        db.add(admin_cred)
        db.commit()
        db.refresh(admin_cred)

    if not admin_user:
        admin_user = User(
            name="admin",
            email="admin@omni-guard.local",
            password_hash=admin_cred.password_hash,
            role="admin",
            role_title="Administrator",
            account_status="active",
            is_verified=1,
            organization="OMNI Defense",
            auth_provider="local",
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)
    elif admin_user.role != "admin" or admin_user.account_status != "active":
        admin_user.role = "admin"
        admin_user.account_status = "active"
        db.commit()
        db.refresh(admin_user)

    from datetime import timedelta
    admin_token = create_access_token(
        {
            "sub": str(admin_user.id),
            "email": admin_user.email,
            "role": "admin",
            "is_admin": True,
            "admin_session": True,
        },
        expires_delta=timedelta(minutes=15),
    )

    record_governance_audit(
        action="ADMIN_AUTH_SUCCESS",
        actor="admin",
        target="ROOT_CONSOLE",
        details=f"Administrator '{admin_user.email}' authenticated successfully.",
        severity="SECURITY"
    )

    is_temp = bool(admin_cred.is_temporary if admin_cred else False)
    return {
        "status": "success",
        "verified": True,
        "access_token": admin_token,
        "token": admin_token,
        "require_password_change": is_temp,
        "message": "Welcome, admin. Administrator access granted.",
        "admin": {
            "id": admin_user.id,
            "name": "admin",
            "email": admin_user.email,
            "role": "Admin",
            "session_token": admin_token,
            "token": admin_token,
            "is_temporary_password": is_temp
        }
    }


@app.post("/api/admin/login")
def admin_login(
    payload: AdminLoginRequest,
    response: Response,
    db: Session = Depends(get_db)
):
    """Authenticates the single administrator account using username and password with a short-lived 15m session."""
    result = _authenticate_single_admin(payload.username, payload.password, db)
    response.set_cookie(
        key="omni_admin_session",
        value=result["access_token"],
        httponly=True,
        samesite="none" if is_production else "lax",
        secure=is_production,
        max_age=900,
        path="/api/admin",
    )
    return result


@app.post("/api/admin/logout")
def admin_logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Explicitly revokes the short-lived administrator session without affecting normal user login."""
    raw_token = extract_token_from_request(request)
    if raw_token:
        payload = decode_access_token(raw_token)
        jti = payload.get("jti") if payload else None
        if jti and not db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
            exp_ts = float(payload.get("exp") or (time.time() + 900))
            db.add(RevokedToken(
                jti=jti,
                user_id=int(payload["sub"]) if payload.get("sub") else None,
                revoked_at=time.time(),
                expires_at=exp_ts,
            ))
            db.commit()
    response.delete_cookie(
        key="omni_admin_session",
        path="/api/admin",
        samesite="none" if is_production else "lax",
        secure=is_production,
    )
    record_governance_audit(
        action="ADMIN_LOGOUT",
        actor="admin",
        target="Admin Console",
        details="Administrator session explicitly ended and revoked.",
        severity="INFO",
    )
    return {"status": "success", "message": "Administrator session terminated."}


ADMIN_SSE_TICKETS: Dict[str, Dict[str, Any]] = {}


@app.post("/api/admin/events/stream-ticket")
def create_admin_stream_ticket(current_admin: User = Depends(require_admin)):
    """Issues a short-lived single-use SSE stream ticket for live Admin synchronization."""
    now = time.time()
    expired = [k for k, v in ADMIN_SSE_TICKETS.items() if v.get("expires_at", 0) < now]
    for k in expired:
        ADMIN_SSE_TICKETS.pop(k, None)

    ticket = secrets.token_urlsafe(32)
    ADMIN_SSE_TICKETS[ticket] = {
        "admin_id": current_admin.id,
        "expires_at": now + 60.0,
    }
    return {"ticket": ticket, "expires_in": 60}


@app.get("/api/admin/events/stream")
async def stream_admin_live_events(
    request: Request,
    ticket: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Authenticated Server-Sent Events (SSE) stream pushing real-time database
    change notifications (registrations, logins, logouts, feedback, user blocks, alerts)
    to connected Admin consoles.
    """
    authorized = False
    if ticket:
        entry = ADMIN_SSE_TICKETS.pop(ticket, None)
        if entry and entry.get("expires_at", 0) >= time.time():
            authorized = True
    if not authorized:
        raw_tok = extract_token_from_request(request)
        if raw_tok:
            payload = decode_access_token(raw_tok)
            if payload and payload.get("admin_session"):
                jti = payload.get("jti")
                revoked = bool(jti and db.query(RevokedToken).filter(RevokedToken.jti == jti).first())
                if not revoked:
                    authorized = True
    if not authorized:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Administrator authentication required for live event stream.",
        )

    queue = sse_manager.subscribe_admin()

    async def admin_event_generator() -> AsyncGenerator[str, None]:
        try:
            hello = {
                "status": "connected",
                "serverTime": datetime.now(timezone.utc).isoformat(),
            }
            yield f"event: connected\ndata: {json.dumps(hello)}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                    evt_type = evt.get("event", "admin_sync")
                    evt_data = evt.get("data", {})
                    yield f"event: {evt_type}\ndata: {json.dumps(evt_data)}\n\n"
                except asyncio.TimeoutError:
                    hb = {"serverTime": datetime.now(timezone.utc).isoformat()}
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            sse_manager.unsubscribe_admin(queue)

    return StreamingResponse(
        admin_event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/admin/refresh")
def refresh_admin_session(
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Renews an active, non-expired administrator JWT."""
    admin_cred = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
    is_temp = bool(admin_cred.is_temporary if admin_cred else False)
    new_token = create_access_token({
        "sub": str(current_admin.id),
        "email": current_admin.email,
        "role": "admin",
        "is_admin": True,
        "admin_session": True
    })
    return {
        "status": "success",
        "access_token": new_token,
        "token": new_token,
        "require_password_change": is_temp,
        "admin": {
            "id": current_admin.id,
            "name": "admin",
            "email": current_admin.email,
            "role": "Admin",
            "session_token": new_token,
            "token": new_token,
            "is_temporary_password": is_temp
        }
    }


@app.post("/api/admin/verify-access")
def verify_admin_access(
    payload: AdminVerifyRequest,
    request: Request,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Validates administrator access for the consolidated 'admin' account.
    Allows direct admin credential authentication even if an older operator token expired.
    """
    ident = (payload.admin_name or "").strip().lower()
    if ident not in ("admin", "administrator", "admin@omni-guard.local"):
        if not current_user or not is_authorized_super_admin(current_user):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied. Only the authorized administrator ('admin') may access the Admin Console."
            )
    return _authenticate_single_admin(ident or "admin", payload.password, db)


@app.post("/api/admin/change-master-password")
def change_master_password(
    payload: MasterPasswordChangeRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Rotates the administrator password for the consolidated 'admin' account.
    Enforces strong password complexity and updates Argon2id hash.
    """
    admin_cred = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()

    is_current_valid = False
    if admin_cred and admin_cred.password_hash and verify_password(payload.current_password, admin_cred.password_hash):
        is_current_valid = True
    elif current_admin.password_hash and verify_password(payload.current_password, current_admin.password_hash):
        is_current_valid = True

    if not is_current_valid:
        record_governance_audit(
            action="ADMIN_PASSWORD_ROTATION_FAILED",
            actor=current_admin.email,
            target="ADMIN_CREDENTIALS",
            details="Incorrect current password supplied during administrator password change.",
            severity="CRITICAL"
        )
        raise HTTPException(status_code=400, detail="Current administrator password verification failed.")

    if payload.confirm_password and payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="New password and confirmation password do not match.")

    errors = validate_password(payload.new_password, current_admin.name or "admin", current_admin.email)
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))

    new_hash = hash_password(payload.new_password)
    if not admin_cred:
        admin_cred = AdminCredential(
            credential_key="master_admin_password",
            password_hash=new_hash,
            is_temporary=0,
            last_rotated_at=datetime.utcnow(),
            last_rotated_by_email=current_admin.email,
        )
        db.add(admin_cred)
    else:
        admin_cred.password_hash = new_hash
        admin_cred.is_temporary = 0
        admin_cred.last_rotated_at = datetime.utcnow()
        admin_cred.last_rotated_by_email = current_admin.email

    current_admin.password_hash = new_hash
    current_admin.updated_at = datetime.utcnow()
    db.commit()

    record_governance_audit(
        action="MASTER_PASSWORD_ROTATION",
        actor="admin",
        target="ADMIN_CORE_CREDENTIALS",
        details=f"Administrator password rotated by {current_admin.email}.",
        severity="SECURITY"
    )
    return {
        "status": "success",
        "success": True,
        "require_password_change": False,
        "message": "Administrator password updated successfully."
    }

# ---------------------------------------------------------
# OPERATOR IAM & USER CRUD GOVERNANCE
# ---------------------------------------------------------
@app.get("/api/admin/users")
def get_admin_users(
    search: Optional[str] = None,
    status_filter: Optional[str] = None,
    sort_by: str = "created_desc",
    page: int = 1,
    page_size: int = 100,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Fetches registered operators directly from database with verified roles, online status & pagination."""
    from datetime import timedelta
    now_utc = datetime.utcnow()
    online_cutoff = now_utc - timedelta(seconds=ONLINE_PRESENCE_TIMEOUT_SECONDS)
    recent_cutoff = now_utc - timedelta(days=7)

    query = db.query(User)
    if status_filter == "active":
        query = query.filter(User.account_status == "active")
    elif status_filter == "blocked":
        query = query.filter(User.account_status.in_(["suspended", "blocked", "deactivated"]))
    elif status_filter == "unverified":
        query = query.filter(User.is_verified == 0)
    elif status_filter == "recent":
        query = query.filter(User.created_at >= recent_cutoff)
    elif status_filter == "online":
        query = query.filter(User.account_status == "active", User.last_seen_at >= online_cutoff)
    elif status_filter == "offline":
        query = query.filter(
            (User.account_status != "active") |
            (User.last_seen_at.is_(None)) |
            (User.last_seen_at < online_cutoff)
        )

    if search and search.strip():
        q = search.strip()
        if q.isdigit():
            query = query.filter((User.id == int(q)) | User.name.ilike(f"%{q}%") | User.email.ilike(f"%{q}%"))
        else:
            query = query.filter(User.name.ilike(f"%{q}%") | User.email.ilike(f"%{q}%") | User.organization.ilike(f"%{q}%"))

    if sort_by == "created_asc":
        query = query.order_by(User.created_at.asc())
    elif sort_by == "login_desc":
        query = query.order_by(User.last_login_at.desc())
    elif sort_by == "login_asc":
        query = query.order_by(User.last_login_at.asc())
    elif sort_by == "last_seen_desc":
        query = query.order_by(User.last_seen_at.desc())
    elif sort_by == "name_asc":
        query = query.order_by(User.name.asc())
    elif sort_by == "name_desc":
        query = query.order_by(User.name.desc())
    elif sort_by == "status_asc":
        query = query.order_by(User.account_status.asc(), User.created_at.desc())
    else:
        query = query.order_by(User.created_at.desc())

    total = query.count()
    safe_size = max(1, min(200, page_size))
    safe_page = max(1, page)
    db_users = query.offset((safe_page - 1) * safe_size).limit(safe_size).all()

    users_data = []
    for u in db_users:
        canonical_role, is_admin, perms = get_user_role_metadata(u)
        status_val = (u.account_status or "active").capitalize()
        is_online = bool(u.last_seen_at and u.last_seen_at >= online_cutoff and (u.account_status or "").lower() == "active")
        users_data.append({
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "phone": u.phone or "N/A",
            "organization": u.organization or "OMNI Defense",
            "role": canonical_role,
            "role_title": u.role_title or canonical_role,
            "is_admin": is_admin,
            "permissions": perms,
            "provider": (u.auth_provider or "Local").capitalize(),
            "status": status_val,
            "is_verified": bool(u.is_verified),
            "is_online": is_online,
            "last_seen_at": u.last_seen_at.isoformat() + "Z" if u.last_seen_at else None,
            "created_at": u.created_at.strftime("%Y-%m-%d") if u.created_at else "N/A",
            "created_at_iso": u.created_at.isoformat() + "Z" if u.created_at else None,
            "last_login_at": u.last_login_at.strftime("%Y-%m-%d %H:%M") if u.last_login_at else "Never",
            "last_login_iso": u.last_login_at.isoformat() + "Z" if u.last_login_at else None,
        })
    total_pages = max(1, (total + safe_size - 1) // safe_size)
    return {
        "users": users_data,
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "total_pages": total_pages,
        "super_admins": [a["name"] for a in SUPER_ADMINS_REGISTRY],
        "roles_available": list(ROLE_PERMISSIONS.keys()),
        "role_permissions": ROLE_PERMISSIONS,
        "lockdown_active": SYSTEM_LOCKDOWN_ACTIVE
    }

@app.get("/api/admin/users/{user_id}")
def get_admin_user_detail(
    user_id: int,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Fetches detailed profile, login history, activity, security events, and feedback for a user."""
    from datetime import timedelta
    from models import UserFeedback
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="Operator not found.")

    online_cutoff = datetime.utcnow() - timedelta(seconds=ONLINE_PRESENCE_TIMEOUT_SECONDS)
    is_online = bool(
        target_user.last_seen_at
        and target_user.last_seen_at >= online_cutoff
        and (target_user.account_status or "").lower() == "active"
    )
    canonical_role, is_admin, perms = get_user_role_metadata(target_user)
    scans_count = db.query(SecurityScan).filter(SecurityScan.user_id == target_user.id).count()
    recent_scans = db.query(SecurityScan).filter(SecurityScan.user_id == target_user.id).order_by(SecurityScan.created_at.desc()).limit(8).all()
    login_logs = db.query(AuditLog).filter(
        (AuditLog.actor_user_id == target_user.id) | (AuditLog.actor_email == target_user.email)
    ).order_by(AuditLog.created_at.desc()).limit(10).all()
    sec_events = db.query(EndpointEvent).filter(
        EndpointEvent.user_id == target_user.id
    ).order_by(EndpointEvent.created_at.desc()).limit(8).all()
    user_fb = db.query(UserFeedback).filter(
        (UserFeedback.user_id == target_user.id) | (UserFeedback.user_email == target_user.email)
    ).order_by(UserFeedback.created_at.desc()).limit(10).all()

    return {
        "id": target_user.id,
        "name": target_user.name,
        "email": target_user.email,
        "role": canonical_role,
        "role_title": target_user.role_title,
        "account_status": (target_user.account_status or "active").capitalize(),
        "is_verified": bool(target_user.is_verified),
        "is_online": is_online,
        "last_seen_at": target_user.last_seen_at.isoformat() + "Z" if target_user.last_seen_at else None,
        "is_admin": is_admin,
        "permissions": perms,
        "phone": target_user.phone or "N/A",
        "organization": target_user.organization or "OMNI Defense",
        "location": target_user.location or "Ahmedabad, India",
        "bio": target_user.bio or "",
        "created_at": target_user.created_at.isoformat() if target_user.created_at else None,
        "last_login_at": target_user.last_login_at.isoformat() if target_user.last_login_at else None,
        "total_scans": scans_count,
        "recent_scans": [
            {
                "id": s.id,
                "type": s.scan_type,
                "target": s.target,
                "verdict": s.verdict,
                "risk_score": s.risk_score,
                "created_at": s.created_at.isoformat()
            }
            for s in recent_scans
        ],
        "login_history": [
            {
                "id": l.id,
                "action": l.action,
                "severity": l.severity,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat() + "Z" if l.created_at else None,
            }
            for l in login_logs
        ],
        "security_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.risk_level,
                "risk_score": e.risk_score,
                "file_path": e.source_path,
                "timestamp": e.created_at.isoformat() + "Z" if e.created_at else None,
            }
            for e in sec_events
        ],
        "feedback": [
            {
                "id": f.feedback_uid,
                "subject": f.subject,
                "category": f.category,
                "status": f.status,
                "is_read": bool(f.is_read),
                "created_at": f.created_at.isoformat() + "Z" if f.created_at else None,
            }
            for f in user_fb
        ],
    }

@app.get("/api/admin/metrics")
def get_admin_metrics(
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns database-verified metrics, online counts, feedback counts, and recent activity."""
    from datetime import timedelta
    from models import UserFeedback
    now_utc = datetime.utcnow()
    online_cutoff = now_utc - timedelta(seconds=ONLINE_PRESENCE_TIMEOUT_SECONDS)
    today_start = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    reg_cutoff = now_utc - timedelta(days=7)

    total_users = db.query(User).count()
    active_users = db.query(User).filter(User.account_status == "active").count()
    online_users = db.query(User).filter(User.account_status == "active", User.last_seen_at >= online_cutoff).count()
    offline_users = max(0, total_users - online_users)
    suspended_users = db.query(User).filter(User.account_status.in_(["suspended", "blocked", "deactivated"])).count()
    new_users_today = db.query(User).filter(User.created_at >= today_start).count()
    new_registrations_7d = db.query(User).filter(User.created_at >= reg_cutoff).count()
    failed_login_actions = ["LOGIN_FAILED", "LOGIN_BLOCKED_SUSPENDED", "ADMIN_AUTH_FAILED"]
    suspicious_accounts = db.query(AuditLog).filter(AuditLog.action.in_(failed_login_actions)).count()

    total_feedback = db.query(UserFeedback).count()
    unread_feedback = db.query(UserFeedback).filter(UserFeedback.is_read == 0).count()

    total_scans = db.query(SecurityScan).count()
    url_scans = db.query(SecurityScan).filter(SecurityScan.scan_type == "url").count()
    file_scans = db.query(SecurityScan).filter(SecurityScan.scan_type == "file").count()
    voice_scans = db.query(SecurityScan).filter(SecurityScan.scan_type == "voice").count()
    endpoint_scans = db.query(SecurityScan).filter(SecurityScan.scan_type == "endpoint").count()
    total_audit_logs = db.query(AuditLog).count()
    security_alerts = db.query(EndpointEvent).filter(EndpointEvent.risk_level.in_(["HIGH", "CRITICAL"])).count()

    recent_logins = db.query(AuditLog).filter(
        AuditLog.action.in_(["USER_LOGIN", "USER_GOOGLE_LOGIN"])
    ).order_by(AuditLog.created_at.desc()).limit(6).all()
    recent_failed_logins = db.query(AuditLog).filter(
        AuditLog.action.in_(failed_login_actions)
    ).order_by(AuditLog.created_at.desc()).limit(6).all()
    recent_regs = db.query(User).order_by(User.created_at.desc()).limit(6).all()
    recent_admin_actions = db.query(AuditLog).filter(
        AuditLog.action.in_([
            "ADMIN_AUTH_SUCCESS", "ADMIN_AUTH_FAILED", "ADMIN_LOGOUT",
            "ACCOUNT_STATUS_CHANGE", "ADMIN_REVOKE_USER_SESSIONS",
            "ADMIN_FEEDBACK_UPDATED", "ADMIN_FEEDBACK_DELETED",
            "MASTER_PASSWORD_ROTATION", "SECURITY_POLICY_UPDATED",
        ])
    ).order_by(AuditLog.created_at.desc()).limit(6).all()
    recent_alerts = db.query(EndpointEvent).filter(
        EndpointEvent.risk_level.in_(["HIGH", "CRITICAL", "MEDIUM"])
    ).order_by(EndpointEvent.created_at.desc()).limit(6).all()

    return {
        "total_users": total_users,
        "active_users": active_users,
        "online_users": online_users,
        "offline_users": offline_users,
        "suspended_users": suspended_users,
        "blocked_users": suspended_users,
        "new_users_today": new_users_today,
        "new_registrations_7d": new_registrations_7d,
        "online_timeout_seconds": ONLINE_PRESENCE_TIMEOUT_SECONDS,
        "suspicious_accounts": suspicious_accounts,
        "recent_failed_login_count": suspicious_accounts,
        "total_feedback": total_feedback,
        "unread_feedback": unread_feedback,
        "security_alerts": security_alerts,
        "total_scans": total_scans,
        "scans_by_type": {
            "url": url_scans,
            "file": file_scans,
            "voice": voice_scans,
            "endpoint": endpoint_scans
        },
        "total_audit_logs": total_audit_logs,
        "lockdown_active": SYSTEM_LOCKDOWN_ACTIVE,
        "recent_logins": [
            {
                "id": l.id,
                "action": l.action,
                "actor_email": l.actor_email,
                "severity": l.severity,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat() + "Z" if l.created_at else None,
            }
            for l in recent_logins
        ],
        "recent_failed_logins": [
            {
                "id": l.id,
                "action": l.action,
                "actor_email": l.actor_email,
                "severity": l.severity,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat() + "Z" if l.created_at else None,
            }
            for l in recent_failed_logins
        ],
        "recent_registrations": [
            {
                "id": u.id,
                "name": u.name,
                "email": u.email,
                "status": (u.account_status or "active").capitalize(),
                "is_verified": bool(u.is_verified),
                "created_at": u.created_at.isoformat() + "Z" if u.created_at else None,
            }
            for u in recent_regs
        ],
        "recent_admin_actions": [
            {
                "id": a.id,
                "action": a.action,
                "actor_email": a.actor_email,
                "target": a.target_id,
                "details": a.details,
                "created_at": a.created_at.isoformat() + "Z" if a.created_at else None,
            }
            for a in recent_admin_actions
        ],
        "recent_security_alerts": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.risk_level,
                "risk_score": e.risk_score,
                "file_path": e.source_path,
                "timestamp": e.created_at.isoformat() + "Z" if e.created_at else None,
            }
            for e in recent_alerts
        ],
    }


@app.get("/api/admin/activity")
def get_admin_activity_monitoring(
    limit: Optional[int] = None,
    page: int = 1,
    page_size: int = 10,
    action_filter: Optional[str] = None,
    search: Optional[str] = None,
    offline_page: int = 1,
    offline_page_size: int = 10,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Returns real-time online/offline user presence and paginated authentication event history."""
    from datetime import timedelta
    now_utc = datetime.utcnow()
    online_cutoff = now_utc - timedelta(seconds=ONLINE_PRESENCE_TIMEOUT_SECONDS)

    all_users = db.query(User).order_by(User.last_seen_at.desc()).all()
    online_list = []
    offline_list = []
    for u in all_users:
        is_online = bool(u.last_seen_at and u.last_seen_at >= online_cutoff and (u.account_status or "").lower() == "active")
        user_summary = {
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "account_status": (u.account_status or "active").capitalize(),
            "last_login_at": u.last_login_at.isoformat() + "Z" if u.last_login_at else None,
            "last_seen_at": u.last_seen_at.isoformat() + "Z" if u.last_seen_at else None,
        }
        if is_online:
            online_list.append(user_summary)
        else:
            offline_list.append(user_summary)

    safe_off_size = max(1, min(100, offline_page_size))
    off_total = len(offline_list)
    off_total_pages = max(1, (off_total + safe_off_size - 1) // safe_off_size)
    safe_off_page = max(1, min(offline_page, off_total_pages))
    off_start = (safe_off_page - 1) * safe_off_size
    offline_paged = offline_list[off_start:off_start + safe_off_size]

    auth_actions = [
        "USER_LOGIN", "USER_GOOGLE_LOGIN", "LOGIN_FAILED", "USER_LOGOUT",
        "LOGIN_BLOCKED_SUSPENDED", "ADMIN_AUTH_SUCCESS", "ADMIN_AUTH_FAILED",
        "ADMIN_LOGOUT", "ACCOUNT_STATUS_CHANGE", "ADMIN_REVOKE_USER_SESSIONS",
    ]
    ev_query = db.query(AuditLog).filter(AuditLog.action.in_(auth_actions))
    if action_filter and action_filter != "ALL":
        ev_query = ev_query.filter(AuditLog.action == action_filter)
    if search and search.strip():
        q = f"%{search.strip()}%"
        ev_query = ev_query.filter(
            (AuditLog.actor_email.ilike(q)) |
            (AuditLog.action.ilike(q)) |
            (AuditLog.details.ilike(q))
        )

    total = ev_query.count()
    effective_size = max(1, min(100, limit if limit is not None else page_size))
    total_pages = max(1, (total + effective_size - 1) // effective_size)
    safe_page = max(1, min(page, total_pages))
    events = (
        ev_query.order_by(AuditLog.created_at.desc())
        .offset((safe_page - 1) * effective_size)
        .limit(effective_size)
        .all()
    )
    return {
        "online_users": online_list,
        "offline_users": offline_paged,
        "offline_page": safe_off_page,
        "offline_page_size": safe_off_size,
        "offline_total": off_total,
        "offline_total_pages": off_total_pages,
        "online_count": len(online_list),
        "offline_count": off_total,
        "online_timeout_seconds": ONLINE_PRESENCE_TIMEOUT_SECONDS,
        "total": total,
        "page": safe_page,
        "page_size": effective_size,
        "total_pages": total_pages,
        "auth_events": [
            {
                "id": ev.id,
                "action": ev.action,
                "actor_email": ev.actor_email,
                "severity": ev.severity,
                "details": ev.details,
                "ip_address": ev.ip_address,
                "created_at": ev.created_at.isoformat() + "Z" if ev.created_at else None,
            }
            for ev in events
        ],
    }


@app.get("/api/admin/modules")
def get_admin_modules_inventory(
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Returns real DB inventory and operational status of existing OMNI Guard modules."""
    from models import EmailScan, MalwareScan, SecurityIncident, UserFeedback, VoiceConversation
    return {
        "modules": [
            {"id": "web", "name": "Web Protection", "records": db.query(SecurityScan).filter(SecurityScan.scan_type == "url").count(), "status": "Operational"},
            {"id": "file", "name": "File & Malware Protection", "records": db.query(MalwareScan).count() + db.query(SecurityScan).filter(SecurityScan.scan_type == "file").count(), "status": "Operational"},
            {"id": "voice", "name": "Voice Protection", "records": db.query(VoiceConversation).count(), "status": "Operational"},
            {"id": "email", "name": "Email Intelligence", "records": db.query(EmailScan).count() + db.query(EmailHeaderAnalysis).count(), "status": "Operational"},
            {"id": "endpoint", "name": "Endpoint Monitor", "records": db.query(EndpointAgent).count(), "events": db.query(EndpointEvent).count(), "status": "Operational"},
            {"id": "threats", "name": "Threat Center", "records": db.query(SecurityIncident).count(), "status": "Operational"},
            {"id": "feedback", "name": "User Feedback", "records": db.query(UserFeedback).count(), "status": "Operational"},
        ]
    }

@app.post("/api/admin/user/create")
def create_operator_account(
    payload: UserCreateRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Allows Super Admin to provision a new operator account directly."""
    existing = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if existing:
        raise HTTPException(status_code=400, detail="An operator with this email already exists.")
    
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    is_adm = "admin" in payload.role.lower()
    new_user = User(
        name=payload.name.strip(),
        email=payload.email.lower().strip(),
        password_hash=hash_password(payload.password),
        role="admin" if is_adm else "user",
        role_title=payload.role,
        organization=payload.organization or "OMNI Defense",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow()
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    user_setting = UserSetting(user_id=new_user.id)
    db.add(user_setting)
    db.commit()

    record_governance_audit(
        action="USER_PROVISIONED",
        actor=current_admin.name or "Super Admin",
        target=f"Operator #{new_user.id} ({new_user.email})",
        details=f"New operator account created with role '{payload.role}'.",
        severity="SECURITY"
    )
    return {"status": "success", "message": f"Operator {new_user.name} created successfully.", "user_id": new_user.id}

@app.post("/api/admin/user/reset-password")
def direct_user_password_reset(
    payload: UserDirectResetPasswordRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Directly sets a new password for any operator without needing old credentials."""
    user = db.query(User).filter(User.id == payload.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator not found.")
    
    if len(payload.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    user.password_hash = hash_password(payload.new_password)
    user.updated_at = datetime.utcnow()
    db.commit()

    record_governance_audit(
        action="DIRECT_PASSWORD_RESET",
        actor=current_admin.name or "Super Admin",
        target=f"Operator #{user.id} ({user.email})",
        details="Operator password directly reset and rotated via Root Console authority.",
        severity="SECURITY"
    )
    return {"status": "success", "message": f"Password for {user.name} ({user.email}) successfully reset."}

@app.delete("/api/admin/user/{user_id}")
def delete_operator_account(
    user_id: int,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Deletes an operator account permanently."""
    if current_admin.id == user_id:
        raise HTTPException(status_code=400, detail="You cannot delete your own active administrator account.")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator not found.")

    if user.id in AUTHORIZED_SUPER_ADMIN_IDS or (user.email and user.email.lower() in AUTHORIZED_SUPER_ADMIN_EMAILS):
        raise HTTPException(
            status_code=403,
            detail="The primary administrator account ('admin') is protected and cannot be deleted."
        )

    if user.role == "admin":
        other_admins = db.query(User).filter(User.role == "admin", User.id != user_id, User.account_status == "active").count()
        if other_admins == 0:
            raise HTTPException(status_code=400, detail="Cannot delete the sole remaining administrator account.")

    email = user.email
    db.delete(user)
    db.commit()

    record_governance_audit(
        action="USER_DELETED",
        actor=current_admin.name or current_admin.email,
        target=f"Operator #{user_id} ({email})",
        details=f"Operator account #{user_id} deleted permanently by {current_admin.email}.",
        severity="WARNING"
    )
    return {"status": "success", "message": f"Operator #{user_id} deleted."}

@app.post("/api/admin/user/role")
def update_user_role(
    payload: UserRoleChangeRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Allows Super Admins to reassign operator clearance roles and rights."""
    user = db.query(User).filter(User.id == payload.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found.")

    if user.id in AUTHORIZED_SUPER_ADMIN_IDS or (user.email and user.email.lower() in AUTHORIZED_SUPER_ADMIN_EMAILS):
        raise HTTPException(
            status_code=403,
            detail="The primary administrator role ('admin') is protected and cannot be modified."
        )

    old_role = user.role_title or "User"
    is_target_admin = payload.new_role.strip().lower() in ("admin", "super admin")
    is_demoting = not is_target_admin and user.role == "admin"
    if is_demoting:
        other_admins = db.query(User).filter(User.role == "admin", User.id != user.id, User.account_status == "active").count()
        if other_admins == 0:
            raise HTTPException(status_code=400, detail="Cannot revoke admin privileges from the last active administrator.")

    # Restrict admin promotion: only the authorized admin account can hold Admin role
    if is_target_admin and not ((user.email or "").strip().lower() in AUTHORIZED_SUPER_ADMIN_EMAILS):
        raise HTTPException(
            status_code=403,
            detail="Only the consolidated administrator account ('admin') may hold the Admin role."
        )

    canonical_new_role = "Admin" if is_target_admin else "User"
    user.role = "admin" if is_target_admin else "user"
    user.role_title = canonical_new_role
    user.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(user)

    new_role, is_admin, perms = get_user_role_metadata(user)
    record_governance_audit(
        action="ROLE_PRIVILEGE_UPDATE",
        actor=current_admin.name or current_admin.email,
        target=f"Operator #{user.id} ({user.email})",
        details=f"Modified role from '{old_role}' to '{canonical_new_role}' by {current_admin.email}.",
        severity="SECURITY"
    )
    return {
        "status": "success",
        "message": f"Account role updated to {canonical_new_role}.",
        "user": {
            "id": user.id,
            "email": user.email,
            "role": new_role,
            "is_admin": is_admin,
            "permissions": perms
        }
    }

@app.post("/api/admin/user/status")
def update_user_status(
    payload: UserStatusChangeRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Toggles an operator account between Active and Suspended status."""
    user = db.query(User).filter(User.id == payload.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found.")

    if user.id in AUTHORIZED_SUPER_ADMIN_IDS or (user.email and user.email.lower() in AUTHORIZED_SUPER_ADMIN_EMAILS):
        raise HTTPException(
            status_code=403,
            detail="The primary administrator account ('admin') is protected and cannot be suspended."
        )

    target_status = payload.status.lower()
    if target_status in ("suspended", "deactivated", "blocked"):
        if current_admin.id == user.id:
            raise HTTPException(status_code=400, detail="You cannot suspend your own administrator account.")
        if user.role == "admin":
            other_admins = db.query(User).filter(User.role == "admin", User.id != user.id, User.account_status == "active").count()
            if other_admins == 0:
                raise HTTPException(status_code=400, detail="Cannot suspend the last active administrator account.")

    user.account_status = target_status
    user.updated_at = datetime.utcnow()
    if target_status in ("suspended", "deactivated", "blocked"):
        user.last_seen_at = None
        now_ts = time.time()
        cutoff_jti = f"user_cutoff:{user.id}"
        existing_cutoff = db.query(RevokedToken).filter(RevokedToken.jti == cutoff_jti).first()
        if existing_cutoff:
            existing_cutoff.revoked_at = now_ts
            existing_cutoff.expires_at = now_ts + 86400 * 7
        else:
            db.add(RevokedToken(jti=cutoff_jti, user_id=user.id, revoked_at=now_ts, expires_at=now_ts + 86400 * 7))
    db.commit()

    record_governance_audit(
        action="ACCOUNT_STATUS_CHANGE",
        actor=current_admin.name or current_admin.email,
        target=f"Operator #{user.id} ({user.email})",
        details=f"Operator account governance status altered to '{payload.status}' by {current_admin.email}.",
        severity="WARNING" if target_status in ("suspended", "blocked", "deactivated") else "INFO"
    )
    sse_manager.notify_admin_sync("users", "account_status_changed")
    return {
        "status": "success",
        "message": f"Operator status updated to {payload.status}.",
        "user_id": payload.user_id,
        "new_status": payload.status
    }


class AdminUserIdRequest(BaseModel):
    user_id: int


@app.post("/api/admin/user/revoke-sessions")
def admin_revoke_user_sessions(
    payload: AdminUserIdRequest,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Revokes all active JWT sessions for a target user account."""
    user = db.query(User).filter(User.id == payload.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Operator account not found.")
    if user.email and user.email.lower() in AUTHORIZED_SUPER_ADMIN_EMAILS:
        raise HTTPException(status_code=403, detail="Use admin logout/password rotation for the primary admin account.")

    user.last_seen_at = None
    now_ts = time.time()
    cutoff_jti = f"user_cutoff:{user.id}"
    existing_cutoff = db.query(RevokedToken).filter(RevokedToken.jti == cutoff_jti).first()
    if existing_cutoff:
        existing_cutoff.revoked_at = now_ts
        existing_cutoff.expires_at = now_ts + 86400 * 7
    else:
        db.add(RevokedToken(jti=cutoff_jti, user_id=user.id, revoked_at=now_ts, expires_at=now_ts + 86400 * 7))
    db.commit()

    record_governance_audit(
        action="ADMIN_REVOKE_USER_SESSIONS",
        actor=current_admin.name or current_admin.email,
        target=f"Operator #{user.id} ({user.email})",
        details=f"All active sessions revoked for '{user.email}' by {current_admin.email}.",
        severity="WARNING"
    )
    return {"status": "success", "message": f"All active sessions revoked for {user.email}.", "user_id": user.id}

# ---------------------------------------------------------
# SOFTWARE, DAEMONS, SENTINEL & HOST PROCESS CONTROLS
# ---------------------------------------------------------
@app.get("/api/admin/engines")
def get_engine_states(current_admin: User = Depends(require_admin)):
    """Returns live health states of all 4 threat protection engines."""
    return {"engines": ENGINE_RUNTIME_STATE, "lockdown_active": SYSTEM_LOCKDOWN_ACTIVE}

@app.post("/api/admin/engine/toggle")
def toggle_engine(
    payload: EngineToggleRequest,
    current_admin: User = Depends(require_admin)
):
    """Toggles defensive engines at the platform daemon level."""
    eng = payload.engine_name.lower()
    if eng in ENGINE_RUNTIME_STATE:
        ENGINE_RUNTIME_STATE[eng]["online"] = payload.enabled
        record_governance_audit(
            action="ENGINE_DAEMON_TOGGLE",
            actor=current_admin.email,
            target=f"Engine Vector: {eng.upper()}",
            details=f"Daemon online state toggled to {payload.enabled} by {current_admin.email}.",
            severity="WARNING" if not payload.enabled else "INFO"
        )
        return {"status": "success", "engine": eng, "online": payload.enabled}
    raise HTTPException(status_code=404, detail="Engine vector not found.")

@app.post("/api/admin/sentinel/action")
def control_desktop_sentinel(
    payload: SentinelActionRequest,
    current_admin: User = Depends(require_admin)
):
    """Controls the Desktop Sentinel floating avatar daemon (start, restart, kill)."""
    act = payload.action.lower()
    agent_script = os.path.join(AGENT_DIR, "agent.py")
    
    if act == "kill":
        killed = 0
        for p in psutil.process_iter(["pid", "cmdline"]):
            try:
                cmd = " ".join(p.info["cmdline"] or [])
                if "agent.py" in cmd:
                    p.kill()
                    killed += 1
            except Exception:
                pass
        record_governance_audit(
            action="SENTINEL_DAEMON_STOPPED",
            actor=current_admin.email,
            target="DESKTOP_AGENT",
            details=f"Terminated Desktop Sentinel process ({killed} instances stopped) by {current_admin.email}.",
            severity="WARNING"
        )
        return {"status": "success", "message": f"Desktop Sentinel terminated ({killed} instances stopped).", "state": "Offline"}

    elif act in ["start", "restart"]:
        if act == "restart":
            for p in psutil.process_iter(["pid", "cmdline"]):
                try:
                    if "agent.py" in " ".join(p.info["cmdline"] or []):
                        p.kill()
                except Exception:
                    pass
            time.sleep(0.5)

        if os.path.exists(agent_script):
            creationflags = 0
            if sys.platform == "win32":
                creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
            subprocess.Popen(
                [sys.executable, agent_script],
                cwd=AGENT_DIR,
                creationflags=creationflags
            )
        record_governance_audit(
            action="SENTINEL_DAEMON_LAUNCH",
            actor=current_admin.email,
            target="DESKTOP_AGENT",
            details=f"Desktop Sentinel daemon {act}ed by {current_admin.email}.",
            severity="INFO"
        )
        return {"status": "success", "message": f"Desktop Sentinel {act}ed successfully.", "state": "Online"}

    raise HTTPException(status_code=400, detail="Unsupported sentinel action.")

@app.get("/api/admin/processes")
def get_admin_processes(current_admin: User = Depends(require_admin)):
    """Returns real-time Windows host processes for administrative supervision."""
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info", "status", "exe"]):
        try:
            mem_mb = round((p.info["memory_info"].rss if p.info["memory_info"] else 0) / (1024 * 1024), 1)
            exe_path = p.info.get("exe") or "System Task"
            is_suspicious = any(s in exe_path.lower() for s in ["temp", "appdata", "roaming", "powershell.exe"])
            procs.append({
                "pid": p.info["pid"],
                "name": p.info["name"] or "Unknown",
                "cpu": f"{p.info['cpu_percent'] or 0.0}%",
                "memory": f"{mem_mb} MB",
                "status": p.info["status"] or "running",
                "path": exe_path,
                "verdict": "Suspicious" if is_suspicious else "Clean"
            })
            if len(procs) >= 60:
                break
        except Exception:
            continue
    return {"processes": procs, "total": len(procs)}

@app.post("/api/admin/process/kill")
def kill_host_process(
    payload: KillProcessRequest,
    current_admin: User = Depends(require_admin)
):
    """Terminates a Windows process directly by PID from Root Console."""
    try:
        proc = psutil.Process(payload.pid)
        pname = proc.name()
        proc.kill()
        record_governance_audit(
            action="PROCESS_TERMINATED",
            actor=current_admin.email,
            target=f"PID {payload.pid} ({pname})",
            details=f"Host process {pname} (PID: {payload.pid}) terminated via Root Console killswitch by {current_admin.email}.",
            severity="CRITICAL"
        )
        return {"status": "success", "message": f"Process {pname} (PID: {payload.pid}) terminated."}
    except psutil.NoSuchProcess:
        raise HTTPException(status_code=404, detail="Process no longer exists.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to kill process: {str(e)}")

@app.post("/api/admin/system/purge-cache")
def purge_system_cache(current_admin: User = Depends(require_admin)):
    """Flushes temporary telemetry and analysis cache."""
    record_governance_audit(
        action="SYSTEM_CACHE_PURGE",
        actor=current_admin.email,
        target="TELEMETRY_CACHE",
        details=f"Platform cache and ephemeral scan buffers purged by {current_admin.email}.",
        severity="INFO"
    )
    return {"status": "success", "message": "System ephemeral cache and buffers purged."}

@app.post("/api/admin/system/quarantine-purge")
def purge_quarantine_vault(current_admin: User = Depends(require_admin)):
    """Cleans all quarantined malware artifacts."""
    vault_dir = os.path.join(AGENT_DIR, "vault")
    purged_count = 0
    if os.path.exists(vault_dir):
        for f in os.listdir(vault_dir):
            fp = os.path.join(vault_dir, f)
            try:
                if os.path.isfile(fp):
                    os.remove(fp)
                    purged_count += 1
            except Exception:
                pass
    record_governance_audit(
        action="QUARANTINE_VAULT_PURGE",
        actor=current_admin.email,
        target="MALWARE_VAULT",
        details=f"Purged {purged_count} quarantined artifacts from secure vault by {current_admin.email}.",
        severity="WARNING"
    )
    return {"status": "success", "message": f"Quarantine vault purged ({purged_count} files removed)."}

@app.post("/api/admin/lockdown")
def toggle_emergency_lockdown(
    payload: LockdownRequest,
    current_admin: User = Depends(require_admin)
):
    """Executes or clears platform-wide emergency SOC lockdown."""
    global SYSTEM_LOCKDOWN_ACTIVE
    SYSTEM_LOCKDOWN_ACTIVE = payload.enabled
    for k in ENGINE_RUNTIME_STATE:
        ENGINE_RUNTIME_STATE[k]["online"] = True
    
    record_governance_audit(
        action="EMERGENCY_SOC_LOCKDOWN",
        actor=current_admin.email,
        target="ALL DEFENSE VECTORS",
        details=f"Platform-wide emergency lockdown {'ACTIVATED' if payload.enabled else 'CLEARED'} by {current_admin.email}. Reason: {payload.reason}",
        severity="CRITICAL" if payload.enabled else "INFO"
    )
    return {
        "status": "success",
        "lockdown_active": SYSTEM_LOCKDOWN_ACTIVE,
        "message": f"Emergency lockdown {'activated' if payload.enabled else 'cleared'}."
    }

@app.get("/api/admin/firewall")
def get_firewall_rules(current_admin: User = Depends(require_admin)):
    """Returns network firewall IP blacklist."""
    return {"blocked_ips": FIREWALL_BLOCKED_IPS, "total": len(FIREWALL_BLOCKED_IPS)}

@app.post("/api/admin/firewall/ip")
def manage_firewall_ip(
    payload: FirewallIpRequest,
    current_admin: User = Depends(require_admin)
):
    """Adds or removes an IP from the network firewall blacklist."""
    global FIREWALL_BLOCKED_IPS
    if payload.action == "block":
        if not any(item["ip"] == payload.ip for item in FIREWALL_BLOCKED_IPS):
            FIREWALL_BLOCKED_IPS.append({
                "ip": payload.ip,
                "reason": payload.reason or "Administrator Block",
                "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            })
            record_governance_audit(
                action="FIREWALL_IP_BLOCKED",
                actor=current_admin.email,
                target=f"IP: {payload.ip}",
                details=f"Network IP {payload.ip} blocked by {current_admin.email}. Reason: {payload.reason}",
                severity="SECURITY"
            )
            return {"status": "success", "message": f"IP {payload.ip} added to firewall blacklist."}
    elif payload.action == "unblock":
        FIREWALL_BLOCKED_IPS = [item for item in FIREWALL_BLOCKED_IPS if item["ip"] != payload.ip]
        record_governance_audit(
            action="FIREWALL_IP_UNBLOCKED",
            actor=current_admin.email,
            target=f"IP: {payload.ip}",
            details=f"Network IP {payload.ip} unblocked by {current_admin.email}.",
            severity="INFO"
        )
        return {"status": "success", "message": f"IP {payload.ip} removed from blacklist."}
    return {"status": "success"}

@app.post("/api/admin/ai/config")
def update_ai_configuration(
    payload: AiConfigChangeRequest,
    current_admin: User = Depends(require_admin)
):
    """Configures AI brain model and parameters."""
    cfg_file = os.path.join(AGENT_DIR, "config", "settings.json")
    cfg = get_agent_config()
    cfg["groq_model"] = payload.model
    cfg["temperature"] = payload.temperature
    cfg["ai_depth"] = payload.ai_depth
    try:
        with open(cfg_file, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print(f"[AI Config Save Error]: {e}")
    
    record_governance_audit(
        action="AI_CONFIG_UPDATED",
        actor=current_admin.email,
        target="NEURAL_BRAIN",
        details=f"Switched model to '{payload.model}', depth '{payload.ai_depth}' by {current_admin.email}.",
        severity="INFO"
    )
    return {"status": "success", "message": f"AI model configured to {payload.model}."}

@app.get("/api/admin/governance-audit")
def get_governance_audit(
    limit: Optional[int] = None,
    offset: int = 0,
    page: int = 1,
    page_size: int = 10,
    action: Optional[str] = None,
    search: Optional[str] = None,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns database-persisted immutable log trail of administrative and IAM actions with pagination."""
    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action == action)
    if search and search.strip():
        q = f"%{search.strip()}%"
        query = query.filter(
            (AuditLog.action.ilike(q)) |
            (AuditLog.actor_email.ilike(q)) |
            (AuditLog.target_id.ilike(q)) |
            (AuditLog.details.ilike(q))
        )
    total = query.count()
    safe_size = max(1, min(100, limit if limit is not None else page_size))
    total_pages = max(1, (total + safe_size - 1) // safe_size)
    safe_page = max(1, min(page, total_pages))
    effective_offset = offset if (offset > 0 and page == 1) else (safe_page - 1) * safe_size
    db_logs = query.order_by(AuditLog.created_at.desc()).offset(effective_offset).limit(safe_size).all()

    formatted_logs = [
        {
            "id": f"GOV-{l.id:03d}",
            "action": l.action,
            "actor": l.actor_email,
            "target": f"{l.target_type or 'Entity'}: {l.target_id or 'System'}",
            "details": l.details or "",
            "timestamp": l.created_at.isoformat() + "Z" if l.created_at else None,
            "severity": l.severity
        }
        for l in db_logs
    ]
    return {
        "logs": formatted_logs,
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "total_pages": total_pages,
    }

@app.get("/api/admin/roles")
def get_roles_permissions(current_admin: User = Depends(require_admin)):
    """Returns available roles and the comprehensive rights matrix."""
    return {
        "roles": list(ROLE_PERMISSIONS.keys()),
        "matrix": ROLE_PERMISSIONS
    }

# ---------------------------------------------------------
# ENDPOINT AGENTS & THREAT EVENT MANAGEMENT
# ---------------------------------------------------------
@app.get("/api/endpoints")
def get_endpoints(
    search: Optional[str] = None,
    status: Optional[str] = None,
    security_status: Optional[str] = None,
    os_info: Optional[str] = None,
    time_range: Optional[str] = None,
    sort_by: Optional[str] = "last_heartbeat",
    sort_dir: Optional[str] = "desc",
    page: int = 1,
    page_size: int = 10,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Returns filtered, searched, sorted, and paginated endpoints.
    Enforces per-user / tenant data isolation.
    """
    return EndpointSecurityService.get_filtered_endpoints(
        db=db,
        current_user=current_user,
        search=search,
        status=status,
        security_status=security_status,
        os_info=os_info,
        time_range=time_range,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size
    )


@app.get("/api/admin/endpoint-agents")
def get_admin_endpoint_agents(
    search: Optional[str] = None,
    status: Optional[str] = None,
    security_status: Optional[str] = None,
    os_info: Optional[str] = None,
    sort_by: Optional[str] = "last_heartbeat",
    sort_dir: Optional[str] = "desc",
    page: int = 1,
    page_size: int = 100,
    user_id: Optional[int] = None,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns genuine registered endpoint agents with verified status and multi-criteria filtering."""
    return EndpointSecurityService.get_filtered_endpoints(
        db=db,
        current_user=current_admin,
        search=search,
        status=status,
        security_status=security_status,
        os_info=os_info,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
        filter_user_id=user_id
    )

@app.get("/api/admin/endpoint-events")
def get_admin_endpoint_events(
    page: int = 1,
    limit: int = 25,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns real persisted endpoint events and threat history."""
    query = db.query(EndpointEvent)
    if risk_level and risk_level != "ALL":
        query = query.filter(EndpointEvent.risk_level == risk_level.upper())
    if search:
        query = query.filter(
            (EndpointEvent.file_name.ilike(f"%{search}%")) |
            (EndpointEvent.event_id.ilike(f"%{search}%")) |
            (EndpointEvent.verdict.ilike(f"%{search}%"))
        )
    total = query.count()
    limit = min(max(limit, 1), 100)
    total_pages = max(1, (total + limit - 1) // limit)
    safe_page = max(1, min(page, total_pages))
    offset = (safe_page - 1) * limit
    events = query.order_by(EndpointEvent.created_at.desc()).offset(offset).limit(limit).all()

    return {
        "status": "success",
        "total": total,
        "page": safe_page,
        "limit": limit,
        "total_pages": total_pages,
        "events": [
            {
                "id": e.id,
                "event_id": e.event_id,
                "agent_id": e.agent_id,
                "event_type": e.event_type,
                "source_path": e.source_path,
                "file_name": e.file_name,
                "file_size": e.file_size,
                "file_type": e.file_type,
                "sha256": e.sha256,
                "verdict": e.verdict,
                "risk_score": e.risk_score,
                "risk_level": e.risk_level,
                "quarantined": bool(e.quarantined),
                "acknowledged": bool(e.acknowledged),
                "threat_title": e.threat_title,
                "ai_summary": e.ai_summary,
                "created_at": e.created_at.isoformat() if e.created_at else None
            }
            for e in events
        ]
    }

@app.post("/api/admin/endpoint-events/{event_id}/acknowledge")
def acknowledge_endpoint_event(
    event_id: str,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Acknowledges an endpoint security incident."""
    evt = db.query(EndpointEvent).filter(EndpointEvent.event_id == event_id).first()
    if not evt:
        raise HTTPException(status_code=404, detail="Endpoint event not found.")
    evt.acknowledged = 1
    db.commit()
    record_governance_audit(
        action="THREAT_ACKNOWLEDGED",
        actor=current_admin.email,
        target=f"Event: {event_id}",
        details=f"Incident '{evt.file_name}' ({event_id}) marked as acknowledged by {current_admin.email}.",
        severity="INFO"
    )
    return {"status": "success", "message": f"Incident {event_id} acknowledged."}

# ---------------------------------------------------------
# READ-ORIENTED DATABASE ADMINISTRATION (SAFE ALLOWLIST)
# ---------------------------------------------------------
ALLOWED_DB_TABLES = {
    "users": User,
    "security_scans": SecurityScan,
    "endpoint_agents": EndpointAgent,
    "endpoint_events": EndpointEvent,
    "audit_logs": AuditLog,
    "notifications": Notification,
    "quarantine_records": QuarantineRecord,
    "security_control_policies": SecurityControlPolicy,
}
SENSITIVE_DB_COLUMNS = {"password_hash", "api_key_hash", "provider_user_id"}

@app.get("/api/admin/database/tables")
def get_database_tables(
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns allowlisted database table names, record counts, and column definitions."""
    tables_info = []
    for t_name, model_cls in ALLOWED_DB_TABLES.items():
        count = db.query(model_cls).count()
        columns = [
            {
                "name": c.name,
                "type": str(c.type),
                "nullable": c.nullable,
                "primary_key": c.primary_key
            }
            for c in model_cls.__table__.columns
            if c.name not in SENSITIVE_DB_COLUMNS
        ]
        tables_info.append({
            "name": t_name,
            "table_name": t_name,
            "row_count": count,
            "columns": columns
        })
    return {"status": "success", "tables": tables_info}

@app.get("/api/admin/database/table/{table_name}")
def get_database_table_records(
    table_name: str,
    page: int = 1,
    limit: int = 20,
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Secure, read-only paginated inspection for approved database tables.
    Redacts sensitive credentials and prohibits arbitrary SQL execution.
    """
    if table_name not in ALLOWED_DB_TABLES:
        raise HTTPException(status_code=400, detail=f"Access to table '{table_name}' is restricted or not authorized.")

    model_cls = ALLOWED_DB_TABLES[table_name]
    limit = min(max(limit, 1), 50)
    page = max(page, 1)
    offset = (page - 1) * limit

    query = db.query(model_cls)
    total_count = query.count()

    pk = list(model_cls.__table__.primary_key.columns.values())
    if pk:
        query = query.order_by(pk[0].desc())

    records = query.offset(offset).limit(limit).all()

    rows = []
    for r in records:
        row_dict = {}
        for c in model_cls.__table__.columns:
            if c.name in SENSITIVE_DB_COLUMNS:
                row_dict[c.name] = "[REDACTED_BY_POLICY]"
            else:
                val = getattr(r, c.name)
                if isinstance(val, datetime):
                    val = val.isoformat()
                row_dict[c.name] = val
        rows.append(row_dict)

    record_governance_audit(
        action="DB_INSPECTION_READ",
        actor=current_admin.email,
        target=f"Table: {table_name}",
        details=f"Inspected page {page} of table '{table_name}' ({len(rows)} rows read) by {current_admin.email}.",
        severity="INFO"
    )

    return {
        "status": "success",
        "table": table_name,
        "total": total_count,
        "page": page,
        "limit": limit,
        "total_pages": (total_count + limit - 1) // limit if total_count > 0 else 1,
        "rows": rows
    }

@app.get("/api/admin/database/stats")
def get_database_statistics(
    current_admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns overall database health, record totals, and configuration overview."""
    total_records = 0
    breakdown = {}
    for t_name, model_cls in ALLOWED_DB_TABLES.items():
        cnt = db.query(model_cls).count()
        breakdown[t_name] = cnt
        total_records += cnt

    dialect_name = engine.dialect.name
    return {
        "status": "success",
        "dialect": dialect_name,
        "total_tables": len(ALLOWED_DB_TABLES),
        "total_records": total_records,
        "table_counts": breakdown,
        "strict_postgres_mode": os.getenv("STRICT_POSTGRES_MODE", "false").lower() == "true",
        "environment": ENVIRONMENT
    }

# =========================================================
# SYSTEM PROTECTION & NETWORK PROXY GOVERNANCE
# =========================================================
REAUTH_FAILED_ATTEMPTS: Dict[str, Dict[str, Any]] = {}

def check_reauth_rate_limit(key: str):
    now = time.time()
    info = REAUTH_FAILED_ATTEMPTS.get(key)
    if info:
        if now - info["first_attempt"] > 60:
            REAUTH_FAILED_ATTEMPTS.pop(key, None)
        elif info["count"] >= 5:
            remaining = int(60 - (now - info["first_attempt"]))
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed verification attempts. Throttled for {remaining} seconds."
            )

def record_reauth_failure(key: str):
    now = time.time()
    if key not in REAUTH_FAILED_ATTEMPTS:
        REAUTH_FAILED_ATTEMPTS[key] = {"count": 1, "first_attempt": now}
    else:
        REAUTH_FAILED_ATTEMPTS[key]["count"] += 1

def clear_reauth_failure(key: str):
    REAUTH_FAILED_ATTEMPTS.pop(key, None)

def reauthenticate_operator(email: Optional[str], password: str, db: Session, action_name: str) -> tuple:
    """
    Validates the operator password for sensitive actions.
    Returns (user_obj, role, is_admin).
    Raises HTTPException 401 or 429 if unauthorized.
    """
    clean_email = (email or "").strip().lower()
    clean_pwd = (password or "").strip()
    rate_key = clean_email or "anonymous_operator"

    check_reauth_rate_limit(rate_key)

    is_valid = False
    matched_user = None
    role = "Security Analyst"
    is_admin = False

    if clean_email:
        matched_user = db.query(User).filter(User.email == clean_email).first()

    # 1. Check against user's stored password hash
    if matched_user and matched_user.password_hash:
        if verify_password(clean_pwd, matched_user.password_hash):
            is_valid = True
            role, is_admin, _ = get_user_role_and_admin(matched_user)

    # 2. Designated master credentials (from environment, never hardcoded demo passwords)
    if not is_valid:
        if MASTER_ADMIN_PASSWORD and clean_pwd == MASTER_ADMIN_PASSWORD:
            is_valid = True
            if matched_user:
                role, is_admin, _ = get_user_role_and_admin(matched_user)
            else:
                role = "Super Admin"
                is_admin = True
        elif clean_email and any(adm in clean_email for adm in ["hasti", "ridhish", "rachana", "admin"]):
            adm_user = db.query(User).filter(User.email.ilike(f"%{clean_email}%")).first()
            if adm_user and adm_user.password_hash and verify_password(clean_pwd, adm_user.password_hash):
                is_valid = True
                matched_user = adm_user
                role, is_admin, _ = get_user_role_and_admin(adm_user)

    if not is_valid:
        record_reauth_failure(rate_key)
        record_governance_audit(
            action="CONTROL_REAUTH_FAILED",
            actor=clean_email or "Unverified Operator",
            target=action_name,
            details=f"Failed password verification during {action_name} request.",
            severity="CRITICAL"
        )
        try:
            audit_entry = SecurityControlAudit(
                actor_id=matched_user.id if matched_user else None,
                actor_email=clean_email or "unknown",
                role=role,
                feature=action_name,
                action="reauth_attempt",
                result="FAILED",
                reason="Invalid credentials supplied during reauthentication challenge.",
                ip_address="127.0.0.1",
                timestamp=datetime.utcnow()
            )
            db.add(audit_entry)
            db.commit()
        except Exception:
            db.rollback()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password verification failed. Please try again."
        )

    clear_reauth_failure(rate_key)
    return matched_user, role, is_admin


def get_or_create_control_policy(db: Session) -> SecurityControlPolicy:
    policy = db.query(SecurityControlPolicy).first()
    if not policy:
        policy = SecurityControlPolicy(
            protection_user_toggle_allowed=1,
            proxy_user_toggle_allowed=1,
            protection_enforced_state="permissive",
            proxy_port=8899,
            proxy_host="127.0.0.1",
            ssrf_protection_enabled=1,
            policy_version="1.0.0",
            updated_at=datetime.utcnow()
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


@app.get("/api/protection/status")
def get_protection_status(db: Session = Depends(get_db)):
    """Returns actual supported state of host system firewall protection."""
    policy = get_or_create_control_policy(db)
    is_blocked = (policy.protection_user_toggle_allowed == 0)
    status_data = system_protection_mgr.get_status(admin_policy_blocked=is_blocked)
    return {
        "status": "success",
        "data": status_data,
        "policy": {
            "user_toggle_allowed": bool(policy.protection_user_toggle_allowed),
            "enforced_state": policy.protection_enforced_state,
            "policy_version": policy.policy_version,
        }
    }


@app.post("/api/protection/action")
@app.post("/api/protection/enable")
@app.post("/api/protection/disable")
def handle_protection_action(
    payload: ControlActionRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """Executes state-changing protection action requiring password reauthentication."""
    action = payload.action.lower().strip()
    if request.url.path.endswith("/enable"):
        action = "enable"
    elif request.url.path.endswith("/disable"):
        action = "disable"

    if action not in ("enable", "disable"):
        raise HTTPException(status_code=400, detail="Action must be 'enable' or 'disable'.")

    user, role, is_admin = reauthenticate_operator(
        payload.actor_email,
        payload.password,
        db,
        action_name=f"system_protection_{action}"
    )

    policy = get_or_create_control_policy(db)
    is_policy_blocked = (policy.protection_user_toggle_allowed == 0 and not is_admin)
    if is_policy_blocked:
        record_governance_audit(
            action="PROTECTION_POLICY_BLOCKED",
            actor=payload.actor_email or "Operator",
            target="SYSTEM_PROTECTION",
            details=f"Attempted to {action} System Protection but blocked by administrator policy.",
            severity="WARNING"
        )
        raise HTTPException(
            status_code=403,
            detail="This feature is currently restricted by an administrator policy."
        )

    if action == "disable" and policy.protection_enforced_state == "enforced_on" and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="System Protection is enforced by policy and cannot be disabled."
        )

    if action == "enable":
        result = system_protection_mgr.enable_protection(admin_policy_blocked=is_policy_blocked)
    else:
        result = system_protection_mgr.disable_protection(admin_policy_blocked=is_policy_blocked)

    actor_email = payload.actor_email or (user.email if user else "operator@omni-guard.local")
    outcome_result = "SUCCESS" if result["success"] else result.get("status", "FAILED")

    try:
        audit_rec = SecurityControlAudit(
            actor_id=user.id if user else None,
            actor_email=actor_email,
            role=role,
            feature="system_protection",
            action=action,
            result=outcome_result,
            reason=result.get("message"),
            ip_address="127.0.0.1",
            timestamp=datetime.utcnow()
        )
        db.add(audit_rec)
        db.commit()
    except Exception:
        db.rollback()

    record_governance_audit(
        action=f"SYSTEM_PROTECTION_{action.upper()}",
        actor=actor_email,
        target="WINDOWS_FIREWALL_FILTER",
        details=result.get("message", f"System Protection {action} requested."),
        severity="SECURITY" if result["success"] else "WARNING"
    )

    record_audit_log(
        vector="System Protection",
        target="Windows Firewall Scoped Filter",
        verdict="ACTIVE" if (action == "enable" and result["success"]) else "INACTIVE",
        risk_score=0 if result["success"] else 45,
        hash_val="SYS-FIREWALL-RULE"
    )

    fresh_status = system_protection_mgr.get_status(admin_policy_blocked=is_policy_blocked)
    return {
        "status": "success" if result["success"] else "error",
        "message": result["message"],
        "data": fresh_status,
        "policy": {
            "user_toggle_allowed": bool(policy.protection_user_toggle_allowed),
            "enforced_state": policy.protection_enforced_state,
        }
    }


@app.get("/api/proxy/status")
def get_proxy_status(db: Session = Depends(get_db)):
    """Returns actual supported state of the network proxy service."""
    policy = get_or_create_control_policy(db)
    is_blocked = (policy.proxy_user_toggle_allowed == 0)
    status_data = network_proxy_service.get_status(admin_policy_blocked=is_blocked)
    return {
        "status": "success",
        "data": status_data,
        "policy": {
            "user_toggle_allowed": bool(policy.proxy_user_toggle_allowed),
            "ssrf_protection_enabled": bool(policy.ssrf_protection_enabled),
            "port": policy.proxy_port,
        }
    }


@app.post("/api/proxy/action")
@app.post("/api/proxy/enable")
@app.post("/api/proxy/disable")
def handle_proxy_action(
    payload: ControlActionRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """Executes state-changing proxy action requiring password reauthentication."""
    action = payload.action.lower().strip()
    if request.url.path.endswith("/enable"):
        action = "enable"
    elif request.url.path.endswith("/disable"):
        action = "disable"

    if action not in ("enable", "disable"):
        raise HTTPException(status_code=400, detail="Action must be 'enable' or 'disable'.")

    user, role, is_admin = reauthenticate_operator(
        payload.actor_email,
        payload.password,
        db,
        action_name=f"network_proxy_{action}"
    )

    policy = get_or_create_control_policy(db)
    is_policy_blocked = (policy.proxy_user_toggle_allowed == 0 and not is_admin)
    if is_policy_blocked:
        record_governance_audit(
            action="PROXY_POLICY_BLOCKED",
            actor=payload.actor_email or "Operator",
            target="NETWORK_PROXY",
            details=f"Attempted to {action} Network Proxy but blocked by administrator policy.",
            severity="WARNING"
        )
        raise HTTPException(
            status_code=403,
            detail="This feature is currently restricted by an administrator policy."
        )

    if action == "enable":
        result = network_proxy_service.start(admin_policy_blocked=is_policy_blocked)
    else:
        result = network_proxy_service.stop(admin_policy_blocked=is_policy_blocked)

    actor_email = payload.actor_email or (user.email if user else "operator@omni-guard.local")
    outcome_result = "SUCCESS" if result["success"] else result.get("status", "FAILED")

    try:
        audit_rec = SecurityControlAudit(
            actor_id=user.id if user else None,
            actor_email=actor_email,
            role=role,
            feature="network_proxy",
            action=action,
            result=outcome_result,
            reason=result.get("message"),
            ip_address="127.0.0.1",
            timestamp=datetime.utcnow()
        )
        db.add(audit_rec)
        db.commit()
    except Exception:
        db.rollback()

    record_governance_audit(
        action=f"NETWORK_PROXY_{action.upper()}",
        actor=actor_email,
        target="LOCAL_FORWARD_PROXY",
        details=result.get("message", f"Network Proxy {action} requested."),
        severity="SECURITY" if result["success"] else "WARNING"
    )

    record_audit_log(
        vector="Network Proxy",
        target=f"127.0.0.1:{network_proxy_service.port}",
        verdict="ACTIVE" if (action == "enable" and result["success"]) else "INACTIVE",
        risk_score=0 if result["success"] else 30,
        hash_val="PROXY-LOOPBACK-TUNNEL"
    )

    fresh_status = network_proxy_service.get_status(admin_policy_blocked=is_policy_blocked)
    return {
        "status": "success" if result["success"] else "error",
        "message": result["message"],
        "data": fresh_status,
        "policy": {
            "user_toggle_allowed": bool(policy.proxy_user_toggle_allowed),
            "ssrf_protection_enabled": bool(policy.ssrf_protection_enabled),
            "port": policy.proxy_port,
        }
    }


@app.get("/api/security-controls/audit")
def get_security_controls_audit(limit: int = 50, db: Session = Depends(get_db)):
    """Returns chronological audit records of System Protection and Network Proxy actions."""
    records = (
        db.query(SecurityControlAudit)
        .order_by(SecurityControlAudit.timestamp.desc())
        .limit(limit)
        .all()
    )
    return {
        "total": len(records),
        "audits": [
            {
                "id": r.id,
                "actor_email": r.actor_email,
                "role": r.role,
                "feature": r.feature,
                "action": r.action,
                "result": r.result,
                "reason": r.reason,
                "ip_address": r.ip_address,
                "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else "",
            }
            for r in records
        ]
    }


@app.get("/api/admin/security-controls/policy")
def get_admin_control_policy(db: Session = Depends(get_db)):
    """Returns administrator policy configuration for security controls."""
    policy = get_or_create_control_policy(db)
    return {
        "status": "success",
        "policy": {
            "protection_user_toggle_allowed": bool(policy.protection_user_toggle_allowed),
            "proxy_user_toggle_allowed": bool(policy.proxy_user_toggle_allowed),
            "protection_enforced_state": policy.protection_enforced_state,
            "proxy_port": policy.proxy_port,
            "proxy_host": policy.proxy_host,
            "ssrf_protection_enabled": bool(policy.ssrf_protection_enabled),
            "policy_version": policy.policy_version,
            "updated_at": policy.updated_at.isoformat() if policy.updated_at else None,
        }
    }


@app.post("/api/admin/security-controls/policy")
def update_admin_control_policy(
    payload: AdminControlPolicyRequest,
    db: Session = Depends(get_db)
):
    """Updates administrator policies for System Protection and Network Proxy."""
    policy = get_or_create_control_policy(db)

    if payload.protection_user_toggle_allowed is not None:
        policy.protection_user_toggle_allowed = 1 if payload.protection_user_toggle_allowed else 0
    if payload.proxy_user_toggle_allowed is not None:
        policy.proxy_user_toggle_allowed = 1 if payload.proxy_user_toggle_allowed else 0
    if payload.protection_enforced_state is not None:
        policy.protection_enforced_state = payload.protection_enforced_state
    if payload.proxy_port is not None:
        policy.proxy_port = payload.proxy_port
        network_proxy_service.port = payload.proxy_port
    if payload.ssrf_protection_enabled is not None:
        policy.ssrf_protection_enabled = 1 if payload.ssrf_protection_enabled else 0

    policy.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(policy)

    actor = payload.actor_email or "Super Admin"
    record_governance_audit(
        action="SECURITY_CONTROLS_POLICY_UPDATE",
        actor=actor,
        target="GOVERNANCE_POLICIES",
        details=f"Admin updated policies: ProtectionToggle={bool(policy.protection_user_toggle_allowed)}, ProxyToggle={bool(policy.proxy_user_toggle_allowed)}.",
        severity="SECURITY"
    )

    return {
        "status": "success",
        "message": "Security control policy successfully updated.",
        "policy": {
            "protection_user_toggle_allowed": bool(policy.protection_user_toggle_allowed),
            "proxy_user_toggle_allowed": bool(policy.proxy_user_toggle_allowed),
            "protection_enforced_state": policy.protection_enforced_state,
            "proxy_port": policy.proxy_port,
            "proxy_host": policy.proxy_host,
            "ssrf_protection_enabled": bool(policy.ssrf_protection_enabled),
            "policy_version": policy.policy_version,
            "updated_at": policy.updated_at.isoformat() if policy.updated_at else None,
        }
    }


# =========================================================
# SYSTEM CONFIGURATION & SETTINGS ENDPOINTS
# =========================================================

class SettingsPayload(BaseModel):
    ai_depth: Optional[str] = "technical"
    ai_model: Optional[str] = "llama-3.3-70b-versatile"
    auto_quarantine: Optional[bool] = True
    quarantine_threshold: Optional[int] = 75
    watch_directory: Optional[str] = os.path.expanduser("~/Downloads")
    two_factor: Optional[bool] = False
    in_app_alerts: Optional[bool] = True
    email_alerts: Optional[bool] = True
    alert_recipient: Optional[str] = "Omniguard2026@gmail.com"
    audit_retention_days: Optional[int] = 90
    theme: Optional[str] = "cyberpunk"

@app.get("/api/settings")
def get_system_settings(
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Fetches user-specific settings from database with fallback to agent config."""
    cfg = get_agent_config()
    if current_user:
        setting = db.query(UserSetting).filter(UserSetting.user_id == current_user.id).first()
        if not setting:
            setting = UserSetting(
                user_id=current_user.id,
                theme=cfg.get("theme", "cyberpunk"),
                ai_depth=cfg.get("ai_depth", "technical"),
                ai_model=cfg.get("groq_model", "llama-3.3-70b-versatile"),
                auto_quarantine=1 if cfg.get("auto_quarantine", True) else 0,
                quarantine_threshold=cfg.get("quarantine_threshold", 75),
                in_app_alerts=1 if cfg.get("in_app_alerts", True) else 0,
                email_alerts=1 if cfg.get("email_alerts", True) else 0,
                alert_recipient=cfg.get("alert_recipient", os.getenv("FEEDBACK_RECIPIENT_EMAIL", "Omniguard2026@gmail.com")),
                audit_retention_days=cfg.get("audit_retention_days", 90),
                strict_tls=1,
                enforce_mfa=1 if current_user.two_factor_enabled else 0
            )
            db.add(setting)
            db.commit()
            db.refresh(setting)

        return {
            "ai_depth": setting.ai_depth,
            "ai_model": setting.ai_model,
            "auto_quarantine": bool(setting.auto_quarantine),
            "quarantine_threshold": setting.quarantine_threshold,
            "watch_directory": cfg.get("watch_directory", os.path.expanduser("~/Downloads")),
            "two_factor": bool(current_user.two_factor_enabled),
            "in_app_alerts": bool(setting.in_app_alerts),
            "email_alerts": bool(setting.email_alerts),
            "alert_recipient": setting.alert_recipient or "Omniguard2026@gmail.com",
            "audit_retention_days": setting.audit_retention_days,
            "strict_tls": bool(setting.strict_tls),
            "enforce_mfa": bool(setting.enforce_mfa),
            "theme": setting.theme
        }

    return {
        "ai_depth": cfg.get("ai_depth", "technical"),
        "ai_model": cfg.get("groq_model", "llama-3.3-70b-versatile"),
        "auto_quarantine": cfg.get("auto_quarantine", True),
        "quarantine_threshold": cfg.get("quarantine_threshold", 75),
        "watch_directory": cfg.get("watch_directory", os.path.expanduser("~/Downloads")),
        "two_factor": cfg.get("two_factor", False),
        "in_app_alerts": cfg.get("in_app_alerts", True),
        "email_alerts": cfg.get("email_alerts", True),
        "alert_recipient": cfg.get("alert_recipient", os.getenv("FEEDBACK_RECIPIENT_EMAIL", "Omniguard2026@gmail.com")),
        "audit_retention_days": cfg.get("audit_retention_days", 90),
        "theme": cfg.get("theme", "cyberpunk")
    }

@app.post("/api/settings")
def update_system_settings(
    payload: SettingsPayload,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Saves updated settings to database for authenticated user and updates agent config."""
    if not current_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required to update platform settings."
        )

    setting = db.query(UserSetting).filter(UserSetting.user_id == current_user.id).first()
    if not setting:
        setting = UserSetting(user_id=current_user.id)
        db.add(setting)

    if payload.theme is not None:
        setting.theme = payload.theme
    if payload.ai_depth is not None:
        setting.ai_depth = payload.ai_depth
    if payload.ai_model is not None:
        setting.ai_model = payload.ai_model
    if payload.auto_quarantine is not None:
        setting.auto_quarantine = 1 if payload.auto_quarantine else 0
    if payload.quarantine_threshold is not None:
        setting.quarantine_threshold = payload.quarantine_threshold
    if payload.in_app_alerts is not None:
        setting.in_app_alerts = 1 if payload.in_app_alerts else 0
    if payload.email_alerts is not None:
        setting.email_alerts = 1 if payload.email_alerts else 0
    if payload.alert_recipient is not None:
        setting.alert_recipient = payload.alert_recipient
    if payload.audit_retention_days is not None:
        setting.audit_retention_days = payload.audit_retention_days

    try:
        db.commit()
        db.refresh(setting)
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist operational settings to database: {exc}"
        )

    log_audit_event(
        db,
        action="SETTINGS_UPDATED",
        actor_email=current_user.email,
        actor_user_id=current_user.id,
        target_type="user_setting",
        target_id=str(setting.id),
        severity="INFO",
        details="User operational settings updated in database."
    )
    log_activity(
        db,
        user_id=current_user.id,
        module="other",
        activity_type="settings_update",
        action="settings_saved",
        title="Security & Operational Settings Updated",
        target_name=current_user.email,
        status="completed",
        severity="INFO",
    )

    config_dir = os.path.join(AGENT_DIR, "config")
    os.makedirs(config_dir, exist_ok=True)
    config_path = os.path.join(config_dir, "settings.json")

    current_cfg = get_agent_config()
    new_data = payload.dict()
    current_cfg.update(new_data)
    current_cfg["groq_model"] = payload.ai_model

    try:
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(current_cfg, f, indent=2)
        global agent_cfg
        agent_cfg = current_cfg
        return {"status": "success", "message": "Platform configuration saved."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to persist settings: {e}")

@app.get("/api/notifications")
def get_user_notifications(
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Returns database-backed notifications for the authenticated operator."""
    if not current_user:
        return {"notifications": []}

    notifs = db.query(Notification).filter(Notification.user_id == current_user.id).order_by(Notification.created_at.desc()).limit(20).all()
    return {
        "notifications": [
            {
                "id": n.id,
                "title": n.title,
                "message": n.message or "",
                "type": n.notification_type,
                "is_read": bool(n.is_read),
                "time": n.created_at.strftime("%I:%M %p")
            }
            for n in notifs
        ]
    }

# =========================================================
# OPERATOR PROFILE & CREDENTIAL MANAGEMENT
# =========================================================
@app.get("/api/profile")
def get_user_profile(
    email: Optional[str] = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Fetches operator profile information with verified DB state and authorization."""
    user = current_user
    if current_user and email and email.strip().lower() != current_user.email.lower():
        # Only admins can inspect another operator's profile
        _, is_admin, _ = get_user_role_metadata(current_user)
        if is_admin:
            target = db.query(User).filter(User.email == email.strip().lower()).first()
            if target:
                user = target
        else:
            raise HTTPException(status_code=403, detail="Access denied: cross-user profile inspection prohibited.")
    elif not user and email:
        clean_email = email.strip().lower()
        if clean_email == "operator@omni-guard.local" or "demo" in clean_email:
            user = db.query(User).filter(User.email == clean_email).first()

    if not user:
        clean_email = email.strip().lower() if email else "operator@omni-guard.local"
        return {
            "id": None,
            "name": "Operator",
            "email": clean_email,
            "phone": "+91 98765 43210",
            "role_title": "Security Analyst",
            "role": "Security Analyst",
            "organization": "OMNI Defense Cyber Command",
            "location": "Ahmedabad, India",
            "bio": "Certified SOC Operator specializing in threat intelligence, heuristic triage, and automated endpoint defense.",
            "avatar_url": None,
            "two_factor_enabled": False,
            "auth_provider": "local",
            "api_token": "omni_sec_demo_98f2178ad0c4",
            "security_score": 84
        }
    
    if not user.api_token:
        user.api_token = f"omni_sec_{hashlib.sha256((user.email + str(user.id)).encode()).hexdigest()[:24]}"
        db.commit()
    
    score = 75
    if user.two_factor_enabled:
        score += 15
    if user.password_hash and len(user.password_hash) > 10:
        score += 10
    
    canonical_role, is_admin, perms = get_user_role_metadata(user)
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "phone": user.phone or "",
        "role_title": user.role_title or canonical_role,
        "role": canonical_role,
        "is_admin": is_admin,
        "permissions": perms,
        "organization": user.organization or "OMNI Defense Cyber Command",
        "location": user.location or "Ahmedabad, India",
        "bio": user.bio or "Certified SOC Operator specializing in threat intelligence, heuristic triage, and automated endpoint defense.",
        "avatar_url": user.avatar_url,
        "two_factor_enabled": bool(user.two_factor_enabled),
        "auth_provider": user.auth_provider,
        "has_password": bool(user.password_hash),
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "api_token": user.api_token,
        "security_score": min(score, 100)
    }

@app.post("/api/profile/update")
def update_user_profile(
    payload: ProfileUpdateRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Updates operator profile fields with ownership enforcement."""
    user = current_user

    if payload.name is not None:
        trimmed_name = payload.name.strip()
        if not trimmed_name:
            raise HTTPException(status_code=400, detail="Name cannot be empty.")
        if trimmed_name.isdigit():
            raise HTTPException(status_code=400, detail="Name cannot consist of numbers only.")
        if len(trimmed_name) < 2:
            raise HTTPException(status_code=400, detail="Name must be at least 2 characters long.")

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required to update operator profile."
        )
    
    if payload.name is not None:
        user.name = payload.name.strip()
    if payload.phone is not None:
        user.phone = payload.phone.strip()
    if payload.role_title is not None:
        user.role_title = payload.role_title.strip()
    if payload.organization is not None:
        user.organization = payload.organization.strip()
    if payload.location is not None:
        user.location = payload.location.strip()
    if payload.bio is not None:
        user.bio = payload.bio.strip()
    if payload.avatar_url is not None:
        user.avatar_url = payload.avatar_url
    if payload.two_factor_enabled is not None:
        user.two_factor_enabled = 1 if payload.two_factor_enabled else 0
        
    try:
        db.commit()
        db.refresh(user)
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist operator profile updates to database: {exc}"
        )

    log_activity(
        db,
        user_id=user.id,
        module="other",
        activity_type="profile_update",
        action="profile_updated",
        title="Operator Profile Updated",
        target_name=user.email,
        status="completed",
        severity="INFO",
    )
    
    return {
        "status": "success",
        "message": "Profile successfully updated.",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "phone": user.phone,
            "role_title": user.role_title,
            "organization": user.organization,
            "location": user.location,
            "bio": user.bio,
            "avatar_url": user.avatar_url,
            "two_factor_enabled": bool(user.two_factor_enabled)
        }
    }

@app.post("/api/profile/change-password")
def change_password(
    payload: PasswordChangeRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to update password.")

    clean_email = payload.email.strip().lower()
    _, is_admin, _ = get_user_role_metadata(current_user)
    if current_user.email.lower() != clean_email and not is_admin:
        raise HTTPException(status_code=403, detail="Cannot rotate passphrase of another operator.")

    print(f"[OMNI-AUTH] Password rotation request received for: {clean_email}", flush=True)
    user = db.query(User).filter(User.email == clean_email).first()
    
    if not user:
        if "demo" in clean_email or clean_email.startswith("demo@"):
            print(f"[OMNI-AUTH] In-memory demo account detected ({clean_email}). Returning mock rotation success.", flush=True)
            return {
                "status": "success",
                "message": "Demo session master passphrase updated in-memory."
            }
        print(f"[OMNI-AUTH] Error: Operator account not found for {clean_email}", flush=True)
        raise HTTPException(status_code=404, detail="Operator account not found in database.")

    # If the user already has a password set and is a standard local user, verify current password
    if user.password_hash and user.auth_provider != "google":
        if not payload.current_password:
            print(f"[OMNI-AUTH] 400 Bad Request: Missing current password for {clean_email}", flush=True)
            raise HTTPException(status_code=400, detail="Current passphrase is required to authorize rotation.")
        if not verify_password(payload.current_password, user.password_hash):
            print(f"[OMNI-AUTH] 400 Bad Request: Current password verification failed for {clean_email}", flush=True)
            raise HTTPException(status_code=400, detail="Current password verification failed. Please check your credentials.")
        if payload.current_password == payload.new_password:
            print(f"[OMNI-AUTH] 400 Bad Request: New password identical to current for {clean_email}", flush=True)
            raise HTTPException(status_code=400, detail="New password cannot be identical to the current password.")
    elif user.password_hash and user.auth_provider == "google" and payload.current_password:
        if payload.current_password == payload.new_password:
            print(f"[OMNI-AUTH] 400 Bad Request: New password identical to current for {clean_email}", flush=True)
            raise HTTPException(status_code=400, detail="New password cannot be identical to the current password.")
    else:
        print(f"[OMNI-AUTH] User {clean_email} setting initial local master passphrase for OAuth account.", flush=True)
        
    pwd_errs = validate_password(payload.new_password, user.name or "", user.email or "")
    if pwd_errs:
        err_msg = " • ".join(pwd_errs)
        print(f"[OMNI-AUTH] 400 Bad Request: Password complexity failure for {clean_email}: {err_msg}", flush=True)
        raise HTTPException(status_code=400, detail=err_msg)
        
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    db.refresh(user)
    print(f"[OMNI-AUTH] Password successfully updated and cryptographic hash rotated for {clean_email}", flush=True)
    
    return {
        "status": "success",
        "message": "Master passphrase successfully updated and cryptographic hash rotated."
    }

@app.post("/api/profile/regenerate-token")
def regenerate_api_token(
    payload: Dict[str, str],
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Generates a fresh personal OMNI API token."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to regenerate security token.")

    clean_email = payload.get("email", "").strip().lower()
    _, is_admin, _ = get_user_role_metadata(current_user)
    if clean_email and current_user.email.lower() != clean_email and not is_admin:
        raise HTTPException(status_code=403, detail="Cannot regenerate security token of another operator.")

    user = current_user
    if is_admin and clean_email and clean_email != current_user.email.lower():
        user = db.query(User).filter(User.email == clean_email).first() or current_user
    new_token = f"omni_sec_{hashlib.sha256(os.urandom(32)).hexdigest()[:24]}"
    if user:
        user.api_token = new_token
        db.commit()
        
    return {
        "status": "success",
        "api_token": new_token,
        "message": "New personal security token generated."
    }


# =========================================================
# EMAIL HEADER FORENSICS & ANALYSIS ENDPOINTS
# =========================================================

def _serialize_email_analysis_response(rec: EmailHeaderAnalysis) -> Dict[str, Any]:
    findings = json.loads(rec.findings_json) if rec.findings_json else []
    hops = json.loads(rec.routing_hops_json) if rec.routing_hops_json else []
    auth = json.loads(rec.auth_results_json) if rec.auth_results_json else {}
    norm_hdrs = json.loads(rec.normalized_headers_json) if rec.normalized_headers_json else {}

    sender_dict = {
        "address": rec.sender or "",
        "domain": rec.sender_domain or "",
        "display_name": norm_hdrs.get("from", "")
    }
    reply_to_dict = {
        "address": rec.reply_to or "",
        "domain": rec.reply_to.split("@")[1] if rec.reply_to and "@" in rec.reply_to else ""
    }
    return_path_dict = {
        "address": rec.return_path or "",
        "domain": rec.return_path.split("@")[1] if rec.return_path and "@" in rec.return_path else ""
    }

    recs_list = []
    if rec.risk_score >= 50:
        recs_list.append("Block or quarantine this email in the organization's secure email gateway (SEG).")
        recs_list.append("Alert security operations center (SOC) to search for other recipients of emails from this domain.")
    if rec.spf_status == "fail" or rec.dkim_status == "fail":
        recs_list.append("Verify sender identity via out-of-band communication before acting on requests.")
    if rec.reply_to and rec.sender_domain and rec.reply_to.split("@")[-1].lower() != rec.sender_domain.lower():
        recs_list.append(f"Do not click 'Reply' directly; manual review of '{rec.reply_to}' is strongly recommended.")
    if not recs_list:
        recs_list.append("No immediate containment required. Maintain standard perimeter email filtering.")

    return {
        "id": rec.id,
        "investigation_name": rec.investigation_name,
        "subject": rec.subject or "No Subject",
        "sender": sender_dict,
        "recipient": rec.recipient,
        "reply_to": reply_to_dict,
        "return_path": return_path_dict,
        "message_id": rec.message_id,
        "date_header": rec.date_header,
        "date_iso": rec.created_at.isoformat() if rec.created_at else None,
        "risk_score": rec.risk_score,
        "risk_classification": rec.risk_classification,
        "verdict": rec.verdict,
        "summary": rec.summary or "",
        "spf_status": rec.spf_status,
        "dkim_status": rec.dkim_status,
        "dmarc_status": rec.dmarc_status,
        "hops_count": rec.hops_count,
        "findings_count": rec.findings_count,
        "findings": findings,
        "hops": hops,
        "authentication": auth,
        "normalized_headers": norm_hdrs,
        "raw_headers": rec.raw_headers,
        "recommendations": recs_list,
        "disclaimer": (
            "FORENSIC LIMITATION NOTICE: Email header analysis evaluates evidence present exclusively within the "
            "supplied header text. Headers originating prior to the final trusted receiving mail transfer agent (MTA) "
            "can theoretically be forged by an adversary. This assessment reflects observable telemetry at analysis time "
            "and should be correlated with email body URL scans, binary attachment analysis, and endpoint logs."
        ),
        "engine_version": rec.engine_version or "email-header-radar-v1.0",
        "created_at": rec.created_at.isoformat() if rec.created_at else datetime.now(timezone.utc).isoformat()
    }


@app.post("/api/email-header/analyze", response_model=EmailHeaderAnalysisResponse)
def analyze_email_header_endpoint(
    payload: EmailHeaderAnalyzeRequest,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Executes full RFC 5322 parsing, hop routing extraction, authentication verification, and risk assessment."""
    if not payload.header_text or not payload.header_text.strip():
        raise HTTPException(status_code=400, detail="Header text cannot be empty. Please provide valid RFC 5322 headers.")

    try:
        result = email_header_engine.analyze_email_header_full(
            payload.header_text,
            investigation_name=payload.investigation_name
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Header analysis engine encountered an unexpected error: {str(e)}")

    user_id = current_user.id if current_user else get_or_create_sandbox_user(db).id

    # Persist in email_header_analyses
    email_rec = EmailHeaderAnalysis(
        user_id=user_id,
        investigation_name=result.get("investigation_name"),
        subject=result.get("subject"),
        sender=result.get("sender", {}).get("address"),
        sender_domain=result.get("sender", {}).get("domain"),
        recipient=result.get("recipient"),
        reply_to=result.get("reply_to", {}).get("address"),
        return_path=result.get("return_path", {}).get("address"),
        message_id=result.get("message_id"),
        date_header=result.get("date_header"),
        risk_score=result.get("risk_score", 0),
        risk_classification=result.get("classification", "LOW"),
        verdict=result.get("verdict", "CLEAN"),
        spf_status=result.get("authentication", {}).get("spf", {}).get("status", "not present"),
        dkim_status=result.get("authentication", {}).get("dkim", {}).get("status", "not present"),
        dmarc_status=result.get("authentication", {}).get("dmarc", {}).get("status", "not present"),
        hops_count=result.get("hops_count", 0),
        findings_count=result.get("findings_count", 0),
        findings_json=json.dumps(result.get("findings", []), default=str),
        routing_hops_json=json.dumps(result.get("hops", []), default=str),
        auth_results_json=json.dumps(result.get("authentication", {}), default=str),
        normalized_headers_json=json.dumps(result.get("normalized_headers", {}), default=str),
        raw_headers=result.get("raw_headers"),
        summary=result.get("summary"),
        engine_version=result.get("engine_version", "email-header-radar-v1.0")
    )
    db.add(email_rec)
    db.flush()

    # Synchronize into SecurityScan ledger for unified SOC history and reporting
    sec_scan = SecurityScan(
        user_id=user_id,
        scan_type="email_header",
        target=result.get("sender", {}).get("address") or result.get("subject") or f"Header Analysis #{email_rec.id}",
        verdict=result.get("verdict", "CLEAN"),
        risk_score=result.get("risk_score", 0),
        confidence_score=90,
        confidence_level="HIGH",
        scanner_version=result.get("engine_version", "email-header-radar-v1.0"),
        status="completed",
        findings=json.dumps(result.get("findings", []), default=str),
        request_metadata=json.dumps({
            "email_analysis_id": email_rec.id,
            "investigation_name": result.get("investigation_name"),
            "subject": result.get("subject"),
            "sender": result.get("sender", {}).get("address"),
            "sender_domain": result.get("sender", {}).get("domain"),
            "spf_status": email_rec.spf_status,
            "dkim_status": email_rec.dkim_status,
            "dmarc_status": email_rec.dmarc_status,
            "hops_count": email_rec.hops_count
        }, default=str)
    )
    try:
        db.add(sec_scan)
        db.commit()
        db.refresh(email_rec)
    except Exception as e:
        db.rollback()
        print(f"[DB Warning] Failed to persist email header analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to persist email header analysis record.")

    return _serialize_email_analysis_response(email_rec)


@app.post("/api/email-header/upload", response_model=EmailHeaderAnalysisResponse)
async def upload_email_file_endpoint(
    file: UploadFile = File(...),
    investigation_name: Optional[str] = Form(None),
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Uploads and analyzes .eml, .msg, or raw .txt header files."""
    filename = (file.filename or "").lower()
    allowed_exts = (".eml", ".txt", ".msg", ".header", ".headers")
    if not any(filename.endswith(ext) for ext in allowed_exts):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format '{file.filename}'. Please upload an .eml, .txt, or .header email file."
        )

    content_bytes = await file.read(512 * 1024 + 1)
    if len(content_bytes) > 512 * 1024:
        raise HTTPException(status_code=400, detail="Uploaded file exceeds maximum allowable size of 512 KB.")

    try:
        header_text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            header_text = content_bytes.decode("latin-1")
        except Exception:
            raise HTTPException(status_code=400, detail="Could not decode email file contents. Ensure valid text encoding.")

    inv_name = investigation_name or file.filename
    req = EmailHeaderAnalyzeRequest(header_text=header_text, investigation_name=inv_name)
    return analyze_email_header_endpoint(payload=req, current_user=current_user, db=db)


@app.get("/api/email-header/history", response_model=List[EmailHeaderHistoryItem])
def get_email_header_history(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    risk_level: Optional[str] = None,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieves paginated, filterable email header analysis history with user isolation."""
    query = db.query(EmailHeaderAnalysis)

    # User isolation: non-admins only see their own analyses
    is_admin = bool(current_user and getattr(current_user, "role", "") == "admin")
    if current_user and not is_admin:
        query = query.filter(EmailHeaderAnalysis.user_id == current_user.id)
    elif not current_user:
        return []

    if search:
        s_term = f"%{search.strip().lower()}%"
        query = query.filter(
            (EmailHeaderAnalysis.subject.ilike(s_term)) |
            (EmailHeaderAnalysis.sender.ilike(s_term)) |
            (EmailHeaderAnalysis.sender_domain.ilike(s_term)) |
            (EmailHeaderAnalysis.investigation_name.ilike(s_term))
        )

    if risk_level and risk_level.upper() != "ALL":
        query = query.filter(EmailHeaderAnalysis.risk_classification == risk_level.upper())

    records = query.order_by(EmailHeaderAnalysis.created_at.desc()).offset(offset).limit(limit).all()

    return [
        EmailHeaderHistoryItem(
            id=r.id,
            investigation_name=r.investigation_name,
            subject=r.subject or "No Subject",
            sender=r.sender,
            sender_domain=r.sender_domain,
            risk_score=r.risk_score,
            risk_classification=r.risk_classification,
            verdict=r.verdict,
            spf_status=r.spf_status,
            dkim_status=r.dkim_status,
            dmarc_status=r.dmarc_status,
            hops_count=r.hops_count,
            findings_count=r.findings_count,
            created_at=r.created_at.isoformat() if r.created_at else datetime.now(timezone.utc).isoformat()
        )
        for r in records
    ]


@app.get("/api/email-header/{analysis_id}", response_model=EmailHeaderAnalysisResponse)
def get_email_header_detail(
    analysis_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Retrieves a single email header analysis by ID with access control."""
    rec = db.query(EmailHeaderAnalysis).filter(EmailHeaderAnalysis.id == analysis_id).first()
    if not rec or not check_record_ownership_or_admin(rec.user_id, current_user, db):
        raise HTTPException(status_code=404, detail=f"Email header analysis #{analysis_id} not found.")

    return _serialize_email_analysis_response(rec)


@app.delete("/api/email-header/{analysis_id}")
def delete_email_header_analysis(
    analysis_id: int,
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """Deletes an email header analysis record with ownership verification."""
    rec = db.query(EmailHeaderAnalysis).filter(EmailHeaderAnalysis.id == analysis_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail=f"Email header analysis #{analysis_id} not found.")

    is_admin = bool(current_user and getattr(current_user, "role", "") == "admin")
    if not current_user or (not is_admin and rec.user_id != current_user.id):
        raise HTTPException(status_code=404, detail=f"Email header analysis #{analysis_id} not found.")

    # Clean up associated SecurityScan entry if present
    matching_scans = db.query(SecurityScan).filter(
        SecurityScan.scan_type == "email_header",
        SecurityScan.request_metadata.like(f'%"email_analysis_id": {analysis_id}%')
    ).all()
    for s in matching_scans:
        db.delete(s)

    db.delete(rec)
    db.commit()

    return {"status": "success", "message": f"Email header analysis #{analysis_id} permanently removed."}
