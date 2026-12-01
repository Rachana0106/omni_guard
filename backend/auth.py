import os
from typing import Optional, Dict, Any, List
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from database import get_db
from models import User, AuditLog, RevokedToken
from security import decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)

# Single source of truth for user online presence timeout (2 minutes)
ONLINE_PRESENCE_TIMEOUT_SECONDS = 120

ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "Admin": [
        "engine_control",
        "user_management",
        "policy_override",
        "emergency_lockdown",
        "audit_export",
        "feedback_management",
        "read_telemetry",
        "execute_scans",
    ],
    "User": [
        "read_telemetry",
        "execute_scans",
        "inspect_quarantine",
    ],
}

# Single consolidated Admin account
_DEFAULT_ADMIN_EMAILS = "admin@omni-guard.local"
AUTHORIZED_ADMIN_EMAILS = {
    e.strip().lower()
    for e in os.getenv("OMNI_AUTHORIZED_ADMIN_EMAILS", _DEFAULT_ADMIN_EMAILS).split(",")
    if e.strip()
}
# Backward-compatible aliases
AUTHORIZED_SUPER_ADMIN_EMAILS = AUTHORIZED_ADMIN_EMAILS
AUTHORIZED_SUPER_ADMIN_IDS = set()


def is_authorized_admin(user: User) -> bool:
    """Verifies that a user strictly matches the active authorized Admin account."""
    if not user:
        return False
    email_clean = (user.email or "").strip().lower()
    role_raw = (user.role or "").strip().lower()
    account_status = (user.account_status or "active").strip().lower()

    if account_status != "active":
        return False

    if role_raw in ("admin", "super admin") and email_clean in AUTHORIZED_ADMIN_EMAILS:
        return True

    return False


is_authorized_super_admin = is_authorized_admin


def get_user_role_metadata(user: User) -> tuple:
    """Returns (canonical_role, is_admin, permissions_list) for a user under the unified Admin/User model."""
    is_admin = is_authorized_admin(user)
    canonical_role = "Admin" if is_admin else "User"
    perms = ROLE_PERMISSIONS[canonical_role]
    return canonical_role, is_admin, perms


def extract_token_from_request(request: Request, bearer_token: Optional[str] = None) -> Optional[str]:
    """Extracts bearer token from header, authorization header, or query param."""
    if bearer_token:
        return bearer_token

    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header[7:].strip()

    x_token = request.headers.get("X-Auth-Token")
    if x_token:
        return x_token.strip()

    query_token = request.query_params.get("token")
    if query_token:
        return query_token.strip()

    if request.url.path.startswith("/api/admin"):
        admin_cookie = request.cookies.get("omni_admin_session")
        if admin_cookie:
            return admin_cookie.strip()

    return None


def get_current_user(
    request: Request,
    bearer_token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> User:
    token = extract_token_from_request(request, bearer_token)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token is missing. Please log in to continue.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token is expired or invalid. Please re-authenticate.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token identity claim.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    jti = payload.get("jti")
    iat = payload.get("iat")
    if jti:
        revoked = db.query(RevokedToken).filter(RevokedToken.jti == jti).first()
        if revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please sign in again.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    cutoff = db.query(RevokedToken).filter(RevokedToken.jti == f"user_cutoff:{user_id}").first()
    if cutoff and iat is not None and float(iat) < float(cutoff.revoked_at):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session invalidated due to password change. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == int(user_id)).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user account no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if (user.account_status or "").lower() in ("suspended", "blocked"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your operator account has been blocked/suspended by an administrator.",
        )
    if (user.account_status or "").lower() == "deactivated":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your operator account has been deactivated.",
        )

    # Update lightweight online presence timestamp (throttled to 30s)
    try:
        from datetime import datetime
        now_dt = datetime.utcnow()
        if not user.last_seen_at or (now_dt - user.last_seen_at).total_seconds() >= 30:
            user.last_seen_at = now_dt
            db.commit()
    except Exception:
        db.rollback()

    return user


def get_optional_current_user(
    request: Request,
    bearer_token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> Optional[User]:
    token = extract_token_from_request(request, bearer_token)
    if not token:
        return None

    payload = decode_access_token(token)
    if not payload:
        return None

    user_id = payload.get("sub")
    if not user_id:
        return None

    try:
        jti = payload.get("jti")
        iat = payload.get("iat")
        if jti and db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
            return None
        cutoff = db.query(RevokedToken).filter(RevokedToken.jti == f"user_cutoff:{user_id}").first()
        if cutoff and iat is not None and float(iat) < float(cutoff.revoked_at):
            return None
        user = db.query(User).filter(User.id == int(user_id)).first()
        if user and (user.account_status or "").lower() == "active":
            return user
    except Exception:
        pass
    return None


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    _, is_admin, _ = get_user_role_metadata(current_user)
    if not is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative clearance level 5 required to access this resource.",
        )
    return current_user


def log_audit_event(
    db: Session,
    action: str,
    actor_email: str,
    actor_user_id: Optional[int] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    severity: str = "INFO",
    details: Optional[str] = None,
    ip_address: str = "127.0.0.1",
    user_agent: Optional[str] = None
) -> AuditLog:
    """Inserts a verified security audit event into the database audit_logs table."""
    try:
        log_entry = AuditLog(
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            severity=severity,
            details=details,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        return log_entry
    except Exception as e:
        print(f"[AUDIT LOG WARNING] Failed to record audit log: {e}")
        db.rollback()
        return None
