"""
OMNI-GUARD Centralized Activity History Service
Provides user-isolated, persistent activity recording and filtered querying
across Endpoint, Downloads, Web Protection, File Protection, Voice Protection,
and Account/System operations.
"""

import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from database import SessionLocal
from models import ActivityHistory

logger = logging.getLogger("omni_guard.activity")

SENSITIVE_META_KEYS = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "api_key",
    "authorization",
    "raw_audio",
    "audio_bytes",
}

VALID_MODULES = {
    "endpoint",
    "downloads",
    "web_protection",
    "file_protection",
    "voice_protection",
    "other",
}

MODULE_DISPLAY_MAP = {
    "endpoint": "Endpoint",
    "downloads": "Downloads",
    "web_protection": "Web Protection",
    "file_protection": "File Protection",
    "voice_protection": "Voice Protection",
    "other": "Other Activities",
}


def _sanitize_metadata(metadata: Optional[Dict[str, Any]]) -> Optional[str]:
    if not metadata:
        return None
    cleaned: Dict[str, Any] = {}
    for k, v in metadata.items():
        key_lower = str(k).lower()
        if any(s in key_lower for s in SENSITIVE_META_KEYS):
            cleaned[str(k)] = "[REDACTED]"
        else:
            cleaned[str(k)] = v
    try:
        return json.dumps(cleaned, default=str)
    except Exception:
        return None


def _normalize_module(module: str) -> str:
    m = (module or "other").strip().lower()
    aliases = {
        "web": "web_protection",
        "url": "web_protection",
        "file": "file_protection",
        "malware": "file_protection",
        "voice": "voice_protection",
        "vishing": "voice_protection",
        "download": "downloads",
        "downloads": "downloads",
        "endpoint": "endpoint",
        "agent": "endpoint",
        "quarantine": "endpoint",
    }
    normalized = aliases.get(m, m)
    return normalized if normalized in VALID_MODULES else "other"


def _normalize_severity(severity: Optional[str], risk_score: Optional[int] = None) -> str:
    if severity:
        sev = severity.strip().upper()
        if sev in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            return sev
    if risk_score is not None:
        if risk_score >= 80:
            return "CRITICAL"
        if risk_score >= 60:
            return "HIGH"
        if risk_score >= 30:
            return "MEDIUM"
        if risk_score >= 10:
            return "LOW"
    return "INFO"


def log_activity(
    db: Optional[Session] = None,
    *,
    user_id: Optional[int],
    module: str,
    activity_type: str,
    action: str,
    title: Optional[str] = None,
    description: Optional[str] = None,
    target_name: Optional[str] = None,
    target_identifier: Optional[str] = None,
    status: str = "completed",
    severity: Optional[str] = None,
    risk_score: Optional[int] = None,
    scan_id: Optional[int] = None,
    correlation_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Optional[ActivityHistory]:
    """
    Records a user-scoped activity entry into activity_history.
    Never raises an exception to the caller so primary security operations
    are never disrupted by logging failures.
    """
    if not user_id:
        return None

    own_session = db is None
    session = db
    try:
        if session is None:
            session = SessionLocal()
        norm_module = _normalize_module(module)
        norm_severity = _normalize_severity(severity, risk_score)
        now_utc = datetime.utcnow()
        entry = ActivityHistory(
            user_id=user_id,
            activity_type=str(activity_type)[:80],
            module=norm_module,
            action=str(action)[:100],
            title=(title or f"{MODULE_DISPLAY_MAP.get(norm_module, 'Activity')}: {action}")[:255],
            description=description,
            target_name=str(target_name)[:255] if target_name else None,
            target_identifier=str(target_identifier)[:255] if target_identifier else None,
            status=str(status or "completed").lower()[:50],
            severity=norm_severity,
            risk_score=int(risk_score) if risk_score is not None else None,
            scan_id=scan_id,
            correlation_id=(correlation_id or uuid.uuid4().hex)[:64],
            metadata_json=_sanitize_metadata(metadata),
            created_at=now_utc,
            updated_at=now_utc,
        )
        session.add(entry)
        if own_session:
            session.commit()
            session.refresh(entry)
        else:
            session.flush()
            session.commit()
        return entry
    except Exception as exc:
        logger.error("[ActivityHistory] Failed to record activity (%s/%s): %s", module, action, exc)
        if session is not None:
            try:
                session.rollback()
            except Exception:
                pass
        return None
    finally:
        if own_session and session is not None:
            session.close()


def start_activity(
    *,
    user_id: Optional[int],
    module: str,
    activity_type: str,
    action: str = "scan_started",
    title: Optional[str] = None,
    description: Optional[str] = None,
    target_name: Optional[str] = None,
    target_identifier: Optional[str] = None,
    correlation_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[int], str]:
    """Starts an operation lifecycle record in an independent transaction."""
    corr = (correlation_id or uuid.uuid4().hex)[:64]
    entry = log_activity(
        None,
        user_id=user_id,
        module=module,
        activity_type=activity_type,
        action=action,
        title=title,
        description=description,
        target_name=target_name,
        target_identifier=target_identifier,
        status="started",
        severity="INFO",
        correlation_id=corr,
        metadata=metadata,
    )
    return (entry.id if entry else None), corr


def complete_activity(
    activity_id: Optional[int],
    *,
    action: str = "scan_completed",
    title: Optional[str] = None,
    description: Optional[str] = None,
    target_name: Optional[str] = None,
    target_identifier: Optional[str] = None,
    status: str = "completed",
    severity: Optional[str] = None,
    risk_score: Optional[int] = None,
    scan_id: Optional[int] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Optional[ActivityHistory]:
    """Updates an existing STARTED activity record with final completion outcome."""
    if not activity_id:
        return None
    session = None
    try:
        session = SessionLocal()
        entry = session.query(ActivityHistory).filter(ActivityHistory.id == activity_id).first()
        if not entry:
            return None
        entry.action = str(action)[:100]
        if title:
            entry.title = str(title)[:255]
        if description is not None:
            entry.description = description
        if target_name is not None:
            entry.target_name = str(target_name)[:255]
        if target_identifier is not None:
            entry.target_identifier = str(target_identifier)[:255]
        entry.status = str(status or "completed").lower()[:50]
        entry.severity = _normalize_severity(severity, risk_score)
        if risk_score is not None:
            entry.risk_score = int(risk_score)
        if scan_id is not None:
            entry.scan_id = scan_id
        if metadata is not None:
            entry.metadata_json = _sanitize_metadata(metadata)
        entry.updated_at = datetime.utcnow()
        session.commit()
        session.refresh(entry)
        return entry
    except Exception as exc:
        logger.error("[ActivityHistory] Failed to complete activity #%s: %s", activity_id, exc)
        if session is not None:
            try:
                session.rollback()
            except Exception:
                pass
        return None
    finally:
        if session is not None:
            session.close()


def fail_activity(
    activity_id: Optional[int],
    *,
    error_message: str,
    action: str = "scan_failed",
    status: str = "failed",
    severity: str = "MEDIUM",
    metadata: Optional[Dict[str, Any]] = None,
) -> Optional[ActivityHistory]:
    """Marks an existing STARTED activity record as failed or blocked."""
    return complete_activity(
        activity_id,
        action=action,
        description=error_message,
        status=status,
        severity=severity,
        metadata=metadata,
    )


def serialize_activity(row: ActivityHistory) -> Dict[str, Any]:
    meta = {}
    if row.metadata_json:
        try:
            meta = json.loads(row.metadata_json)
        except Exception:
            meta = {}

    created_utc = row.created_at
    if created_utc.tzinfo is None:
        iso_ts = created_utc.isoformat() + "Z"
    else:
        iso_ts = created_utc.astimezone(timezone.utc).isoformat()

    return {
        "id": f"ACT-{row.id}",
        "activity_id": row.id,
        "scan_id": row.scan_id,
        "correlation_id": row.correlation_id,
        "module": row.module,
        "module_label": MODULE_DISPLAY_MAP.get(row.module, "Other Activities"),
        "vector": MODULE_DISPLAY_MAP.get(row.module, "Other Activities"),
        "activity_type": row.activity_type,
        "action": row.action,
        "title": row.title,
        "description": row.description or "",
        "target": row.target_name or row.title,
        "target_name": row.target_name or "",
        "target_identifier": row.target_identifier or "",
        "hash": row.target_identifier or "",
        "status": row.status,
        "severity": row.severity,
        "verdict": meta.get("verdict") or f"{row.action.replace('_', ' ').title()} ({row.status.upper()})",
        "risk_score": row.risk_score if row.risk_score is not None else 0,
        "riskScore": row.risk_score if row.risk_score is not None else 0,
        "metadata": meta,
        "iso_timestamp": iso_ts,
        "updated_at": (row.updated_at.isoformat() + "Z") if row.updated_at else iso_ts,
        "timestamp": created_utc.strftime("%d %b %Y, %I:%M:%S %p UTC"),
        "date": created_utc.strftime("%Y-%m-%d"),
        "day": created_utc.strftime("%a"),
    }


def query_user_history(
    db: Session,
    *,
    user_id: int,
    module: Optional[str] = None,
    activity_type: Optional[str] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    timeframe: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort: str = "newest",
    page: int = 1,
    limit: int = 25,
) -> Dict[str, Any]:
    """Queries strictly user-isolated activity_history records with safe filtering & pagination."""
    query = db.query(ActivityHistory).filter(ActivityHistory.user_id == user_id)

    if module and module.lower() not in ("all", "all_activities"):
        norm_mod = _normalize_module(module)
        query = query.filter(ActivityHistory.module == norm_mod)

    if activity_type and activity_type.lower() != "all":
        query = query.filter(ActivityHistory.activity_type == activity_type.strip().lower()[:80])

    if status and status.lower() != "all":
        query = query.filter(ActivityHistory.status == status.strip().lower()[:50])

    if severity and severity.lower() != "all":
        query = query.filter(ActivityHistory.severity == severity.strip().upper()[:30])

    now = datetime.utcnow()
    if timeframe == "today":
        start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        query = query.filter(ActivityHistory.created_at >= start_of_day)
    elif timeframe == "week":
        query = query.filter(ActivityHistory.created_at >= now - timedelta(days=7))
    elif timeframe == "month":
        query = query.filter(ActivityHistory.created_at >= now - timedelta(days=30))

    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from.replace("Z", "+00:00")).replace(tzinfo=None)
            query = query.filter(ActivityHistory.created_at >= dt_from)
        except ValueError:
            pass

    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to.replace("Z", "+00:00")).replace(tzinfo=None)
            if len(date_to) == 10:
                dt_to = dt_to.replace(hour=23, minute=59, second=59, microsecond=999999)
            query = query.filter(ActivityHistory.created_at <= dt_to)
        except ValueError:
            pass

    if search and search.strip():
        q_like = f"%{search.strip()[:120]}%"
        query = query.filter(
            or_(
                ActivityHistory.title.ilike(q_like),
                ActivityHistory.description.ilike(q_like),
                ActivityHistory.target_name.ilike(q_like),
                ActivityHistory.target_identifier.ilike(q_like),
                ActivityHistory.action.ilike(q_like),
            )
        )

    total = query.count()
    page = max(page, 1)
    limit = min(max(limit, 1), 100)
    offset = (page - 1) * limit

    if sort == "oldest":
        query = query.order_by(ActivityHistory.created_at.asc(), ActivityHistory.id.asc())
    else:
        query = query.order_by(ActivityHistory.created_at.desc(), ActivityHistory.id.desc())

    rows = query.offset(offset).limit(limit).all()
    total_pages = (total + limit - 1) // limit if total > 0 else 1

    return {
        "logs": [serialize_activity(r) for r in rows],
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages,
        "has_more": page < total_pages,
    }


def get_user_activity_detail(db: Session, *, activity_id: int, user_id: int) -> Optional[Dict[str, Any]]:
    row = (
        db.query(ActivityHistory)
        .filter(ActivityHistory.id == activity_id, ActivityHistory.user_id == user_id)
        .first()
    )
    if not row:
        return None
    return serialize_activity(row)


def get_user_history_stats(db: Session, *, user_id: int) -> Dict[str, Any]:
    """Returns strictly user-isolated aggregate counts by module, status, and severity."""
    base = db.query(ActivityHistory).filter(ActivityHistory.user_id == user_id)
    total = base.count()
    by_module = dict(
        db.query(ActivityHistory.module, func.count(ActivityHistory.id))
        .filter(ActivityHistory.user_id == user_id)
        .group_by(ActivityHistory.module)
        .all()
    )
    by_status = dict(
        db.query(ActivityHistory.status, func.count(ActivityHistory.id))
        .filter(ActivityHistory.user_id == user_id)
        .group_by(ActivityHistory.status)
        .all()
    )
    by_severity = dict(
        db.query(ActivityHistory.severity, func.count(ActivityHistory.id))
        .filter(ActivityHistory.user_id == user_id)
        .group_by(ActivityHistory.severity)
        .all()
    )
    return {
        "total": total,
        "by_module": by_module,
        "by_status": by_status,
        "by_severity": by_severity,
    }
