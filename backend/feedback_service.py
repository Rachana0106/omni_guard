"""
OMNI-GUARD Persistent User Feedback Service (Database-Backed)
Stores user feedback in PostgreSQL/SQLite (`user_feedback` table) with automatic
one-time import of any legacy `backend/data/user_feedback.json` records.
Enforces per-user isolation for user queries and Admin-only access for triage.
"""

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from database import SessionLocal
from models import UserFeedback

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
FEEDBACK_FILE = os.path.join(DATA_DIR, "user_feedback.json")
_MIGRATION_LOCK = threading.Lock()
_LEGACY_IMPORTED = False

VALID_CATEGORIES = {
    "General Feedback",
    "Bug Report",
    "Feature Request",
    "UI/UX Suggestion",
    "AI Chatbot Feedback",
    "Security Issue",
    # Legacy categories accepted for compatibility
    "Feature Suggestion",
    "Threat Detection Issue",
    "Bug / Performance Anomaly",
    "General UX Feedback",
}

VALID_STATUSES = {"Pending", "Reviewed", "Resolved"}


def _parse_dt(val: Optional[str]) -> datetime:
    if not val:
        return datetime.utcnow()
    try:
        cleaned = val.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt.replace(tzinfo=None)
    except Exception:
        return datetime.utcnow()


def _serialize(row: UserFeedback) -> Dict[str, Any]:
    return {
        "id": row.feedback_uid,
        "db_id": row.id,
        "user_id": row.user_id,
        "user_name": row.user_name,
        "user_email": row.user_email,
        "category": row.category,
        "subject": row.subject,
        "message": row.message,
        "rating": row.rating,
        "status": row.status,
        "is_read": bool(row.is_read),
        "admin_notes": row.admin_notes or "",
        "read_at": row.read_at.isoformat() + "Z" if row.read_at else None,
        "resolved_at": row.resolved_at.isoformat() + "Z" if row.resolved_at else None,
        "created_at": row.created_at.isoformat() + "Z" if row.created_at else None,
        "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None,
    }


def _import_legacy_json_if_needed(db: Session) -> None:
    global _LEGACY_IMPORTED
    if _LEGACY_IMPORTED or not os.path.isfile(FEEDBACK_FILE):
        _LEGACY_IMPORTED = True
        return
    with _MIGRATION_LOCK:
        if _LEGACY_IMPORTED:
            return
        try:
            with open(FEEDBACK_FILE, "r", encoding="utf-8") as fh:
                items = json.load(fh)
            if isinstance(items, list):
                for item in items:
                    uid = str(item.get("id") or f"FB-{uuid.uuid4().hex[:8].upper()}")[:32]
                    if db.query(UserFeedback).filter(UserFeedback.feedback_uid == uid).first():
                        continue
                    status = item.get("status") if item.get("status") in VALID_STATUSES else "Pending"
                    is_read = 1 if status in ("Reviewed", "Resolved") else 0
                    db.add(UserFeedback(
                        feedback_uid=uid,
                        user_id=item.get("user_id"),
                        user_name=str(item.get("user_name") or "User")[:120],
                        user_email=str(item.get("user_email") or "anonymous@omni-guard.local").lower()[:180],
                        category=str(item.get("category") or "General Feedback")[:80],
                        subject=str(item.get("subject") or "General Feedback")[:180],
                        message=str(item.get("message") or "")[:4000],
                        rating=item.get("rating"),
                        status=status,
                        is_read=is_read,
                        admin_notes=str(item.get("admin_notes") or "")[:1000],
                        created_at=_parse_dt(item.get("created_at")),
                        updated_at=_parse_dt(item.get("updated_at")),
                    ))
                db.commit()
        except Exception:
            db.rollback()
        finally:
            _LEGACY_IMPORTED = True


def create_feedback(
    *,
    user_id: Optional[int],
    user_name: str,
    user_email: str,
    category: str,
    subject: str,
    message: str,
    rating: Optional[int] = None,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    clean_rating = max(1, min(5, int(rating))) if rating is not None else None
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        _import_legacy_json_if_needed(session)
        row = UserFeedback(
            feedback_uid=f"FB-{uuid.uuid4().hex[:8].upper()}",
            user_id=user_id,
            user_name=(user_name or "User").strip()[:120] or "User",
            user_email=(user_email or "anonymous@omni-guard.local").strip().lower()[:180],
            category=category if category in VALID_CATEGORIES else "General Feedback",
            subject=(subject or "General Feedback").strip()[:180] or "General Feedback",
            message=(message or "").strip()[:4000],
            rating=clean_rating,
            status="Pending",
            is_read=0,
            admin_notes="",
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return _serialize(row)
    finally:
        if own_db:
            session.close()


def list_user_feedback(user_id: int, db: Optional[Session] = None) -> List[Dict[str, Any]]:
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        _import_legacy_json_if_needed(session)
        rows = (
            session.query(UserFeedback)
            .filter(UserFeedback.user_id == user_id)
            .order_by(UserFeedback.created_at.desc())
            .all()
        )
        return [_serialize(r) for r in rows]
    finally:
        if own_db:
            session.close()


def list_all_feedback(
    status_filter: Optional[str] = None,
    read_filter: Optional[str] = None,
    search: Optional[str] = None,
    user_id: Optional[int] = None,
    db: Optional[Session] = None,
) -> List[Dict[str, Any]]:
    result = list_feedback_paginated(
        status_filter=status_filter,
        read_filter=read_filter,
        search=search,
        user_id=user_id,
        page=1,
        page_size=500,
        db=db,
    )
    return result["feedback"]


def list_feedback_paginated(
    status_filter: Optional[str] = None,
    read_filter: Optional[str] = None,
    search: Optional[str] = None,
    user_id: Optional[int] = None,
    page: int = 1,
    page_size: int = 10,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        _import_legacy_json_if_needed(session)
        query = session.query(UserFeedback)
        if status_filter and status_filter in VALID_STATUSES:
            query = query.filter(UserFeedback.status == status_filter)
        if read_filter == "unread":
            query = query.filter(UserFeedback.is_read == 0)
        elif read_filter == "read":
            query = query.filter(UserFeedback.is_read == 1)
        if user_id is not None:
            query = query.filter(UserFeedback.user_id == user_id)
        if search and search.strip():
            term = f"%{search.strip()}%"
            query = query.filter(
                or_(
                    UserFeedback.user_name.ilike(term),
                    UserFeedback.user_email.ilike(term),
                    UserFeedback.subject.ilike(term),
                    UserFeedback.message.ilike(term),
                    UserFeedback.feedback_uid.ilike(term),
                )
            )
        total = query.count()
        safe_size = max(1, min(100, page_size))
        total_pages = max(1, (total + safe_size - 1) // safe_size)
        safe_page = max(1, min(page, total_pages))
        rows = (
            query.order_by(UserFeedback.created_at.desc())
            .offset((safe_page - 1) * safe_size)
            .limit(safe_size)
            .all()
        )
        unread_total = session.query(UserFeedback).filter(UserFeedback.is_read == 0).count()
        return {
            "feedback": [_serialize(r) for r in rows],
            "total": total,
            "page": safe_page,
            "page_size": safe_size,
            "total_pages": total_pages,
            "unread_count": unread_total,
        }
    finally:
        if own_db:
            session.close()


def update_feedback_status(
    feedback_id: str,
    status: Optional[str] = None,
    is_read: Optional[bool] = None,
    admin_notes: Optional[str] = None,
    db: Optional[Session] = None,
) -> Optional[Dict[str, Any]]:
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(f"Invalid feedback status: {status}")
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        _import_legacy_json_if_needed(session)
        row = session.query(UserFeedback).filter(UserFeedback.feedback_uid == feedback_id).first()
        if not row:
            return None
        now = datetime.utcnow()
        if status is not None:
            row.status = status
            if status in ("Reviewed", "Resolved") and not row.is_read:
                row.is_read = 1
                row.read_at = row.read_at or now
            if status == "Resolved":
                row.resolved_at = now
        if is_read is not None:
            row.is_read = 1 if is_read else 0
            row.read_at = now if is_read else None
        if admin_notes is not None:
            row.admin_notes = admin_notes.strip()[:1000]
        row.updated_at = now
        session.commit()
        session.refresh(row)
        return _serialize(row)
    finally:
        if own_db:
            session.close()


def delete_feedback(feedback_id: str, db: Optional[Session] = None) -> bool:
    own_db = db is None
    session = SessionLocal() if own_db else db
    try:
        _import_legacy_json_if_needed(session)
        row = session.query(UserFeedback).filter(UserFeedback.feedback_uid == feedback_id).first()
        if not row:
            return False
        session.delete(row)
        session.commit()
        return True
    finally:
        if own_db:
            session.close()
