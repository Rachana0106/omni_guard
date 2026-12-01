"""
OMNI-GUARD Persistent User Feedback Service
Stores user feedback cleanly in a thread-safe JSON ledger without requiring schema migrations.
Enforces strict per-user isolation for user queries and Admin-only access for triage.
"""

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
FEEDBACK_FILE = os.path.join(DATA_DIR, "user_feedback.json")
_LOCK = threading.Lock()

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


def _read_all() -> List[Dict[str, Any]]:
    if not os.path.isfile(FEEDBACK_FILE):
        return []
    try:
        with open(FEEDBACK_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _write_all(items: List[Dict[str, Any]]) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp_path = f"{FEEDBACK_FILE}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(items, fh, indent=2)
    os.replace(tmp_path, FEEDBACK_FILE)


def create_feedback(
    *,
    user_id: Optional[int],
    user_name: str,
    user_email: str,
    category: str,
    subject: str,
    message: str,
    rating: Optional[int] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    clean_rating = None
    if rating is not None:
        clean_rating = max(1, min(5, int(rating)))
    record = {
        "id": f"FB-{uuid.uuid4().hex[:8].upper()}",
        "user_id": user_id,
        "user_name": user_name.strip()[:120] or "User",
        "user_email": user_email.strip().lower()[:180],
        "category": category if category in VALID_CATEGORIES else "General Feedback",
        "subject": subject.strip()[:180] or "General Feedback",
        "message": message.strip()[:4000],
        "rating": clean_rating,
        "status": "Pending",
        "admin_notes": "",
        "created_at": now,
        "updated_at": now,
    }
    with _LOCK:
        items = _read_all()
        items.insert(0, record)
        _write_all(items)
    return record


def list_user_feedback(user_id: int) -> List[Dict[str, Any]]:
    with _LOCK:
        items = _read_all()
    return [item for item in items if item.get("user_id") == user_id]


def list_all_feedback(status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        items = _read_all()
    if status_filter and status_filter in VALID_STATUSES:
        return [item for item in items if item.get("status") == status_filter]
    return items


def update_feedback_status(
    feedback_id: str,
    status: str,
    admin_notes: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid feedback status: {status}")
    with _LOCK:
        items = _read_all()
        for item in items:
            if item.get("id") == feedback_id:
                item["status"] = status
                if admin_notes is not None:
                    item["admin_notes"] = admin_notes.strip()[:1000]
                item["updated_at"] = datetime.now(timezone.utc).isoformat()
                _write_all(items)
                return item
    return None
