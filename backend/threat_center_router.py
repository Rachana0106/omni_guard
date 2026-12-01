"""
OMNI-GUARD Threat Center, Incident Management, Push, Notifications, Devices & Chrome Extension Router
"""

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from activity_service import log_activity
from auth import get_current_user, log_audit_event
from database import get_db
from models import (
    BrowserIntegration,
    EndpointAgent,
    FalsePositiveFeedback,
    Notification,
    PushSubscription,
    SecurityIncident,
    User,
)
from threat_ecosystem_service import (
    VALID_INCIDENT_STATUSES,
    authenticate_extension_token,
    compute_threat_center_overview,
    create_incident,
    dispatch_multi_channel_alert,
    get_or_create_notification_preferences,
    normalize_severity,
    pair_browser_extension,
    serialize_incident,
    serialize_preferences,
)
from web_protection_engine import WebProtectionEngine

router = APIRouter(tags=["Threat Center Ecosystem"])


class CreateIncidentRequest(BaseModel):
    source_module: str = "endpoint"
    title: str
    affected_target: Optional[str] = None
    severity: str = "High"
    risk_score: int = 75
    description: str
    recommended_action: Optional[str] = None


class UpdateIncidentRequest(BaseModel):
    status: str
    resolution_notes: Optional[str] = None


class FalsePositiveRequest(BaseModel):
    detection_id: str
    reason: str


class NotificationPrefsRequest(BaseModel):
    in_app_enabled: Optional[bool] = None
    browser_push_enabled: Optional[bool] = None
    email_enabled: Optional[bool] = None
    desktop_enabled: Optional[bool] = None
    critical_channels: Optional[List[str]] = None
    high_channels: Optional[List[str]] = None
    medium_channels: Optional[List[str]] = None
    low_channels: Optional[List[str]] = None
    quiet_hours_start: Optional[str] = None
    quiet_hours_end: Optional[str] = None
    digest_frequency: Optional[str] = None
    notify_safe_files: Optional[bool] = None


class PushSubscribeRequest(BaseModel):
    endpoint: str
    p256dh: str
    auth: str
    user_agent: Optional[str] = None


class PairExtensionRequest(BaseModel):
    device_name: str = "Chrome Browser"
    extension_version: str = "1.0.0"


class ExtensionEventRequest(BaseModel):
    device_id: Optional[str] = None
    event_type: str
    target: str
    file_name: Optional[str] = None
    title: Optional[str] = None


@router.get("/api/threat-center/overview")
def threat_center_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return compute_threat_center_overview(db, current_user)


@router.get("/api/incidents")
def list_incidents(
    status: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 10,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    import math
    size = max(1, min(int(page_size or 10), 100))
    q = db.query(SecurityIncident).filter(SecurityIncident.user_id == current_user.id)
    if status and status.lower() != "all":
        q = q.filter(SecurityIncident.status == status.lower())
    if search and search.strip():
        like_q = f"%{search.strip()}%"
        q = q.filter(
            (SecurityIncident.title.ilike(like_q)) |
            (SecurityIncident.incident_uid.ilike(like_q)) |
            (SecurityIncident.affected_target.ilike(like_q))
        )
    total = q.count()
    total_pages = max(1, math.ceil(total / size))
    safe_page = min(max(1, page), total_pages)
    offset = (safe_page - 1) * size
    rows = (
        q.order_by(SecurityIncident.created_at.desc(), SecurityIncident.id.desc())
        .offset(offset)
        .limit(size)
        .all()
    )
    return {
        "incidents": [serialize_incident(r) for r in rows],
        "total": total,
        "page": safe_page,
        "page_size": size,
        "total_pages": total_pages,
    }


@router.post("/api/incidents", status_code=201)
def create_security_incident(
    payload: CreateIncidentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = create_incident(
        db,
        user_id=current_user.id,
        source_module=payload.source_module,
        title=payload.title,
        affected_target=payload.affected_target,
        severity=payload.severity,
        risk_score=payload.risk_score,
        description=payload.description,
        recommended_action=payload.recommended_action,
    )
    dispatch_multi_channel_alert(
        db,
        user=current_user,
        title=f"Incident {inc.incident_uid}: {inc.title}",
        message=inc.description or inc.title,
        severity=inc.severity,
        source_module=inc.source_module,
        recommended_action=inc.recommended_action or "Investigate in Threat Center.",
    )
    return serialize_incident(inc)


@router.patch("/api/incidents/{incident_id}")
def update_security_incident(
    incident_id: int,
    payload: UpdateIncidentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    new_status = payload.status.strip().lower()
    if new_status not in VALID_INCIDENT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid incident status '{payload.status}'.")

    inc = (
        db.query(SecurityIncident)
        .filter(SecurityIncident.id == incident_id, SecurityIncident.user_id == current_user.id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    timeline = json.loads(inc.timeline_json or "[]")
    timeline.append({
        "event": f"Status changed to {new_status}",
        "status": new_status,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "details": payload.resolution_notes or f"Updated by {current_user.email}",
    })
    inc.status = new_status
    if payload.resolution_notes is not None:
        inc.resolution_notes = payload.resolution_notes
    inc.timeline_json = json.dumps(timeline)
    inc.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(inc)

    log_audit_event(
        db,
        action="INCIDENT_STATUS_UPDATED",
        actor_email=current_user.email,
        actor_user_id=current_user.id,
        target_type="security_incident",
        target_id=inc.incident_uid,
        severity="INFO",
        details=f"Incident {inc.incident_uid} updated to '{new_status}'.",
    )
    log_activity(
        db,
        user_id=current_user.id,
        module=inc.source_module,
        activity_type="incident_update",
        action=f"incident_{new_status}",
        title=f"Incident {inc.incident_uid} -> {new_status.replace('_', ' ').title()}",
        description=payload.resolution_notes or inc.title,
        target_name=inc.affected_target,
        target_identifier=inc.incident_uid,
        status="completed",
        severity="INFO",
    )
    return serialize_incident(inc)


@router.post("/api/incidents/{incident_id}/false-positive")
def submit_false_positive_feedback(
    incident_id: int,
    payload: FalsePositiveRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(SecurityIncident)
        .filter(SecurityIncident.id == incident_id, SecurityIncident.user_id == current_user.id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    fb = FalsePositiveFeedback(
        user_id=current_user.id,
        detection_id=payload.detection_id[:120],
        incident_id=inc.id,
        reason=payload.reason,
        created_at=datetime.utcnow(),
    )
    db.add(fb)
    db.commit()
    log_activity(
        db,
        user_id=current_user.id,
        module=inc.source_module,
        activity_type="false_positive_feedback",
        action="feedback_recorded",
        title=f"False Positive Feedback: {inc.incident_uid}",
        description=payload.reason,
        target_name=inc.affected_target,
        status="info",
        severity="INFO",
    )
    return {"status": "recorded", "feedback_id": fb.id, "auto_whitelisted": False}


@router.get("/api/notifications/preferences")
def get_notification_prefs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = get_or_create_notification_preferences(db, current_user.id)
    data = serialize_preferences(pref)
    low_ch = data.get("low_channels") or []
    data["notify_safe_files"] = "suppress_safe" not in low_ch
    return data


@router.put("/api/notifications/preferences")
def update_notification_prefs(
    payload: NotificationPrefsRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = get_or_create_notification_preferences(db, current_user.id)
    if payload.in_app_enabled is not None:
        pref.in_app_enabled = 1 if payload.in_app_enabled else 0
    if payload.browser_push_enabled is not None:
        pref.browser_push_enabled = 1 if payload.browser_push_enabled else 0
    if payload.email_enabled is not None:
        pref.email_enabled = 1 if payload.email_enabled else 0
    if payload.desktop_enabled is not None:
        pref.desktop_enabled = 1 if payload.desktop_enabled else 0
    if payload.critical_channels is not None:
        pref.critical_channels_json = json.dumps(payload.critical_channels)
    if payload.high_channels is not None:
        pref.high_channels_json = json.dumps(payload.high_channels)
    if payload.medium_channels is not None:
        pref.medium_channels_json = json.dumps(payload.medium_channels)
    if payload.low_channels is not None:
        pref.low_channels_json = json.dumps(payload.low_channels)
    if payload.notify_safe_files is not None:
        try:
            low_ch = json.loads(pref.low_channels_json or '["in_app"]')
        except Exception:
            low_ch = ["in_app"]
        low_ch = [c for c in low_ch if c != "suppress_safe"]
        if not payload.notify_safe_files:
            low_ch.append("suppress_safe")
        pref.low_channels_json = json.dumps(low_ch)
    if payload.quiet_hours_start is not None:
        pref.quiet_hours_start = payload.quiet_hours_start
    if payload.quiet_hours_end is not None:
        pref.quiet_hours_end = payload.quiet_hours_end
    if payload.digest_frequency is not None:
        pref.digest_frequency = payload.digest_frequency
    pref.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(pref)
    log_activity(
        db,
        user_id=current_user.id,
        module="other",
        activity_type="notification_preferences",
        action="preferences_updated",
        title="Notification Preferences Updated",
        status="completed",
        severity="INFO",
    )
    data = serialize_preferences(pref)
    data["notify_safe_files"] = "suppress_safe" not in (data.get("low_channels") or [])
    return data


@router.post("/api/notifications/mark-read")
def mark_notifications_read(
    notification_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Notification).filter(Notification.user_id == current_user.id)
    if notification_id is not None:
        q = q.filter(Notification.id == notification_id)
    q.update({"is_read": 1})
    db.commit()
    return {"status": "ok"}


@router.delete("/api/notifications/{notification_id}")
def delete_notification(
    notification_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = (
        db.query(Notification)
        .filter(Notification.id == notification_id, Notification.user_id == current_user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Notification not found.")
    db.delete(row)
    db.commit()
    return {"status": "deleted"}


@router.get("/api/push/vapid-public-key")
def get_vapid_public_key():
    key = os.getenv("VAPID_PUBLIC_KEY", "").strip()
    return {"configured": bool(key), "public_key": key or None}


@router.post("/api/push/subscribe")
def subscribe_push(
    payload: PushSubscribeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    existing = (
        db.query(PushSubscription)
        .filter(PushSubscription.user_id == current_user.id, PushSubscription.endpoint == payload.endpoint)
        .first()
    )
    if existing:
        existing.p256dh = payload.p256dh
        existing.auth = payload.auth
    else:
        db.add(
            PushSubscription(
                user_id=current_user.id,
                endpoint=payload.endpoint,
                p256dh=payload.p256dh,
                auth=payload.auth,
                user_agent=payload.user_agent,
                created_at=datetime.utcnow(),
            )
        )
    db.commit()
    return {"status": "subscribed"}


@router.post("/api/extension/pair")
def pair_extension(
    payload: PairExtensionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return pair_browser_extension(
        db,
        user_id=current_user.id,
        device_name=payload.device_name,
        extension_version=payload.extension_version,
    )


@router.post("/api/extension/events")
def ingest_extension_event(
    payload: ExtensionEventRequest,
    x_extension_token: Optional[str] = Header(None, alias="X-Extension-Token"),
    db: Session = Depends(get_db),
):
    ext = authenticate_extension_token(db, x_extension_token or "")
    if not ext:
        raise HTTPException(status_code=401, detail="Invalid or revoked extension pairing token.")

    user = db.query(User).filter(User.id == ext.user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="Extension owner not found.")

    risk_score = 0
    verdict = "SAFE"
    if payload.event_type == "browser_navigation":
        try:
            scan = WebProtectionEngine.scan_destination(payload.target)
            risk_score = int(scan.get("riskScore", 0))
            verdict = scan.get("verdict", "CLEAN")
        except ValueError as e:
            risk_score = 45
            verdict = f"BLOCKED ({str(e)[:80]})"
    elif "download" in payload.event_type:
        risk_score = 15 if "interrupted" in payload.event_type else 5
        verdict = "DOWNLOAD_INTERRUPTED" if "interrupted" in payload.event_type else "DOWNLOAD_MONITORED"

    sev = normalize_severity(risk_score)
    act = log_activity(
        db,
        user_id=user.id,
        module="web_protection" if payload.event_type == "browser_navigation" else "downloads",
        activity_type=payload.event_type,
        action="extension_event",
        title=payload.title or f"Chrome Shield: {payload.target[:80]}",
        description=f"{verdict} (Risk: {risk_score}/100)",
        target_name=payload.file_name or payload.target[:255],
        status="malicious" if risk_score >= 70 else ("suspicious" if risk_score >= 35 else "safe"),
        severity=sev.upper(),
        risk_score=risk_score,
        metadata={"verdict": verdict, "browser": ext.browser_name, "device_id": ext.device_id},
    )

    if risk_score >= 60:
        create_incident(
            db,
            user_id=user.id,
            source_module="chrome_extension",
            title=f"Browser Risk Detected: {payload.target[:120]}",
            affected_target=payload.target[:255],
            severity=sev,
            risk_score=risk_score,
            description=f"Chrome Security Extension flagged {payload.target[:255]} ({verdict}).",
        )
        dispatch_multi_channel_alert(
            db,
            user=user,
            title=f"Chrome Shield Alert: {verdict}",
            message=f"Flagged {payload.target[:200]} (Risk {risk_score}/100).",
            severity=sev,
            source_module="chrome_extension",
        )

    return {
        "status": "ingested",
        "event_id": act.id if act else None,
        "risk_score": risk_score,
        "verdict": verdict,
    }


@router.get("/api/devices")
def list_user_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    agents = db.query(EndpointAgent).filter(EndpointAgent.user_id == current_user.id).all()
    extensions = db.query(BrowserIntegration).filter(BrowserIntegration.user_id == current_user.id).all()
    return {
        "endpoint_agents": [
            {
                "agent_id": a.agent_id,
                "hostname": a.hostname,
                "os_info": a.os_info,
                "agent_version": a.agent_version,
                "status": a.status,
                "monitoring_enabled": getattr(a, "status", "") == "active",
                "last_heartbeat": a.last_heartbeat.isoformat() + "Z" if a.last_heartbeat else None,
            }
            for a in agents
        ],
        "browser_extensions": [
            {
                "device_id": e.device_id,
                "device_name": e.device_name,
                "browser_name": e.browser_name,
                "extension_version": e.extension_version,
                "status": e.status,
                "last_seen_at": e.last_seen_at.isoformat() + "Z" if e.last_seen_at else None,
            }
            for e in extensions
        ],
    }


@router.delete("/api/devices/extension/{device_id}")
def revoke_extension_device(
    device_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ext = (
        db.query(BrowserIntegration)
        .filter(BrowserIntegration.device_id == device_id, BrowserIntegration.user_id == current_user.id)
        .first()
    )
    if not ext:
        raise HTTPException(status_code=404, detail="Extension device not found.")
    ext.status = "revoked"
    db.commit()
    return {"status": "revoked", "device_id": device_id}
