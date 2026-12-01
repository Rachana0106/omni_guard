"""
OMNI-GUARD Threat Center, Incident Management, Multi-Channel Notification & Extension Service
"""

import hashlib
import html
import json
import os
import secrets
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from activity_service import log_activity
from endpoint_service import sse_manager
from models import (
    BrowserIntegration,
    EndpointAgent,
    EndpointEvent,
    FalsePositiveFeedback,
    Notification,
    NotificationPreference,
    QuarantineRecord,
    SecurityIncident,
    SecurityScan,
    User,
)

VALID_INCIDENT_STATUSES = {"new", "investigating", "contained", "resolved", "false_positive"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}


def normalize_severity(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 35:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Informational"


def _in_quiet_hours(start_hhmm: Optional[str], end_hhmm: Optional[str]) -> bool:
    if not start_hhmm or not end_hhmm:
        return False
    try:
        now_hm = datetime.utcnow().strftime("%H:%M")
        if start_hhmm <= end_hhmm:
            return start_hhmm <= now_hm <= end_hhmm
        return now_hm >= start_hhmm or now_hm <= end_hhmm
    except Exception:
        return False


def get_or_create_notification_preferences(db: Session, user_id: int) -> NotificationPreference:
    pref = db.query(NotificationPreference).filter(NotificationPreference.user_id == user_id).first()
    if not pref:
        pref = NotificationPreference(user_id=user_id)
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


def serialize_preferences(pref: NotificationPreference) -> Dict[str, Any]:
    return {
        "in_app_enabled": bool(pref.in_app_enabled),
        "browser_push_enabled": bool(pref.browser_push_enabled),
        "email_enabled": bool(pref.email_enabled),
        "desktop_enabled": bool(pref.desktop_enabled),
        "critical_channels": json.loads(pref.critical_channels_json or '["in_app","browser_push","email","desktop"]'),
        "high_channels": json.loads(pref.high_channels_json or '["in_app","browser_push","email"]'),
        "medium_channels": json.loads(pref.medium_channels_json or '["in_app"]'),
        "low_channels": json.loads(pref.low_channels_json or '["in_app"]'),
        "quiet_hours_start": pref.quiet_hours_start or "",
        "quiet_hours_end": pref.quiet_hours_end or "",
        "digest_frequency": pref.digest_frequency or "none",
    }


def send_alert_email(
    recipient: str,
    *,
    threat_name: str,
    severity: str,
    source_module: str,
    explanation: str,
    recommended_action: str,
) -> Dict[str, str]:
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "587") or 587)
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()
    if not smtp_host or not smtp_user or not smtp_pass or not recipient:
        return {"status": "NOT_CONFIGURED", "detail": "SMTP_HOST/SMTP_USER/SMTP_PASSWORD not configured."}

    safe_name = html.escape(threat_name)
    safe_sev = html.escape(severity)
    safe_mod = html.escape(source_module)
    safe_exp = html.escape(explanation)
    safe_rec = html.escape(recommended_action)
    frontend_url = os.getenv("FRONTEND_URL", "http://127.0.0.1:5174").rstrip("/")

    html_body = f"""
    <div style="font-family:Arial,sans-serif;background:#0d1117;color:#e2e8f0;padding:20px;border-radius:8px;">
      <h2 style="color:#f87171;margin-top:0;">OMNI-GUARD Security Alert [{safe_sev}]</h2>
      <p><strong>Threat:</strong> {safe_name}</p>
      <p><strong>Source Module:</strong> {safe_mod}</p>
      <p><strong>Detected At (UTC):</strong> {datetime.utcnow().isoformat()}Z</p>
      <p><strong>Summary:</strong> {safe_exp}</p>
      <p><strong>Recommended Action:</strong> {safe_rec}</p>
      <p><a href="{frontend_url}/threats" style="color:#60a5fa;">Open OMNI-GUARD Threat Center</a></p>
    </div>
    """
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[OMNI-GUARD {severity}] {threat_name}"
    msg["From"] = smtp_user
    msg["To"] = recipient
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=6) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, [recipient], msg.as_string())
        return {"status": "DELIVERED", "detail": f"Sent to {recipient}"}
    except Exception as exc:
        return {"status": "FAILED", "detail": str(exc)}


def dispatch_multi_channel_alert(
    db: Session,
    *,
    user: User,
    title: str,
    message: str,
    severity: str,
    source_module: str,
    recommended_action: str = "Review detection in Threat Center.",
    event_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pref = get_or_create_notification_preferences(db, user.id)
    sev_upper = (severity or "MEDIUM").upper()
    is_critical = sev_upper == "CRITICAL"
    quiet = _in_quiet_hours(pref.quiet_hours_start, pref.quiet_hours_end)

    channels_map = {
        "CRITICAL": json.loads(pref.critical_channels_json or '["in_app","browser_push","email","desktop"]'),
        "HIGH": json.loads(pref.high_channels_json or '["in_app","browser_push","email"]'),
        "MEDIUM": json.loads(pref.medium_channels_json or '["in_app"]'),
        "LOW": json.loads(pref.low_channels_json or '["in_app"]'),
    }
    target_channels = channels_map.get(sev_upper, ["in_app"])
    delivery_report: Dict[str, str] = {}

    # 1. In-App Notification + SSE
    if pref.in_app_enabled and ("in_app" in target_channels or is_critical):
        notif_type = "danger" if sev_upper in ("CRITICAL", "HIGH") else ("warning" if sev_upper == "MEDIUM" else "info")
        notif = Notification(
            user_id=user.id,
            title=title[:255],
            message=message,
            notification_type=notif_type,
            is_read=0,
            created_at=datetime.utcnow(),
        )
        db.add(notif)
        db.commit()
        db.refresh(notif)
        try:
            import anyio
            anyio.from_thread.run(
                sse_manager.broadcast_to_user,
                user.id,
                "notification",
                {
                    "id": notif.id,
                    "title": notif.title,
                    "message": notif.message,
                    "severity": sev_upper,
                    "created_at": notif.created_at.isoformat() + "Z",
                },
            )
        except Exception:
            pass
        delivery_report["in_app"] = "DELIVERED"
    else:
        delivery_report["in_app"] = "DISABLED_BY_PREFERENCE"

    if event_payload:
        try:
            import anyio
            anyio.from_thread.run(sse_manager.broadcast_to_user, user.id, "threat_event", event_payload)
        except Exception:
            pass

    # 2. Email Alert (never suppressed for Critical during quiet hours)
    if pref.email_enabled and "email" in target_channels and (is_critical or not quiet):
        res = send_alert_email(
            user.email,
            threat_name=title,
            severity=sev_upper,
            source_module=source_module,
            explanation=message,
            recommended_action=recommended_action,
        )
        delivery_report["email"] = res["status"]
    elif quiet and not is_critical:
        delivery_report["email"] = "SUPPRESSED_QUIET_HOURS"
    else:
        delivery_report["email"] = "DISABLED_BY_PREFERENCE"

    # 3. Browser Push status (requires VAPID keys + subscription)
    vapid_pub = os.getenv("VAPID_PUBLIC_KEY", "").strip()
    vapid_priv = os.getenv("VAPID_PRIVATE_KEY", "").strip()
    if not vapid_pub or not vapid_priv:
        delivery_report["browser_push"] = "NOT_CONFIGURED"
    elif pref.browser_push_enabled and "browser_push" in target_channels and (is_critical or not quiet):
        delivery_report["browser_push"] = "QUEUED"
    else:
        delivery_report["browser_push"] = "DISABLED_BY_PREFERENCE"

    return delivery_report


def serialize_incident(inc: SecurityIncident) -> Dict[str, Any]:
    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "source_module": inc.source_module,
        "title": inc.title,
        "affected_target": inc.affected_target,
        "severity": inc.severity,
        "status": inc.status,
        "risk_score": inc.risk_score,
        "description": inc.description,
        "evidence": json.loads(inc.evidence_json) if inc.evidence_json else [],
        "recommended_action": inc.recommended_action,
        "resolution_notes": inc.resolution_notes,
        "timeline": json.loads(inc.timeline_json) if inc.timeline_json else [],
        "created_at": inc.created_at.isoformat() + "Z",
        "updated_at": inc.updated_at.isoformat() + "Z",
    }


def create_incident(
    db: Session,
    *,
    user_id: int,
    source_module: str,
    title: str,
    affected_target: Optional[str],
    severity: str,
    risk_score: int,
    description: str,
    evidence: Optional[List[Any]] = None,
    recommended_action: Optional[str] = None,
) -> SecurityIncident:
    now_iso = datetime.utcnow().isoformat() + "Z"
    timeline = [
        {"event": "Incident Created", "status": "new", "timestamp": now_iso, "details": description}
    ]
    inc = SecurityIncident(
        incident_uid=f"INC-{uuid.uuid4().hex[:8].upper()}",
        user_id=user_id,
        source_module=source_module,
        title=title[:255],
        affected_target=affected_target[:500] if affected_target else None,
        severity=severity if severity in VALID_SEVERITIES else normalize_severity(risk_score),
        status="new",
        risk_score=int(risk_score),
        description=description,
        evidence_json=json.dumps(evidence or []),
        recommended_action=recommended_action or "Investigate and contain affected target.",
        timeline_json=json.dumps(timeline),
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    log_activity(
        db,
        user_id=user_id,
        module=source_module,
        activity_type="security_incident",
        action="incident_created",
        title=f"Incident {inc.incident_uid}: {inc.title}",
        description=description,
        target_name=affected_target,
        target_identifier=inc.incident_uid,
        status="malicious" if risk_score >= 70 else "suspicious",
        severity=inc.severity.upper(),
        risk_score=risk_score,
    )
    return inc


def compute_threat_center_overview(db: Session, user: User) -> Dict[str, Any]:
    events = db.query(EndpointEvent).filter(EndpointEvent.user_id == user.id).all()
    scans = db.query(SecurityScan).filter(SecurityScan.user_id == user.id).all()
    incidents = db.query(SecurityIncident).filter(SecurityIncident.user_id == user.id).all()
    quarantines = db.query(QuarantineRecord).filter(QuarantineRecord.user_id == user.id).all()
    agents = db.query(EndpointAgent).filter(EndpointAgent.user_id == user.id).all()
    extensions = db.query(BrowserIntegration).filter(
        BrowserIntegration.user_id == user.id, BrowserIntegration.status == "active"
    ).all()

    critical = high = medium = low = 0
    suspicious_downloads = 0
    suspicious_websites = 0
    blocked = 0
    last_ts = None

    for ev in events:
        if ev.risk_score >= 85:
            critical += 1
        elif ev.risk_score >= 65:
            high += 1
        elif ev.risk_score >= 35:
            medium += 1
        elif ev.risk_score >= 10:
            low += 1
        if ev.risk_score >= 35 and ("download" in (ev.event_type or "").lower() or "download" in (ev.source_path or "").lower()):
            suspicious_downloads += 1
        if getattr(ev, "quarantined", 0) == 1 or getattr(ev, "status", None) in ("blocked", "quarantined"):
            blocked += 1
        ev_ts = getattr(ev, "created_at", None) or getattr(ev, "detected_at", None)
        if ev_ts and (last_ts is None or ev_ts > last_ts):
            last_ts = ev_ts

    for sc in scans:
        if sc.risk_score >= 85:
            critical += 1
        elif sc.risk_score >= 65:
            high += 1
        elif sc.risk_score >= 35:
            medium += 1
        elif sc.risk_score >= 10:
            low += 1
        if sc.scan_type in ("url", "web") and sc.risk_score >= 35:
            suspicious_websites += 1
        if sc.created_at and (last_ts is None or sc.created_at > last_ts):
            last_ts = sc.created_at

    active_incidents = sum(1 for i in incidents if i.status in ("new", "investigating"))
    resolved_incidents = sum(1 for i in incidents if i.status in ("resolved", "contained", "false_positive"))

    now = datetime.utcnow()
    online_agents = [a for a in agents if a.last_heartbeat and (now - a.last_heartbeat) < timedelta(minutes=2)]

    # Security Health Score (0-100) with transparent factors
    health_score = 100
    health_factors = []
    if not online_agents:
        health_score -= 20
        health_factors.append({"factor": "Windows Monitoring Agent offline", "impact": -20})
    else:
        health_factors.append({"factor": f"{len(online_agents)} Endpoint Agent(s) online", "impact": 0})
    if not extensions:
        health_score -= 10
        health_factors.append({"factor": "Chrome Security Extension not paired", "impact": -10})
    if active_incidents > 0:
        penalty = min(active_incidents * 15, 45)
        health_score -= penalty
        health_factors.append({"factor": f"{active_incidents} unresolved security incident(s)", "impact": -penalty})
    if critical > 0:
        c_pen = min(critical * 10, 25)
        health_score -= c_pen
        health_factors.append({"factor": f"{critical} critical threat detection(s)", "impact": -c_pen})
    health_score = max(0, min(100, health_score))

    smtp_ok = bool(os.getenv("SMTP_HOST") and os.getenv("SMTP_USER") and os.getenv("SMTP_PASSWORD"))
    vapid_ok = bool(os.getenv("VAPID_PUBLIC_KEY") and os.getenv("VAPID_PRIVATE_KEY"))

    return {
        "total_threats_detected": critical + high + medium,
        "critical_threats": critical,
        "high_risk_threats": high,
        "medium_risk_threats": medium,
        "low_risk_threats": low,
        "threats_blocked": blocked,
        "threats_quarantined": len(quarantines),
        "suspicious_downloads": suspicious_downloads,
        "suspicious_websites": suspicious_websites,
        "active_incidents": active_incidents,
        "resolved_incidents": resolved_incidents,
        "last_detection_time": (last_ts.isoformat() + "Z") if last_ts else None,
        "security_health_score": health_score,
        "health_factors": health_factors,
        "protection_components": {
            "web_protection": "active",
            "file_protection": "active",
            "voice_protection": "active",
            "downloads_folder_agent": "active" if online_agents else ("disconnected" if agents else "inactive"),
            "chrome_extension": "active" if extensions else "inactive",
            "email_alerts": "active" if smtp_ok else "configuration_required",
            "browser_push": "active" if vapid_ok else "configuration_required",
        },
        "online_agents_count": len(online_agents),
        "paired_extensions_count": len(extensions),
    }


def pair_browser_extension(
    db: Session,
    *,
    user_id: int,
    device_name: str = "Chrome Browser",
    extension_version: str = "1.0.0",
) -> Dict[str, Any]:
    raw_token = f"ext_{secrets.token_urlsafe(24)}"
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    device_id = f"ext-{uuid.uuid4().hex[:10]}"
    row = BrowserIntegration(
        user_id=user_id,
        device_id=device_id,
        device_name=device_name[:150],
        browser_name="Chrome",
        extension_version=extension_version[:40],
        pairing_token_hash=token_hash,
        status="active",
        last_seen_at=datetime.utcnow(),
        created_at=datetime.utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "device_id": row.device_id,
        "pairing_token": raw_token,
        "status": row.status,
        "created_at": row.created_at.isoformat() + "Z",
    }


def authenticate_extension_token(db: Session, token: str) -> Optional[BrowserIntegration]:
    if not token:
        return None
    token_hash = hashlib.sha256(token.strip().encode()).hexdigest()
    row = (
        db.query(BrowserIntegration)
        .filter(BrowserIntegration.pairing_token_hash == token_hash, BrowserIntegration.status == "active")
        .first()
    )
    if row:
        row.last_seen_at = datetime.utcnow()
        db.commit()
    return row
