import sys
import uuid
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app
from database import SessionLocal
from models import (
    ActivityHistory,
    BrowserIntegration,
    FalsePositiveFeedback,
    Notification,
    NotificationPreference,
    PushSubscription,
    SecurityIncident,
    User,
    UserSetting,
)
from security import hash_password, create_access_token
from threat_ecosystem_service import dispatch_multi_channel_alert

client = TestClient(app)


@pytest.fixture
def eco_users():
    db = SessionLocal()
    tag = uuid.uuid4().hex[:8]
    u1 = User(
        name=f"EcoA-{tag}",
        email=f"ecoa_{tag}@example.com",
        password_hash=hash_password("StrongPass123!"),
        role="user",
        account_status="active",
        is_verified=1,
    )
    u2 = User(
        name=f"EcoB-{tag}",
        email=f"ecob_{tag}@example.com",
        password_hash=hash_password("StrongPass123!"),
        role="user",
        account_status="active",
        is_verified=1,
    )
    db.add_all([u1, u2])
    db.commit()
    db.refresh(u1)
    db.refresh(u2)
    db.add_all([UserSetting(user_id=u1.id), UserSetting(user_id=u2.id)])
    db.commit()

    t1 = create_access_token({"sub": str(u1.id), "email": u1.email, "role": "user"})
    t2 = create_access_token({"sub": str(u2.id), "email": u2.email, "role": "user"})
    yield {"u1": u1, "u2": u2, "t1": t1, "t2": t2, "db": db}

    try:
        uids = [u1.id, u2.id]
        db.query(FalsePositiveFeedback).filter(FalsePositiveFeedback.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(SecurityIncident).filter(SecurityIncident.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(Notification).filter(Notification.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(NotificationPreference).filter(NotificationPreference.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(PushSubscription).filter(PushSubscription.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(BrowserIntegration).filter(BrowserIntegration.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(ActivityHistory).filter(ActivityHistory.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(UserSetting).filter(UserSetting.user_id.in_(uids)).delete(synchronize_session=False)
        db.query(User).filter(User.id.in_(uids)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_threat_center_overview_incidents_notifications_and_extension(eco_users):
    h1 = {"Authorization": f"Bearer {eco_users['t1']}"}
    h2 = {"Authorization": f"Bearer {eco_users['t2']}"}

    # 1. Overview & Health Score
    ov = client.get("/api/threat-center/overview", headers=h1)
    assert ov.status_code == 200
    ov_data = ov.json()
    assert 0 <= ov_data["security_health_score"] <= 100
    assert "protection_components" in ov_data

    # 2. Incident creation, status transition & false-positive feedback
    inc_res = client.post(
        "/api/incidents",
        headers=h1,
        json={
            "source_module": "downloads",
            "title": "Suspicious Executable in Downloads",
            "affected_target": "C:\\Users\\test\\Downloads\\payload.exe",
            "severity": "Critical",
            "risk_score": 92,
            "description": "High-entropy PE binary flagged by File Protection.",
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]
    assert inc_res.json()["status"] == "new"

    upd_res = client.patch(
        f"/api/incidents/{inc_id}",
        headers=h1,
        json={"status": "contained", "resolution_notes": "Moved to private vault."},
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["status"] == "contained"
    assert len(upd_res.json()["timeline"]) >= 2

    fp_res = client.post(
        f"/api/incidents/{inc_id}/false-positive",
        headers=h1,
        json={"detection_id": f"INC-{inc_id}", "reason": "Verified internal build"},
    )
    assert fp_res.status_code == 200
    assert fp_res.json()["auto_whitelisted"] is False

    # Cross-user incident isolation
    assert client.patch(f"/api/incidents/{inc_id}", headers=h2, json={"status": "resolved"}).status_code == 404
    assert client.get("/api/incidents", headers=h2).json()["incidents"] == []

    # 3. Notification Preferences + Quiet Hours (Critical never suppressed)
    pref_upd = client.put(
        "/api/notifications/preferences",
        headers=h1,
        json={"quiet_hours_start": "00:00", "quiet_hours_end": "23:59", "email_enabled": True},
    )
    assert pref_upd.status_code == 200

    rep = dispatch_multi_channel_alert(
        eco_users["db"],
        user=eco_users["u1"],
        title="Critical Malware Alert",
        message="Critical threat detected",
        severity="CRITICAL",
        source_module="downloads",
    )
    assert rep["in_app"] == "DELIVERED"
    assert rep["email"] in ("NOT_CONFIGURED", "DELIVERED", "FAILED")  # never suppressed by quiet hours

    # 4. Chrome Extension Pairing, Event Ingestion & Revocation
    pair = client.post("/api/extension/pair", headers=h1, json={"device_name": "Work Chrome"})
    assert pair.status_code == 200
    ext_token = pair.json()["pairing_token"]
    device_id = pair.json()["device_id"]

    ev = client.post(
        "/api/extension/events",
        headers={"X-Extension-Token": ext_token},
        json={"device_id": device_id, "event_type": "browser_navigation", "target": "https://example.com"},
    )
    assert ev.status_code == 200
    assert ev.json()["status"] == "ingested"

    # Revoke extension and verify token is rejected
    rev = client.delete(f"/api/devices/extension/{device_id}", headers=h1)
    assert rev.status_code == 200
    ev_revoked = client.post(
        "/api/extension/events",
        headers={"X-Extension-Token": ext_token},
        json={"device_id": device_id, "event_type": "browser_navigation", "target": "https://example.com"},
    )
    assert ev_revoked.status_code == 401
