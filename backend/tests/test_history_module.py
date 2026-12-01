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
from models import User, UserSetting, ActivityHistory, SecurityScan, PhoneInvestigation
from security import hash_password, create_access_token

client = TestClient(app)


@pytest.fixture
def history_users():
    db = SessionLocal()
    tag = uuid.uuid4().hex[:8]
    u1 = User(
        name=f"HistUserA-{tag}",
        email=f"hista_{tag}@example.com",
        password_hash=hash_password("StrongPass123!"),
        role="user",
        account_status="active",
        is_verified=1,
    )
    u2 = User(
        name=f"HistUserB-{tag}",
        email=f"histb_{tag}@example.com",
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
    db.query(ActivityHistory).filter(ActivityHistory.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.commit()

    t1 = create_access_token({"sub": str(u1.id), "email": u1.email, "role": u1.role})
    t2 = create_access_token({"sub": str(u2.id), "email": u2.email, "role": u2.role})
    yield {"u1": u1, "u2": u2, "t1": t1, "t2": t2}

    try:
        db.query(ActivityHistory).filter(ActivityHistory.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
        db.query(SecurityScan).filter(SecurityScan.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
        db.query(PhoneInvestigation).filter(PhoneInvestigation.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
        db.query(UserSetting).filter(UserSetting.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
        db.query(User).filter(User.id.in_([u1.id, u2.id])).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_history_requires_authentication():
    res = client.get("/api/history")
    assert res.status_code == 401


def test_history_end_to_end_modules_isolation_filters_and_persistence(history_users):
    h1 = {"Authorization": f"Bearer {history_users['t1']}"}
    h2 = {"Authorization": f"Bearer {history_users['t2']}"}

    # User B newly created -> initially empty History
    b_init = client.get("/api/history", headers=h2)
    assert b_init.status_code == 200
    assert b_init.json()["total"] == 0
    assert b_init.json()["logs"] == []

    # 1. Web Protection (2 valid + 1 blocked SSRF)
    w1 = client.post("/api/telemetry/web-scan", headers=h1, json={"url": "https://example.com"})
    w2 = client.post("/api/telemetry/web-scan", headers=h1, json={"url": "https://iana.org"})
    w_fail = client.post("/api/telemetry/web-scan", headers=h1, json={"url": "http://127.0.0.1:8000"})
    assert w1.status_code == 200
    assert w2.status_code == 200
    assert w_fail.status_code == 400

    # 2. File Protection (2 files + 1 failed empty file)
    f1 = client.post("/api/telemetry/scan-file", headers=h1, files={"file": ("doc1.txt", b"hello world", "text/plain")})
    f2 = client.post("/api/telemetry/scan-file", headers=h1, files={"file": ("doc2.txt", b"second file", "text/plain")})
    f_fail = client.post("/api/telemetry/scan-file", headers=h1, files={"file": ("empty.txt", b"", "text/plain")})
    assert f1.status_code == 200
    assert f2.status_code == 200
    assert f_fail.status_code == 400

    # 3. Voice / Caller lookup
    v1 = client.post(
        "/api/voice/phone-intelligence/lookup",
        headers=h1,
        json={"phone_number": "+14155552671"},
    )
    assert v1.status_code == 200

    # 4. Settings & Profile (Other Activities)
    s1 = client.post("/api/settings", headers=h1, json={"theme": "dark"})
    p1 = client.post("/api/profile/update", headers=h1, json={"bio": "SOC Analyst"})
    assert s1.status_code == 200
    assert p1.status_code == 200

    # 5. Endpoint & Download Protection via log_activity / agent events
    from activity_service import log_activity
    log_activity(
        user_id=history_users["u1"].id,
        module="endpoint",
        activity_type="endpoint_scan",
        action="scan_completed",
        title="Endpoint Scan: C:\\temp\\app.exe",
        target_name="app.exe",
        status="safe",
        risk_score=5,
    )
    log_activity(
        user_id=history_users["u1"].id,
        module="downloads",
        activity_type="download_scan",
        action="download_scanned",
        title="Download Scan: installer.msi",
        target_name="installer.msi",
        status="suspicious",
        risk_score=55,
    )

    # Verify all modules appear for User A
    all_res = client.get("/api/history?limit=50", headers=h1)
    assert all_res.status_code == 200
    all_data = all_res.json()
    assert all_data["total"] >= 10
    modules_seen = {item["module"] for item in all_data["logs"]}
    assert {"web_protection", "file_protection", "voice_protection", "endpoint", "downloads", "other"}.issubset(modules_seen)

    # Verify failure & blocked statuses recorded
    statuses_seen = {item["status"] for item in all_data["logs"]}
    assert "failed" in statuses_seen
    assert "blocked" in statuses_seen

    # Verify module filter, search, sort, pagination
    mod_res = client.get("/api/history?module=downloads", headers=h1)
    assert mod_res.status_code == 200
    assert len(mod_res.json()["logs"]) == 1
    assert mod_res.json()["logs"][0]["target_name"] == "installer.msi"

    search_res = client.get("/api/history?search=doc2.txt", headers=h1)
    assert search_res.status_code == 200
    assert any(r["target_name"] == "doc2.txt" for r in search_res.json()["logs"])

    page_res = client.get("/api/history?page=1&limit=3&sort=oldest", headers=h1)
    assert page_res.status_code == 200
    assert len(page_res.json()["logs"]) == 3
    assert page_res.json()["has_more"] is True

    # Verify individual detail endpoint & cross-user isolation
    first_id = all_data["logs"][0]["activity_id"]
    det_a = client.get(f"/api/history/{first_id}", headers=h1)
    assert det_a.status_code == 200

    det_b = client.get(f"/api/history/{first_id}", headers=h2)
    assert det_b.status_code == 404

    # User B still sees empty History
    b_after = client.get("/api/history", headers=h2)
    assert b_after.status_code == 200
    assert b_after.json()["total"] == 0

    # Multi-device / fresh token persistence check for User A
    fresh_t1 = create_access_token({"sub": str(history_users["u1"].id), "email": history_users["u1"].email, "role": "user"})
    device2_res = client.get("/api/history", headers={"Authorization": f"Bearer {fresh_t1}"})
    assert device2_res.status_code == 200
    assert device2_res.json()["total"] == all_data["total"]


def test_activity_lifecycle_stats_resilience_and_concurrency(history_users, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import activity_service

    h1 = {"Authorization": f"Bearer {history_users['t1']}"}
    h2 = {"Authorization": f"Bearer {history_users['t2']}"}
    u1_id = history_users["u1"].id

    # 1. Started -> Completed lifecycle (single row updated)
    act_id, corr_id = activity_service.start_activity(
        user_id=u1_id,
        module="web_protection",
        activity_type="web_scan",
        action="scan_started",
        title="Lifecycle Scan",
        target_name="example.com",
    )
    assert act_id is not None
    assert len(corr_id) > 8

    updated = activity_service.complete_activity(
        act_id,
        action="scan_completed",
        status="safe",
        risk_score=4,
        description="Verified clean lifecycle",
    )
    assert updated is not None
    assert updated.id == act_id
    assert updated.status == "safe"
    assert updated.correlation_id == corr_id

    # 2. Started -> Failed lifecycle (never stuck in 'started')
    fail_id, _ = activity_service.start_activity(
        user_id=u1_id,
        module="file_protection",
        activity_type="file_scan",
        action="scan_started",
        title="Broken File Scan",
        target_name="broken.bin",
    )
    failed = activity_service.fail_activity(fail_id, error_message="Corrupt header")
    assert failed is not None
    assert failed.id == fail_id
    assert failed.status == "failed"

    # 3. Stats endpoint (user-isolated)
    stats_u1 = client.get("/api/history/stats", headers=h1)
    assert stats_u1.status_code == 200
    assert stats_u1.json()["total"] >= 2
    assert "web_protection" in stats_u1.json()["by_module"]

    stats_u2 = client.get("/api/history/stats", headers=h2)
    assert stats_u2.status_code == 200
    assert stats_u2.json()["total"] == 0

    # 4. Concurrent activity creation
    def _worker(idx: int):
        return activity_service.log_activity(
            user_id=u1_id,
            module="endpoint",
            activity_type="endpoint_scan",
            action="scan_completed",
            title=f"Concurrent Scan {idx}",
            target_name=f"proc_{idx}.exe",
            status="safe",
            risk_score=2,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_worker, range(6)))
    assert all(r is not None for r in results)

    # 5. Logging failure resilience (never raises or breaks caller)
    def _broken_session():
        raise RuntimeError("Simulated DB outage")

    monkeypatch.setattr(activity_service, "SessionLocal", _broken_session)
    res_none = activity_service.log_activity(
        user_id=u1_id,
        module="other",
        activity_type="resilience_test",
        action="noop",
    )
    assert res_none is None
