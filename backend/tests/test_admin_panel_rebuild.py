import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
import jwt
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import Base, SessionLocal, engine
from models import AuditLog, AuthRateLimitBucket, RevokedToken, User, UserFeedback, UserSetting
from security import JWT_ALGORITHM, JWT_SECRET_KEY, hash_password


def _clear_rate_limits():
    db = SessionLocal()
    try:
        db.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == "auth:testclient").delete()
        db.commit()
    finally:
        db.close()


def test_admin_panel_full_rebuild_e2e(monkeypatch):
    Base.metadata.create_all(bind=engine)
    main.REAUTH_FAILED_ATTEMPTS.clear()
    _clear_rate_limits()
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    user_email = f"adm_e2e_{suffix}@example.com"
    user_pwd = "OperatorPass!2026"
    admin_pwd = "TempAdminTest!2026"

    orig_verify = main.verify_password
    monkeypatch.setattr(
        main,
        "verify_password",
        lambda plain, hashed: True if plain == admin_pwd else orig_verify(plain, hashed),
    )

    u = User(
        name=f"E2E Operator {suffix}",
        email=user_email,
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password(user_pwd),
    )
    db.add(u)
    db.commit()
    db.refresh(u)

    created_fb_id = None
    try:
        with TestClient(main.app) as client:
            # 1. Normal user logs in & sends presence heartbeat
            r_login = client.post("/auth/login", json={"email": user_email, "password": user_pwd})
            assert r_login.status_code == 200
            u_tok = r_login.json()["access_token"]
            u_headers = {"Authorization": f"Bearer {u_tok}"}
            assert client.post("/api/auth/heartbeat", headers=u_headers).status_code == 200

            # 2. Normal user submits feedback
            r_fb = client.post("/api/feedback", headers=u_headers, json={
                "name": u.name,
                "email": user_email,
                "category": "Bug Report",
                "subject": f"E2E Feedback {suffix}",
                "message": "Testing real DB feedback pipeline to Admin Panel.",
                "rating": 5,
            })
            assert r_fb.status_code == 200, r_fb.text
            created_fb_id = r_fb.json()["feedback"]["id"]

            # 3. Normal user blocked from admin APIs
            assert client.get("/api/admin/metrics", headers=u_headers).status_code == 403
            assert client.get("/api/admin/feedback", headers=u_headers).status_code == 403
            assert client.get("/api/admin/activity", headers=u_headers).status_code == 403

            # 4. Admin login sets short-lived session + HttpOnly cookie; wrong password fails
            assert client.post("/api/admin/login", json={"username": "admin", "password": "BadPassword!99"}).status_code == 401
            r_adm = client.post("/api/admin/login", json={"username": "admin", "password": admin_pwd})
            assert r_adm.status_code == 200
            adm_tok = r_adm.json()["access_token"]
            adm_headers = {"Authorization": f"Bearer {adm_tok}"}
            assert "omni_admin_session" in r_adm.cookies

            # 4b. Admin live SSE stream ticket & real-time notification queue
            assert client.post("/api/admin/events/stream-ticket", headers=u_headers).status_code == 403
            r_tkt = client.post("/api/admin/events/stream-ticket", headers=adm_headers)
            assert r_tkt.status_code == 200
            assert "ticket" in r_tkt.json()

            q_adm = main.sse_manager.subscribe_admin()
            try:
                main.sse_manager.notify_admin_sync("feedback", "created")
                evt = q_adm.get_nowait()
                assert evt["event"] == "admin_sync"
                assert evt["data"]["domain"] == "feedback"
                assert q_adm.empty()  # zero duplicate events
            finally:
                main.sse_manager.unsubscribe_admin(q_adm)

            # 5. Overview metrics, activity, and modules reflect real DB data
            r_met = client.get("/api/admin/metrics", headers=adm_headers)
            assert r_met.status_code == 200
            met = r_met.json()
            assert met["total_users"] >= 1
            assert met["online_users"] >= 1
            assert met["unread_feedback"] >= 1

            r_act = client.get("/api/admin/activity?page=1&page_size=5", headers=adm_headers)
            assert r_act.status_code == 200
            act_data = r_act.json()
            assert any(ou["email"] == user_email for ou in act_data["online_users"])
            assert act_data["page"] == 1 and act_data["page_size"] == 5 and "total_pages" in act_data

            r_aud = client.get("/api/admin/governance-audit?page=1&page_size=5", headers=adm_headers)
            assert r_aud.status_code == 200
            aud_data = r_aud.json()
            assert aud_data["page"] == 1 and aud_data["page_size"] == 5 and "total_pages" in aud_data

            r_mod = client.get("/api/admin/modules", headers=adm_headers)
            assert r_mod.status_code == 200
            assert len(r_mod.json()["modules"]) == 7

            # 6. User search, filter, pagination, and detail inspection (no password_hash/api_token leaked)
            r_search = client.get(f"/api/admin/users?search={u.id}&page=1&page_size=10", headers=adm_headers)
            assert r_search.status_code == 200
            assert "total_pages" in r_search.json()
            assert any(item["id"] == u.id and item["is_online"] is True for item in r_search.json()["users"])

            # 6b. Inactivity > 2 minutes marks user offline automatically
            u_db = db.query(User).filter(User.id == u.id).first()
            u_db.last_seen_at = datetime.utcnow() - timedelta(seconds=150)
            db.commit()
            r_act_stale = client.get("/api/admin/activity", headers=adm_headers)
            assert r_act_stale.status_code == 200
            assert not any(ou["email"] == user_email for ou in r_act_stale.json()["online_users"])
            assert client.post("/api/auth/heartbeat", headers=u_headers).status_code == 200

            r_det = client.get(f"/api/admin/users/{u.id}", headers=adm_headers)
            assert r_det.status_code == 200
            det = r_det.json()
            assert "password_hash" not in det and "api_token" not in det
            assert any(f["id"] == created_fb_id for f in det["feedback"])

            # 7. Admin feedback triage + pagination: unread -> read -> resolved -> delete
            r_afb = client.get(f"/api/admin/feedback?read=unread&search={suffix}&page=1&page_size=10", headers=adm_headers)
            assert r_afb.status_code == 200
            assert "total_pages" in r_afb.json()
            assert any(f["id"] == created_fb_id for f in r_afb.json()["feedback"])

            r_res = client.patch(f"/api/admin/feedback/{created_fb_id}", headers=adm_headers, json={"status": "Resolved", "is_read": True, "admin_notes": "Verified in E2E"})
            assert r_res.status_code == 200
            assert r_res.json()["feedback"]["status"] == "Resolved"
            assert r_res.json()["feedback"]["is_read"] is True

            r_del_fb = client.delete(f"/api/admin/feedback/{created_fb_id}", headers=adm_headers)
            assert r_del_fb.status_code == 200
            created_fb_id = None

            # 8. Admin logout revokes admin session WITHOUT breaking normal user's session
            r_adm_out = client.post("/api/admin/logout", headers=adm_headers)
            assert r_adm_out.status_code == 200
            assert client.get("/api/admin/metrics", headers=adm_headers).status_code == 401
            assert client.get("/api/history", headers=u_headers).status_code == 200

            # 9. Normal user logout marks them offline
            assert client.post("/auth/logout", headers=u_headers).status_code == 200
            db.expire_all()
            u_refreshed = db.query(User).filter(User.id == u.id).first()
            assert u_refreshed.last_seen_at is None
    finally:
        main.REAUTH_FAILED_ATTEMPTS.clear()
        _clear_rate_limits()
        if created_fb_id:
            db.query(UserFeedback).filter(UserFeedback.feedback_uid == created_fb_id).delete()
        db.query(RevokedToken).filter(RevokedToken.user_id == u.id).delete()
        db.query(UserSetting).filter(UserSetting.user_id == u.id).delete()
        db.query(AuditLog).filter(AuditLog.actor_email == user_email).delete()
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()
