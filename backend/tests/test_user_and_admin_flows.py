import os
import sys
import uuid
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import SessionLocal
from models import User, UserSetting, SecurityScan, AuditLog
from security import create_access_token, hash_password


@pytest.fixture
def flow_cleanup():
    emails = []
    yield emails
    db = SessionLocal()
    try:
        users = db.query(User).filter(User.email.in_(emails)).all()
        ids = [u.id for u in users]
        if ids:
            db.query(SecurityScan).filter(SecurityScan.user_id.in_(ids)).delete(synchronize_session=False)
            db.query(AuditLog).filter(AuditLog.actor_user_id.in_(ids)).delete(synchronize_session=False)
            db.query(UserSetting).filter(UserSetting.user_id.in_(ids)).delete(synchronize_session=False)
            db.query(User).filter(User.id.in_(ids)).delete(synchronize_session=False)
            db.commit()
    finally:
        db.close()


def test_complete_user_a_user_b_and_admin_flows(flow_cleanup):
    main.AUTH_RATE_LIMITS.clear()
    suffix = uuid.uuid4().hex[:8]
    email_a = f"flow_a_{suffix}@example.com"
    email_b = f"flow_b_{suffix}@example.com"
    email_adm = f"flow_adm_{suffix}@example.com"
    flow_cleanup.extend([email_a, email_b, email_adm])

    with TestClient(main.app) as client:
        # ---------------------------------------------------------
        # USER A: Register, verify, login, scan, persist, re-login
        # ---------------------------------------------------------
        r_sig_a = client.post("/auth/signup", json={
            "name": "Operator Alpha",
            "email": email_a,
            "password": "SecureKeyA!2026",
        })
        assert r_sig_a.status_code == 200
        code_a = main.EMAIL_VERIFICATION_CODES[email_a]["code"]
        assert client.post("/auth/verify-email", json={"email": email_a, "code": code_a}).status_code == 200

        r_log_a = client.post("/auth/login", json={"email": email_a, "password": "SecureKeyA!2026"})
        assert r_log_a.status_code == 200
        token_a = r_log_a.json()["access_token"]
        headers_a = {"Authorization": f"Bearer {token_a}"}

        r_me_a = client.get("/auth/me", headers=headers_a)
        assert r_me_a.status_code == 200
        user_a_id = r_me_a.json()["id"]
        assert r_me_a.json()["email"] == email_a

        # Perform Web scan as User A
        r_scan = client.post("/api/telemetry/web-scan", headers=headers_a, json={
            "url": "https://paypal-security-verify.xyz/login"
        })
        assert r_scan.status_code == 200
        scan_a_id = r_scan.json()["scan_id"]
        assert isinstance(scan_a_id, int)

        # Simulate logout & re-login -> User A's data persists
        r_relog_a = client.post("/auth/login", json={"email": email_a, "password": "SecureKeyA!2026"})
        assert r_relog_a.status_code == 200
        headers_a2 = {"Authorization": f"Bearer {r_relog_a.json()['access_token']}"}
        assert client.get("/api/dashboard/summary", headers=headers_a2).json()["totalScans"] == 1
        hist_logs = client.get("/api/history?module=web_protection", headers=headers_a2).json()["logs"]
        assert any(l.get("scan_id") == scan_a_id for l in hist_logs)
        assert len(client.get("/api/history", headers=headers_a2).json()["logs"]) >= 1
        assert len(client.get("/api/reports/scans", headers=headers_a2).json()["reports"]) == 1

        # ---------------------------------------------------------
        # USER B: Register, login, verify empty state & strict isolation
        # ---------------------------------------------------------
        r_sig_b = client.post("/auth/signup", json={
            "name": "Operator Beta",
            "email": email_b,
            "password": "SecureKeyB!2026",
        })
        assert r_sig_b.status_code == 200
        code_b = main.EMAIL_VERIFICATION_CODES[email_b]["code"]
        assert client.post("/auth/verify-email", json={"email": email_b, "code": code_b}).status_code == 200

        r_log_b = client.post("/auth/login", json={"email": email_b, "password": "SecureKeyB!2026"})
        assert r_log_b.status_code == 200
        headers_b = {"Authorization": f"Bearer {r_log_b.json()['access_token']}"}

        assert client.get("/api/dashboard/summary", headers=headers_b).json()["totalScans"] == 0
        assert client.get("/api/history?module=web_protection", headers=headers_b).json()["logs"] == []
        assert all(
            item["module"] == "other" and item["activity_type"] == "auth_login"
            for item in client.get("/api/history", headers=headers_b).json()["logs"]
        )
        assert client.get("/api/reports/scans", headers=headers_b).json()["reports"] == []

        # Unauthorized cross-user access denied
        assert client.get(f"/api/reports/scans/{scan_a_id}", headers=headers_b).status_code == 404
        assert client.get(f"/api/security/scans/{scan_a_id}", headers=headers_b).status_code == 404

        # Ordinary user denied admin endpoints
        assert client.get("/api/admin/users", headers=headers_b).status_code == 403
        assert client.get("/api/admin/metrics", headers=headers_b).status_code == 403
        assert client.post("/api/admin/user/role", headers=headers_b, json={
            "user_id": user_a_id, "new_role": "admin"
        }).status_code == 403

        # ---------------------------------------------------------
        # ADMIN FLOW: Verify unified single-admin role, feedback & chat
        # ---------------------------------------------------------
        db = SessionLocal()
        try:
            authorized_emails = [
                "admin@omni-guard.local",
            ]
            adm_tokens = {}
            for adm_email in authorized_emails:
                adm = db.query(User).filter(User.email == adm_email).first()
                assert adm is not None and adm.role == "admin"
                adm_tokens[adm_email] = create_access_token({"sub": str(adm.id), "email": adm.email, "role": "admin"})
        finally:
            db.close()

        # Verify the authorized admin can access unified Admin endpoints
        for adm_email, tok in adm_tokens.items():
            assert client.get("/api/admin/metrics", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
            r_roles = client.get("/api/admin/roles", headers={"Authorization": f"Bearer {tok}"})
            assert r_roles.status_code == 200
            assert set(r_roles.json()["roles"]) == {"Admin", "User"}

        # Verify normal user cannot access admin feedback or user management
        assert client.get("/api/admin/feedback", headers=headers_a).status_code == 403
        assert client.get("/api/admin/users", headers=headers_a).status_code == 403

        headers_adm = {"Authorization": f"Bearer {adm_tokens['admin@omni-guard.local']}"}
        r_users = client.get("/api/admin/users", headers=headers_adm)
        assert r_users.status_code == 200
        assert any(u["email"] == email_a for u in r_users.json()["users"])

        r_det = client.get(f"/api/admin/users/{user_a_id}", headers=headers_adm)
        assert r_det.status_code == 200
        det_json = r_det.json()
        assert (det_json.get("user", det_json))["email"] == email_a

        # Normal user cannot be promoted to Admin (only the authorized admin account)
        r_promote_block = client.post("/api/admin/user/role", headers=headers_adm, json={
            "user_id": user_a_id,
            "new_role": "Admin",
            "actor_email": "admin@omni-guard.local",
        })
        assert r_promote_block.status_code == 403

        # Standard User role update succeeds
        r_role = client.post("/api/admin/user/role", headers=headers_adm, json={
            "user_id": user_a_id,
            "new_role": "User",
            "actor_email": "admin@omni-guard.local",
        })
        assert r_role.status_code == 200

        # Feedback submission by User A, per-user isolation, and Admin status triage
        r_fb = client.post("/api/feedback", headers=headers_a, json={
            "category": "AI Chatbot Feedback",
            "subject": "Follow-up context works great",
            "rating": 5,
            "message": "Tested chatbot follow-ups and theme toggle.",
        })
        assert r_fb.status_code == 200
        fb_id = r_fb.json()["feedback"]["id"]
        assert len(client.get("/api/feedback/my", headers=headers_a).json()["feedback"]) >= 1
        assert all(f["id"] != fb_id for f in client.get("/api/feedback/my", headers=headers_b).json()["feedback"])

        r_fb_upd = client.patch(f"/api/admin/feedback/{fb_id}", headers=headers_adm, json={"status": "Resolved"})
        assert r_fb_upd.status_code == 200
        assert r_fb_upd.json()["feedback"]["status"] == "Resolved"

        # Chatbot endpoint check
        r_chat = client.post("/api/chat", headers=headers_a, json={
            "message": "How does OMNI-GUARD detect phishing URLs?",
            "history": [],
            "page_context": {"page": "Web Protection", "route": "/web-protection"},
        })
        assert r_chat.status_code == 200
        assert len(r_chat.json()["reply"]) > 20

        r_stat = client.post("/api/admin/user/status", headers=headers_adm, json={
            "user_id": user_a_id,
            "status": "suspended",
            "actor_email": "rachanamakwana204@gmail.com",
        })
        assert r_stat.status_code == 200

        r_audit = client.get("/api/admin/governance-audit", headers=headers_adm)
        assert r_audit.status_code == 200
