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
from models import AuditLog, AuthRateLimitBucket, AuthVerificationCode, RevokedToken, User, UserSetting
from security import JWT_ALGORITHM, JWT_SECRET_KEY, hash_password


def _clear_rate_limits():
    db = SessionLocal()
    try:
        db.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == "auth:testclient").delete()
        db.commit()
    finally:
        db.close()


def test_global_admin_access_rbac_block_unblock_audit_and_expiry(monkeypatch):
    Base.metadata.create_all(bind=engine)
    main.REAUTH_FAILED_ATTEMPTS.clear()
    _clear_rate_limits()
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    user_email = f"norm_admin_test_{suffix}@example.com"
    user_pwd = "NormalUser!2026"
    admin_pwd = "TestAdminVerify!2026"

    # Keep real admin credentials in omni_guard.db untouched while testing real admin auth pipeline
    orig_verify = main.verify_password
    monkeypatch.setattr(
        main,
        "verify_password",
        lambda plain, hashed: True if plain == admin_pwd else orig_verify(plain, hashed),
    )

    norm_user = User(
        name=f"Normal User {suffix}",
        email=user_email,
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password(user_pwd),
    )
    db.add(norm_user)
    db.commit()
    db.refresh(norm_user)

    try:
        with TestClient(main.app) as client:
            # Normal user logs in
            r_u_login = client.post("/auth/login", json={"email": user_email, "password": user_pwd})
            assert r_u_login.status_code == 200
            u_tok = r_u_login.json()["access_token"]
            u_headers = {"Authorization": f"Bearer {u_tok}"}

            # Scenario 3 & 11: Normal user cannot enter Admin Dashboard or call admin APIs directly
            assert client.get("/api/admin/users", headers=u_headers).status_code == 403
            assert client.get("/api/admin/metrics", headers=u_headers).status_code == 403
            assert client.post("/api/admin/user/status", headers=u_headers, json={
                "user_id": norm_user.id, "status": "Suspended", "actor_email": user_email
            }).status_code == 403

            # Normal user cannot use /api/admin/login with their own email
            r_u_adm = client.post("/api/admin/login", json={"username": user_email, "password": user_pwd})
            assert r_u_adm.status_code == 403

            # Scenario 4: Incorrect admin password rejected
            r_bad_adm = client.post("/api/admin/login", json={"username": "admin", "password": "WrongPassword!999"})
            assert r_bad_adm.status_code == 401

            # Scenario 5: Valid admin credentials allow access
            r_ok_adm = client.post("/api/admin/login", json={"username": "admin", "password": admin_pwd})
            assert r_ok_adm.status_code == 200, r_ok_adm.text
            adm_tok = r_ok_adm.json()["access_token"]
            adm_headers = {"Authorization": f"Bearer {adm_tok}"}

            # Scenario 6: Admin can view all registered users & metrics
            r_users = client.get("/api/admin/users", headers=adm_headers)
            assert r_users.status_code == 200
            assert any(u["email"] == user_email for u in r_users.json()["users"])
            r_metrics = client.get("/api/admin/metrics", headers=adm_headers)
            assert r_metrics.status_code == 200
            assert "total_users" in r_metrics.json()

            # Normal user cannot be promoted to Admin
            r_prom = client.post("/api/admin/user/role", headers=adm_headers, json={
                "user_id": norm_user.id, "new_role": "Admin", "actor_email": "admin@omni-guard.local"
            })
            assert r_prom.status_code == 403

            # Scenario 7 & 8: Admin blocks/suspends user -> blocked user cannot log in or access protected routes
            r_block = client.post("/api/admin/user/status", headers=adm_headers, json={
                "user_id": norm_user.id, "status": "Suspended", "actor_email": "admin@omni-guard.local"
            })
            assert r_block.status_code == 200
            assert client.get("/api/history", headers=u_headers).status_code in (401, 403)
            assert client.post("/auth/login", json={"email": user_email, "password": user_pwd}).status_code == 403

            # Scenario 9 & 10: Admin unblocks user -> unblocked user can log in again
            r_unblock = client.post("/api/admin/user/status", headers=adm_headers, json={
                "user_id": norm_user.id, "status": "Active", "actor_email": "admin@omni-guard.local"
            })
            assert r_unblock.status_code == 200
            r_u_relogin = client.post("/auth/login", json={"email": user_email, "password": user_pwd})
            assert r_u_relogin.status_code == 200
            u_tok2 = r_u_relogin.json()["access_token"]

            # Admin can revoke user sessions
            r_rev = client.post("/api/admin/user/revoke-sessions", headers=adm_headers, json={"user_id": norm_user.id})
            assert r_rev.status_code == 200
            assert client.get("/api/history", headers={"Authorization": f"Bearer {u_tok2}"}).status_code == 401

            # Scenario 12: Expired admin session cannot access dashboard
            adm_user = db.query(User).filter(User.email == "admin@omni-guard.local").first()
            expired_adm_tok = jwt.encode(
                {
                    "sub": str(adm_user.id),
                    "email": adm_user.email,
                    "role": "admin",
                    "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
                },
                JWT_SECRET_KEY,
                algorithm=JWT_ALGORITHM,
            )
            assert client.get("/api/admin/metrics", headers={"Authorization": f"Bearer {expired_adm_tok}"}).status_code == 401
            assert client.post("/api/admin/refresh", headers={"Authorization": f"Bearer {expired_adm_tok}"}).status_code == 401

            # Scenario 16: Admin actions recorded in audit logs
            r_audit = client.get("/api/admin/governance-audit", headers=adm_headers)
            assert r_audit.status_code == 200
            actions = {item["action"] for item in r_audit.json()["logs"]}
            assert "ADMIN_AUTH_FAILED" in actions
            assert "ADMIN_AUTH_SUCCESS" in actions
            assert "ACCOUNT_STATUS_CHANGE" in actions
            assert "ADMIN_REVOKE_USER_SESSIONS" in actions
    finally:
        main.REAUTH_FAILED_ATTEMPTS.clear()
        _clear_rate_limits()
        db.query(RevokedToken).filter(RevokedToken.user_id == norm_user.id).delete()
        db.query(UserSetting).filter(UserSetting.user_id == norm_user.id).delete()
        db.query(AuditLog).filter(AuditLog.actor_email == user_email).delete()
        db.query(User).filter(User.id == norm_user.id).delete()
        db.commit()
        db.close()
