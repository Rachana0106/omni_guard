"""
Regression tests for Admin Authentication, Token Renewal, and Single-Admin Consolidation.
"""

import os
import sys
from datetime import timedelta

from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BACKEND_DIR, ".env"), override=True)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from main import app  # noqa: E402
from database import SessionLocal  # noqa: E402
from models import AdminCredential, EndpointAgent, User  # noqa: E402
from security import create_access_token, hash_password  # noqa: E402

client = TestClient(app)


def test_single_admin_consolidation_and_auth():
    init_pwd = os.getenv("OMNI_ADMIN_INITIAL_PASSWORD")
    assert init_pwd, "OMNI_ADMIN_INITIAL_PASSWORD must be configured in .env"

    db = SessionLocal()
    orig_user_hash = None
    orig_cred_hash = None
    orig_cred_temp = None
    admin_id = None
    cred_id = None
    try:
        admins = db.query(User).filter(User.role == "admin").all()
        assert len(admins) == 1
        assert admins[0].email == "admin@omni-guard.local"
        assert admins[0].name == "admin"
        admin_id = admins[0].id
        orig_user_hash = admins[0].password_hash

        # Legacy accounts deactivated / demoted and existing data preserved
        hasti = db.query(User).filter(User.email == "hasti@omni-guard.local").first()
        ridhish = db.query(User).filter(User.email == "ridhish@omni-guard.local").first()
        assert hasti is None or (hasti.role == "user" and hasti.account_status == "deactivated")
        assert ridhish is None or (ridhish.role == "user" and ridhish.account_status == "deactivated")

        google_user = db.query(User).filter(User.email == "rachanamakwana204@gmail.com").first()
        assert google_user is not None
        assert google_user.role == "user"
        assert google_user.auth_provider == "google"
        # Existing endpoint agent data preserved
        agent = db.query(EndpointAgent).filter(EndpointAgent.user_id == google_user.id).first()
        assert agent is not None

        # Isolate test fixture: temporarily ensure initial password & temporary flag, then restore in finally
        temp_hash = hash_password(init_pwd)
        admins[0].password_hash = temp_hash
        cred = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
        if cred:
            cred_id = cred.id
            orig_cred_hash = cred.password_hash
            orig_cred_temp = cred.is_temporary
            cred.password_hash = temp_hash
            cred.is_temporary = 1
        db.commit()
    finally:
        db.close()

    try:
        # 1. Incorrect password rejected
        bad_login = client.post("/api/admin/login", json={"username": "admin", "password": "WrongPassword!99"})
        assert bad_login.status_code == 401

        # 2. Valid login as 'admin' with initial password
        ok_login = client.post("/api/admin/login", json={"username": "admin", "password": init_pwd})
        assert ok_login.status_code == 200, ok_login.text
        login_data = ok_login.json()
        assert login_data["admin"]["name"] == "admin"
        assert login_data["require_password_change"] is True
        token = login_data["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 3. Admin API sections accessible
        for ep in (
            "/api/admin/users",
            "/api/admin/engines",
            "/api/admin/governance-audit",
            "/api/admin/metrics",
            "/api/admin/endpoint-agents",
            "/api/admin/database/stats",
        ):
            r = client.get(ep, headers=headers)
            assert r.status_code == 200, f"{ep} failed: {r.status_code} {r.text}"

        # 4. Session renewal works
        r_ref = client.post("/api/admin/refresh", headers=headers)
        assert r_ref.status_code == 200
        assert r_ref.json()["access_token"]

        # 5. Expired token rejected with 401
        expired_tok = create_access_token(
            {"sub": str(login_data["admin"]["id"]), "email": "admin@omni-guard.local", "role": "admin"},
            expires_delta=timedelta(seconds=-10),
        )
        r_exp = client.get("/api/admin/users", headers={"Authorization": f"Bearer {expired_tok}"})
        assert r_exp.status_code == 401

        # 6. Non-admin / demoted user rejected with 403
        user_tok = create_access_token({"sub": "1", "email": "rachanamakwana204@gmail.com", "role": "user"})
        r_non = client.get("/api/admin/users", headers={"Authorization": f"Bearer {user_tok}"})
        assert r_non.status_code == 403
    finally:
        restore_db = SessionLocal()
        try:
            if admin_id is not None and orig_user_hash is not None:
                a_row = restore_db.query(User).filter(User.id == admin_id).first()
                if a_row:
                    a_row.password_hash = orig_user_hash
            if cred_id is not None and orig_cred_hash is not None:
                c_row = restore_db.query(AdminCredential).filter(AdminCredential.id == cred_id).first()
                if c_row:
                    c_row.password_hash = orig_cred_hash
                    c_row.is_temporary = orig_cred_temp
            restore_db.commit()
        finally:
            restore_db.close()
