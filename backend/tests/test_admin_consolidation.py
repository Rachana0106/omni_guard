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
from models import EndpointAgent, User  # noqa: E402
from security import create_access_token  # noqa: E402

client = TestClient(app)


def test_single_admin_consolidation_and_auth():
    init_pwd = os.getenv("OMNI_ADMIN_INITIAL_PASSWORD")
    assert init_pwd, "OMNI_ADMIN_INITIAL_PASSWORD must be configured in .env"

    db = SessionLocal()
    try:
        admins = db.query(User).filter(User.role == "admin").all()
        assert len(admins) == 1
        assert admins[0].email == "admin@omni-guard.local"
        assert admins[0].name == "admin"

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
    finally:
        db.close()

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
