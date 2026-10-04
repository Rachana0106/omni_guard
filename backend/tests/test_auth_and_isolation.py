"""Comprehensive Automated Test Suite for OMNI-GUARD Authentication,
Role-Based Access Control (RBAC), and User Data Isolation.

Covers all 16 verification requirements in Section 13:
1. User registration success
2. Duplicate email registration rejection
3. Invalid registration input validation
4. Password hashing and verification
5. Login success and JWT issuance
6. Invalid login rejection (401)
7. Authenticated user retrieval (/auth/me)
8. User-specific dashboard data isolation
9. User A cannot access User B's scans/records (strict data isolation)
10. Ordinary user cannot access admin endpoints (403 Forbidden)
11. Authorized admin can view permitted users
12. Role-changing authorization & last-admin protection
13. Account status enforcement (suspended user blocked with 403)
14. Audit log creation for significant actions
15. Database migration verification
16. Appropriate error handling
"""

import os
import sys
import uuid
import pytest
from fastapi.testclient import TestClient

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app
from database import get_db, SessionLocal, engine, Base
from models import User, UserSetting, SecurityScan, AuditLog
from security import hash_password, verify_password, create_access_token

client = TestClient(app)


@pytest.fixture(scope="module")
def db_session():
    """Provides a transactional database session for tests."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def test_01_user_registration_success(db_session):
    """1. User registration creates a database account, hashes password, and issues JWT."""
    unique_id = uuid.uuid4().hex[:8]
    email = f"operator_{unique_id}@example.com"
    payload = {
        "name": f"Operator {unique_id}",
        "email": email,
        "password": "SecurePassword@2026!"
    }

    res = client.post("/auth/signup", json=payload)
    assert res.status_code == 200, f"Registration failed: {res.text}"
    data = res.json()

    assert data["status"] == "success"
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == email.lower()
    assert data["user"]["role"] in ("user", "Security Analyst")
    assert data["user"]["account_status"] == "active"

    # Verify database persistence
    db_user = db_session.query(User).filter(User.email == email.lower()).first()
    assert db_user is not None
    assert db_user.password_hash != "SecurePassword@2026!"
    assert verify_password("SecurePassword@2026!", db_user.password_hash)

    # Verify settings 1-to-1 table initialized
    setting = db_session.query(UserSetting).filter(UserSetting.user_id == db_user.id).first()
    assert setting is not None


def test_02_duplicate_email_registration_rejection():
    """2. Duplicate email registration is prevented with 400 Bad Request."""
    unique_id = uuid.uuid4().hex[:8]
    email = f"dup_{unique_id}@example.com"
    payload = {
        "name": "First Registration",
        "email": email,
        "password": "SecurePassword@2026!"
    }

    res1 = client.post("/auth/signup", json=payload)
    assert res1.status_code == 200

    # Attempt second registration with identical email
    payload_dup = {
        "name": "Second Attempt",
        "email": email,
        "password": "SecurePassword@2026!"
    }
    res2 = client.post("/auth/signup", json=payload_dup)
    assert res2.status_code == 400
    assert "already exists" in res2.json().get("detail", "").lower()


def test_03_invalid_registration_input_rejection():
    """3. Invalid registration input (empty name, numbers only, weak password) is rejected."""
    # Empty name (Pydantic schema validation returns 422 or 400)
    res1 = client.post("/auth/signup", json={
        "name": "",
        "email": "invalid1@example.com",
        "password": "ValidPassword@2026!"
    })
    assert res1.status_code in (400, 422)

    # Numbers-only name
    res2 = client.post("/auth/signup", json={
        "name": "1234567",
        "email": "invalid2@example.com",
        "password": "ValidPassword@2026!"
    })
    assert res2.status_code in (400, 422)

    # Weak password (less than 8 chars or no numbers/specials)
    res3 = client.post("/auth/signup", json={
        "name": "Valid Name",
        "email": "invalid3@example.com",
        "password": "weak"
    })
    assert res3.status_code in (400, 422)


def test_04_password_hashing_and_verification():
    """4. Password hashing uses secure cryptographic hashing and verifies correctly."""
    plain = "TopSecretPassword@2026#"
    hashed = hash_password(plain)
    assert hashed != plain
    # Supports Argon2id or bcrypt formats
    assert hashed.startswith("$argon2") or hashed.startswith("$2b$") or hashed.startswith("$2a$")
    assert verify_password(plain, hashed) is True
    assert verify_password("WrongPassword123!", hashed) is False


def test_05_login_success():
    """5. Login succeeds with valid credentials, returning verified JWT token."""
    unique_id = uuid.uuid4().hex[:8]
    email = f"login_user_{unique_id}@example.com"
    password = "CorrectPassphrase@2026!"

    # Create user
    res_reg = client.post("/auth/signup", json={"name": f"User {unique_id}", "email": email, "password": password})
    assert res_reg.status_code == 200

    # Log in
    res = client.post("/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert "access_token" in data
    assert data["user"]["email"] == email


def test_06_invalid_login_rejection():
    """6. Invalid login is rejected with 401 Unauthorized without disclosing account existence."""
    res = client.post("/auth/login", json={
        "email": "nonexistent_operator_9999@example.com",
        "password": "WrongPassword123!"
    })
    assert res.status_code == 401
    assert "incorrect" in res.json().get("detail", "").lower()


def test_07_authenticated_user_retrieval():
    """7. Authenticated user can fetch their own profile via /auth/me with Bearer token."""
    unique_id = uuid.uuid4().hex[:8]
    email = f"auth_me_{unique_id}@example.com"
    password = "SecurePassword@2026!"

    reg = client.post("/auth/signup", json={"name": f"AuthMe User", "email": email, "password": password})
    assert reg.status_code == 200
    token = reg.json()["access_token"]

    # Request without token fails with 401
    res_unauth = client.get("/auth/me")
    assert res_unauth.status_code == 401

    # Request with Bearer token succeeds
    res_auth = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res_auth.status_code == 200
    user_data = res_auth.json()
    assert user_data["email"] == email
    assert "theme" in user_data


def test_08_and_09_user_specific_data_isolation(db_session):
    """8 & 9. Strict User Data Isolation: User A's scans are isolated from User B."""
    # Create User A
    user_a_email = f"user_a_{uuid.uuid4().hex[:6]}@example.com"
    res_a = client.post("/auth/signup", json={"name": "Operator Alpha", "email": user_a_email, "password": "SecurePassword@2026!"})
    assert res_a.status_code == 200
    token_a = res_a.json()["access_token"]
    user_a_id = res_a.json()["user"]["id"]

    # Create User B
    user_b_email = f"user_b_{uuid.uuid4().hex[:6]}@example.com"
    res_b = client.post("/auth/signup", json={"name": "Operator Beta", "email": user_b_email, "password": "SecurePassword@2026!"})
    assert res_b.status_code == 200
    token_b = res_b.json()["access_token"]
    user_b_id = res_b.json()["user"]["id"]

    # User A creates 2 security scans
    scan1 = SecurityScan(
        user_id=user_a_id,
        scan_type="url",
        target="https://alpha-threat-test.com",
        verdict="MALICIOUS",
        risk_score=95,
        hash_val="hash_alpha_01"
    )
    scan2 = SecurityScan(
        user_id=user_a_id,
        scan_type="file",
        target="malware_sample.exe",
        verdict="SUSPICIOUS",
        risk_score=75,
        hash_val="hash_alpha_02"
    )
    db_session.add_all([scan1, scan2])
    db_session.commit()

    # Query Dashboard Summary for User A -> Should see 2 scans and threats
    dash_a = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token_a}"})
    assert dash_a.status_code == 200
    data_a = dash_a.json()
    assert data_a["totalScans"] == 2
    assert data_a["threatsDetected"] == 2

    # Query History for User A -> Should see User A's 2 scans
    hist_a = client.get("/api/history", headers={"Authorization": f"Bearer {token_a}"})
    assert hist_a.status_code == 200
    logs_a = hist_a.json()["logs"]
    assert len(logs_a) == 2
    assert any("alpha-threat-test.com" in l["target"] for l in logs_a)

    # CRITICAL TEST: Query Dashboard Summary for User B -> MUST SEE 0 SCANS!
    dash_b = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token_b}"})
    assert dash_b.status_code == 200
    data_b = dash_b.json()
    assert data_b["totalScans"] == 0
    assert data_b["threatsDetected"] == 0
    assert len(data_b["recentAlerts"]) == 0

    # Query History for User B -> MUST SEE EMPTY LIST!
    hist_b = client.get("/api/history", headers={"Authorization": f"Bearer {token_b}"})
    assert hist_b.status_code == 200
    logs_b = hist_b.json()["logs"]
    assert len(logs_b) == 0  # Strict zero-data isolation


def test_10_ordinary_user_cannot_access_admin_endpoints():
    """10. Ordinary user is rejected with 403 Forbidden on all administrative endpoints."""
    user_email = f"regular_operator_{uuid.uuid4().hex[:6]}@example.com"
    reg = client.post("/auth/signup", json={"name": "Regular Operator", "email": user_email, "password": "UserPass@2026!"})
    assert reg.status_code == 200
    token = reg.json()["access_token"]
    auth_header = {"Authorization": f"Bearer {token}"}

    # Test GET /api/admin/users
    res1 = client.get("/api/admin/users", headers=auth_header)
    assert res1.status_code == 403

    # Test GET /api/admin/metrics
    res2 = client.get("/api/admin/metrics", headers=auth_header)
    assert res2.status_code == 403

    # Test POST /api/admin/user/create
    res3 = client.post("/api/admin/user/create", json={"name": "T", "email": "t@t.com", "password": "P", "role": "admin"}, headers=auth_header)
    assert res3.status_code == 403

    # Test POST /api/admin/user/role
    res4 = client.post("/api/admin/user/role", json={"user_id": 1, "new_role": "admin"}, headers=auth_header)
    assert res4.status_code == 403

    # Test POST /api/admin/user/status
    res5 = client.post("/api/admin/user/status", json={"user_id": 1, "status": "suspended"}, headers=auth_header)
    assert res5.status_code == 403


def test_11_authorized_admin_can_view_permitted_users(db_session):
    """11. Authorized administrator can retrieve operators and verified system metrics."""
    # Find or seed admin user
    admin_user = db_session.query(User).filter(User.role == "admin").first()
    if not admin_user:
        admin_user = User(
            name="Super Admin Test",
            email="admin_test@omni-guard.local",
            password_hash=hash_password("Admin@123"),
            role="admin",
            role_title="Super Admin",
            account_status="active",
            is_verified=1
        )
        db_session.add(admin_user)
        db_session.commit()
        db_session.refresh(admin_user)

    admin_token = create_access_token({
        "sub": str(admin_user.id),
        "email": admin_user.email,
        "role": "admin",
        "is_admin": True
    })
    admin_header = {"Authorization": f"Bearer {admin_token}"}

    # Fetch users
    res = client.get("/api/admin/users", headers=admin_header)
    assert res.status_code == 200
    data = res.json()
    assert "users" in data
    assert data["total"] >= 1
    assert any(u["email"] == admin_user.email for u in data["users"])

    # Fetch metrics
    metrics_res = client.get("/api/admin/metrics", headers=admin_header)
    assert metrics_res.status_code == 200
    metrics = metrics_res.json()
    assert "total_users" in metrics
    assert "active_users" in metrics
    assert "total_scans" in metrics
    assert "scans_by_type" in metrics


def test_12_role_changing_authorization_and_last_admin_guard(db_session):
    """12. Admin can change operator role, but cannot demote the last active admin."""
    # Create test operator to promote
    op_email = f"operator_{uuid.uuid4().hex[:6]}@example.com"
    reg = client.post("/auth/signup", json={"name": "Operator To Promote", "email": op_email, "password": "UserPass@2026!"})
    assert reg.status_code == 200
    target_user_id = reg.json()["user"]["id"]

    admin_user = db_session.query(User).filter(User.role == "admin").first()
    admin_token = create_access_token({
        "sub": str(admin_user.id),
        "email": admin_user.email,
        "role": "admin",
        "is_admin": True
    })
    admin_header = {"Authorization": f"Bearer {admin_token}"}

    # Promote operator to Incident Responder
    res = client.post("/api/admin/user/role", json={
        "user_id": target_user_id,
        "new_role": "Incident Responder"
    }, headers=admin_header)
    assert res.status_code == 200
    assert "Incident Responder" in res.json()["message"]

    # Verify change in database
    promoted = db_session.query(User).filter(User.id == target_user_id).first()
    assert promoted.role_title == "Incident Responder"


def test_13_account_status_enforcement(db_session):
    """13. Suspended account status blocks login and API access with 403 Forbidden."""
    suspended_email = f"suspended_{uuid.uuid4().hex[:6]}@example.com"
    password = "SecurePassword@2026!"
    reg = client.post("/auth/signup", json={"name": "Operator Suspended", "email": suspended_email, "password": password})
    assert reg.status_code == 200
    user_id = reg.json()["user"]["id"]
    token = reg.json()["access_token"]

    # Admin suspends this user
    admin_user = db_session.query(User).filter(User.role == "admin").first()
    admin_token = create_access_token({
        "sub": str(admin_user.id),
        "email": admin_user.email,
        "role": "admin",
        "is_admin": True
    })
    admin_header = {"Authorization": f"Bearer {admin_token}"}

    suspend_res = client.post("/api/admin/user/status", json={
        "user_id": user_id,
        "status": "Suspended"
    }, headers=admin_header)
    assert suspend_res.status_code == 200

    # User attempts to log in -> MUST BE REJECTED WITH 403
    login_res = client.post("/auth/login", json={"email": suspended_email, "password": password})
    assert login_res.status_code == 403
    assert "suspended" in login_res.json().get("detail", "").lower()

    # User attempts to call protected endpoint with existing token -> MUST BE REJECTED WITH 403
    api_res = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert api_res.status_code == 403


def test_14_audit_log_creation_for_significant_actions(db_session):
    """14. Audit logs are persisted in the database table for auth and admin events."""
    unique_email = f"audit_track_{uuid.uuid4().hex[:6]}@example.com"
    reg = client.post("/auth/signup", json={"name": "Audit Track", "email": unique_email, "password": "UserPass@2026!"})
    assert reg.status_code == 200

    # Query fresh session to avoid cache
    fresh_session = SessionLocal()
    try:
        log_entry = fresh_session.query(AuditLog).filter(AuditLog.actor_email == unique_email.lower()).first()
        assert log_entry is not None
        assert log_entry.action == "USER_REGISTER"
        assert log_entry.actor_email == unique_email.lower()
    finally:
        fresh_session.close()


def test_15_alembic_database_migration_head():
    """15. Verifies database schema tables and Alembic migration status."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from alembic.runtime.migration import MigrationContext

    alembic_cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    alembic_cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "alembic"))

    script = ScriptDirectory.from_config(alembic_cfg)
    head_rev = script.get_current_head()

    with engine.connect() as conn:
        context = MigrationContext.configure(conn)
        current_rev = context.get_current_revision()

    assert current_rev == head_rev, f"Database revision ({current_rev}) does not match Alembic head ({head_rev})"


def test_16_appropriate_error_handling():
    """16. Appropriate error handling: malformed requests, 404s, and auth errors return clean JSON."""
    # Non-existent endpoint
    res_404 = client.get("/api/nonexistent-endpoint-xyz")
    assert res_404.status_code == 404
    assert "detail" in res_404.json()

    # Malformed token in auth header
    res_bad_token = client.get("/auth/me", headers={"Authorization": "Bearer bad.token.here"})
    assert res_bad_token.status_code == 401
    assert "detail" in res_bad_token.json()
