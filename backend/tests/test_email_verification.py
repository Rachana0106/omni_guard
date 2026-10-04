import os
import sys
import uuid
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app, EMAIL_VERIFICATION_CODES
from database import SessionLocal
from models import User

client = TestClient(app)

@pytest.fixture(scope="module")
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def test_email_verification_flow(db_session):
    unique_id = uuid.uuid4().hex[:8]
    email = f"operator_{unique_id}@example.com"
    password = "CyberShield@2026!"
    name = f"Alex Mercer {unique_id}"

    # 1. Signup creates unverified user and generates verification code
    res = client.post("/auth/signup", json={"name": name, "email": email, "password": password})
    assert res.status_code == 200, f"Signup failed: {res.text}"
    data = res.json()
    assert data["requires_verification"] is True
    assert data["user"]["is_verified"] == 0

    # Verification code should be generated in memory
    assert email in EMAIL_VERIFICATION_CODES
    code1 = EMAIL_VERIFICATION_CODES[email]["code"]
    assert len(code1) == 6

    # 2. Login before verification indicates pending verification and dispatches fresh code
    login_res = client.post("/auth/login", json={"email": email, "password": password})
    assert login_res.status_code == 200
    login_data = login_res.json()
    assert login_data.get("requires_verification") is True

    # 3. Invalid verification code fails
    verify_fail = client.post("/auth/verify-email", json={"email": email, "code": "000000"})
    assert verify_fail.status_code == 400

    # 4. Correct verification code (the latest one dispatched to user) succeeds and verifies user
    latest_code = EMAIL_VERIFICATION_CODES[email]["code"]
    verify_ok = client.post("/auth/verify-email", json={"email": email, "code": latest_code})
    assert verify_ok.status_code == 200
    verify_data = verify_ok.json()
    assert verify_data["status"] == "success"
    assert verify_data["user"]["is_verified"] == 1
    assert "access_token" in verify_data

    # User in database should now be verified
    db_user = db_session.query(User).filter(User.email == email).first()
    assert db_user.is_verified == 1

    # 5. Login after verification succeeds directly
    login_after = client.post("/auth/login", json={"email": email, "password": password})
    assert login_after.status_code == 200
    login_after_data = login_after.json()
    assert login_after_data["status"] == "success"
    assert "access_token" in login_after_data

    # 6. Resend verification on already-verified user
    resend_res = client.post("/auth/resend-verification", json={"email": email})
    assert resend_res.status_code == 200
    assert resend_res.json()["status"] == "already_verified"
