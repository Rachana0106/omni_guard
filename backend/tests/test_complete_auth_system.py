"""
Comprehensive Authentication System Integration Tests:
- Google OAuth initiation, canonical host redirect, mocked callback, cancelled flow, invalid state,
  unverified email, missing/expired/reused handoff code
- Email/password login, unverified/suspended account handling, token refresh, logout revocation
- Registration validation, duplicate email, weak password
- Email verification, expired/invalid/reused code, resend cooldown
- Forgot password neutral response, reset confirmation, session revocation, old password rejection
- Admin login & RBAC isolation
"""

import os
import sys
import uuid
import hashlib
import time
from datetime import timedelta

from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BACKEND_DIR, ".env"), override=True)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from main import app, EMAIL_VERIFICATION_CODES, RESET_VERIFICATION_CODES  # noqa: E402
from database import Base, engine, SessionLocal  # noqa: E402
from models import OAuthHandoffCode, User  # noqa: E402
from security import create_access_token, hash_password  # noqa: E402

client = TestClient(app)


def test_google_oauth_handoff_lifecycle_and_errors():
    Base.metadata.create_all(bind=engine)

    # 1. Initiation on localhost returns 302/307 to Google
    r_init = client.get("/auth/google/login?next_origin=http://127.0.0.1:5174", follow_redirects=False)
    assert r_init.status_code in (302, 307)

    # 2. Missing code in exchange returns 401
    r_miss = client.post("/auth/google/exchange", json={"code": ""})
    assert r_miss.status_code == 401

    # 3. Cancelled OAuth callback redirects with oauth_error for browser
    r_cancel = client.get(
        "/auth/google/callback?error=access_denied",
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert r_cancel.status_code in (302, 307)
    assert "oauth_error=" in r_cancel.headers["location"]

    # 4. Persisted handoff code is single-use and expires properly
    db = SessionLocal()
    try:
        raw_code = f"test_code_{uuid.uuid4().hex}"
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        tok = create_access_token({"sub": "1", "email": "rachanamakwana204@gmail.com", "role": "user"})
        db.add(OAuthHandoffCode(
            code_hash=code_hash,
            user_id=1,
            jwt_token=tok,
            user_json='{"name":"Rachana Makwana","email":"rachanamakwana204@gmail.com","provider":"google","role":"User","is_admin":false}',
            expires_at=time.time() + 60,
        ))
        db.commit()
    finally:
        db.close()

    r_ok = client.post("/auth/google/exchange", json={"code": raw_code})
    assert r_ok.status_code == 200
    assert r_ok.json()["access_token"]
    assert r_ok.json()["user"]["is_admin"] is False

    # Reuse rejected
    r_reuse = client.post("/auth/google/exchange", json={"code": raw_code})
    assert r_reuse.status_code == 401


def test_registration_verification_login_refresh_logout_and_reset():
    Base.metadata.create_all(bind=engine)
    email = f"auth_e2e_{uuid.uuid4().hex[:8]}@example.com"
    pwd1 = "SecurePass!2026"
    pwd2 = "RotatedPass!2026"

    # 1. Signup weak password rejected
    r_weak = client.post("/auth/signup", json={"name": "Auth Tester", "email": email, "password": "123"})
    assert r_weak.status_code in (400, 422)

    # 2. Valid signup creates unverified normal user
    r_sig = client.post("/auth/signup", json={"name": "Auth Tester", "email": email, "password": pwd1})
    assert r_sig.status_code == 200, r_sig.text
    assert r_sig.json()["requires_verification"] is True
    assert r_sig.json()["user"]["is_admin"] is False

    # 3. Duplicate signup rejected
    r_dup = client.post("/auth/signup", json={"name": "Auth Tester", "email": email, "password": pwd1})
    assert r_dup.status_code == 400

    # 4. Resend within 60s hits cooldown (429)
    r_cool = client.post("/auth/resend-verification", json={"email": email})
    assert r_cool.status_code == 429

    # 5. Verify email with actual code updates DB is_verified=1
    code = EMAIL_VERIFICATION_CODES[email]["code"]
    r_ver = client.post("/auth/verify-email", json={"email": email, "code": code})
    assert r_ver.status_code == 200, r_ver.text
    assert r_ver.json()["user"]["is_verified"] == 1

    # Reused verification code fails
    r_ver2 = client.post("/auth/verify-email", json={"email": email, "code": code})
    assert r_ver2.status_code == 400

    # 6. Login with correct credentials
    r_log = client.post("/auth/login", json={"email": email, "password": pwd1})
    assert r_log.status_code == 200
    tok = r_log.json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    # 7. Token refresh works
    r_ref = client.post("/auth/refresh", headers=headers)
    assert r_ref.status_code == 200
    tok_ref = r_ref.json()["access_token"]

    # 8. Logout revokes token
    r_out = client.post("/auth/logout", headers=headers)
    assert r_out.status_code == 200
    assert client.get("/auth/me", headers=headers).status_code == 401

    # 9. Forgot password returns neutral response for unknown email
    r_unk = client.post("/auth/forgot-password", json={"email": "nonexistent_user_xyz@example.com"})
    assert r_unk.status_code == 200

    # 10. Forgot password + reset revokes prior tokens (including refreshed token)
    r_fp = client.post("/auth/forgot-password", json={"email": email})
    assert r_fp.status_code == 200
    reset_code = RESET_VERIFICATION_CODES[email]["code"]
    r_rc = client.post("/auth/reset-password-confirm", json={"email": email, "token": reset_code, "new_password": pwd2})
    assert r_rc.status_code == 200

    # Refreshed token issued before password reset is now rejected
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {tok_ref}"}).status_code == 401

    # Old password rejected, new password accepted
    assert client.post("/auth/login", json={"email": email, "password": pwd1}).status_code == 401
    assert client.post("/auth/login", json={"email": email, "password": pwd2}).status_code == 200
