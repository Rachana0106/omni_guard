import os
import sys
import time
import uuid
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import SessionLocal
from models import AuthRateLimitBucket, User, UserSetting
from security import create_access_token


def _clear_testclient_rate_limit():
    db = SessionLocal()
    try:
        db.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == "auth:testclient").delete()
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


@pytest.fixture(autouse=True)
def reset_rate_limits():
    main.AUTH_RATE_LIMITS.clear()
    main.RESET_VERIFICATION_CODES.clear()
    main.EMAIL_VERIFICATION_CODES.clear()
    _clear_testclient_rate_limit()
    yield
    main.AUTH_RATE_LIMITS.clear()
    main.RESET_VERIFICATION_CODES.clear()
    main.EMAIL_VERIFICATION_CODES.clear()
    _clear_testclient_rate_limit()


@pytest.fixture
def cleanup_users():
    created_emails = []
    yield created_emails
    db = SessionLocal()
    try:
        users = db.query(User).filter(User.email.in_(created_emails)).all()
        ids = [u.id for u in users]
        if ids:
            db.query(UserSetting).filter(UserSetting.user_id.in_(ids)).delete(synchronize_session=False)
            db.query(User).filter(User.id.in_(ids)).delete(synchronize_session=False)
            db.commit()
    finally:
        db.close()


def test_check_email_existing_and_nonexistent(cleanup_users):
    suffix = uuid.uuid4().hex[:8]
    email = f"auth_check_{suffix}@example.com"
    cleanup_users.append(email)

    with TestClient(main.app) as client:
        # Non-existent email returns exists=False
        r_new = client.post("/auth/check-email", json={"email": email})
        assert r_new.status_code == 200
        assert r_new.json()["exists"] is False

        # Malformed email rejected with 422
        r_bad = client.post("/auth/check-email", json={"email": "not-an-email"})
        assert r_bad.status_code == 422

        # Empty email rejected
        r_empty = client.post("/auth/check-email", json={"email": ""})
        assert r_empty.status_code == 422

        # Register user
        r_reg = client.post("/auth/signup", json={
            "name": "Test Operator",
            "email": email,
            "password": "StrongPass!99",
        })
        assert r_reg.status_code == 200
        reg_data = r_reg.json()
        assert reg_data["requires_verification"] is True
        assert "access_token" not in reg_data
        assert reg_data["user"]["role"] == "User"
        assert reg_data["user"]["is_admin"] is False

        # Now check-email returns exists=True
        r_exists = client.post("/auth/check-email", json={"email": email.upper()})
        assert r_exists.status_code == 200
        assert r_exists.json()["exists"] is True


def test_signup_duplicate_and_verification_and_login(cleanup_users):
    suffix = uuid.uuid4().hex[:8]
    email = f"signup_flow_{suffix}@example.com"
    cleanup_users.append(email)

    with TestClient(main.app) as client:
        r1 = client.post("/auth/signup", json={
            "name": "Alice Analyst",
            "email": email,
            "password": "ValidPass!2026",
        })
        assert r1.status_code == 200

        # Duplicate registration rejected
        r_dup = client.post("/auth/signup", json={
            "name": "Alice Duplicate",
            "email": email,
            "password": "ValidPass!2026",
        })
        assert r_dup.status_code == 400
        assert "already exists" in r_dup.json()["detail"].lower()

        # Verify email with actual generated code
        code = main.EMAIL_VERIFICATION_CODES[email]["code"]
        r_ver = client.post("/auth/verify-email", json={"email": email, "code": code})
        assert r_ver.status_code == 200
        assert "access_token" in r_ver.json()

        # Login with correct password
        r_ok = client.post("/auth/login", json={"email": email, "password": "ValidPass!2026"})
        assert r_ok.status_code == 200
        assert "access_token" in r_ok.json()

        # Login with incorrect password
        r_wrong = client.post("/auth/login", json={"email": email, "password": "WrongPassword!1"})
        assert r_wrong.status_code == 401


def test_three_phase_forgot_password_flow(cleanup_users):
    suffix = uuid.uuid4().hex[:8]
    email = f"reset_flow_{suffix}@example.com"
    cleanup_users.append(email)

    with TestClient(main.app) as client:
        # Unknown account returns neutral 200 without generating a code
        r_unk = client.post("/auth/forgot-password", json={"email": f"unknown_{suffix}@example.com"})
        assert r_unk.status_code == 200
        assert "dev_code" not in r_unk.json()
        assert f"unknown_{suffix}@example.com" not in main.RESET_VERIFICATION_CODES

        # Create and verify user
        client.post("/auth/signup", json={
            "name": "Reset Tester",
            "email": email,
            "password": "OldPassword!2026",
        })
        ver_code = main.EMAIL_VERIFICATION_CODES[email]["code"]
        client.post("/auth/verify-email", json={"email": email, "code": ver_code})

        # Phase 1: Request password reset
        r_req = client.post("/auth/forgot-password", json={"email": email})
        assert r_req.status_code == 200
        reset_code = main.RESET_VERIFICATION_CODES[email]["code"]

        # Phase 2: Invalid verification code is rejected
        r_bad_code = client.post("/auth/verify-reset-code", json={"email": email, "token": "000000"})
        assert r_bad_code.status_code == 400

        # Phase 2: Valid verification code succeeds
        r_good_code = client.post("/auth/verify-reset-code", json={"email": email, "token": reset_code})
        assert r_good_code.status_code == 200
        assert r_good_code.json()["verified"] is True

        # Phase 3: Reset password
        r_confirm = client.post("/auth/reset-password-confirm", json={
            "email": email,
            "token": reset_code,
            "new_password": "NewPassword!2026",
        })
        assert r_confirm.status_code == 200

        # Reuse of already-consumed reset token is rejected
        r_reuse = client.post("/auth/reset-password-confirm", json={
            "email": email,
            "token": reset_code,
            "new_password": "AnotherPass!2026",
        })
        assert r_reuse.status_code == 400

        # Old password rejected, new password accepted
        assert client.post("/auth/login", json={"email": email, "password": "OldPassword!2026"}).status_code == 401
        assert client.post("/auth/login", json={"email": email, "password": "NewPassword!2026"}).status_code == 200


def test_expired_reset_token_and_admin_rbacs(cleanup_users):
    suffix = uuid.uuid4().hex[:8]
    email = f"rbac_{suffix}@example.com"
    cleanup_users.append(email)

    with TestClient(main.app) as client:
        r_sig = client.post("/auth/signup", json={
            "name": "Regular Operator",
            "email": email,
            "password": "SecretKey!2026",
        })
        assert r_sig.status_code == 200
        ver_code = main.EMAIL_VERIFICATION_CODES[email]["code"]
        ver_resp = client.post("/auth/verify-email", json={"email": email, "code": ver_code}).json()
        user_token = ver_resp["access_token"]

        # Expired reset code rejected
        main.RESET_VERIFICATION_CODES[email] = {
            "code": "654321",
            "expires_at": time.time() - 10,
            "attempts": 0,
        }
        r_exp = client.post("/auth/verify-reset-code", json={"email": email, "token": "654321"})
        assert r_exp.status_code == 400
        assert "expired" in r_exp.json()["detail"].lower()

        # Unauthorized admin endpoint rejected with 403
        r_admin = client.get("/api/admin/users", headers={"Authorization": f"Bearer {user_token}"})
        assert r_admin.status_code == 403


@pytest.mark.parametrize(
    "domain",
    [
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "stanford.edu",
        "company-security.io",
    ],
)
def test_signup_allows_all_legitimate_email_domains(domain, cleanup_users):
    suffix = uuid.uuid4().hex[:8]
    email = f"op_{suffix}@{domain}"
    cleanup_users.append(email)

    with TestClient(main.app) as client:
        r_sig = client.post(
            "/auth/signup",
            json={
                "name": "Alice Analyst",
                "email": email,
                "password": "CyberShield!2026#9",
            },
        )
        assert r_sig.status_code == 200
        assert r_sig.json()["requires_verification"] is True


def test_google_oauth_initiation_invalid_state_and_callback_session(cleanup_users, monkeypatch):
    from urllib.parse import urlparse, parse_qs

    suffix = uuid.uuid4().hex[:8]
    g_email = f"google_op_{suffix}@gmail.com"
    cleanup_users.append(g_email)

    with TestClient(main.app) as client:
        # 1. Initiation redirects to Google
        r_init = client.get("/auth/google/login", follow_redirects=False)
        assert r_init.status_code in (302, 307)
        assert "accounts.google.com" in r_init.headers.get("location", "")

        # 2. Invalid state / failed authorization rejected (JSON & browser redirect)
        r_bad_json = client.get("/auth/google/callback?state=invalid_state&code=bad", follow_redirects=False)
        assert r_bad_json.status_code == 400

        r_bad_html = client.get(
            "/auth/google/callback?error=access_denied",
            headers={"Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_bad_html.status_code in (302, 307)
        assert "oauth_error=" in r_bad_html.headers.get("location", "")

        # 3. Valid Google callback creates user, issues JWT, and /auth/me accepts it
        async def _mock_authorize_access_token(request):
            return {
                "userinfo": {
                    "email": g_email,
                    "name": "Google Operator",
                    "sub": f"google-sub-{suffix}",
                    "email_verified": True,
                }
            }

        monkeypatch.setattr(main.oauth.google, "authorize_access_token", _mock_authorize_access_token)

        r_cb1 = client.get("/auth/google/callback?code=valid&state=valid", follow_redirects=False)
        assert r_cb1.status_code in (302, 307)
        loc = r_cb1.headers["location"]
        assert "/auth-success?" in loc
        qs = parse_qs(urlparse(loc).query)
        assert "token" not in qs, "JWT must never be placed in redirect URL query parameters"
        handoff_code = qs["code"][0]

        # Exchange single-use handoff code for JWT & user metadata
        r_ex = client.post("/auth/google/exchange", json={"code": handoff_code})
        assert r_ex.status_code == 200
        ex_data = r_ex.json()
        jwt_token = ex_data["access_token"]
        assert ex_data["user"]["email"] == g_email
        assert ex_data["user"]["provider"] == "google"

        # Single-use enforcement: reusing the same code must fail with 401
        r_ex_reuse = client.post("/auth/google/exchange", json={"code": handoff_code})
        assert r_ex_reuse.status_code == 401

        # Invalid handoff code must fail with 401
        r_ex_bad = client.post("/auth/google/exchange", json={"code": "nonexistent-code"})
        assert r_ex_bad.status_code == 401

        # Verify JWT works on protected /auth/me
        me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {jwt_token}"})
        assert me_res.status_code == 200
        assert me_res.json()["email"] == g_email

        # 4. Second Google login reuses existing user (no duplicate)
        r_cb2 = client.get("/auth/google/callback?code=valid2&state=valid2", follow_redirects=False)
        assert r_cb2.status_code in (302, 307)
        from database import SessionLocal
        db = SessionLocal()
        try:
            count = db.query(main.User).filter(main.User.email == g_email).count()
            assert count == 1
        finally:
            db.close()

        # 5. Password login on Google-only account returns helpful 400
        r_pwd_on_google = client.post("/auth/login", json={"email": g_email, "password": "SomePassword!123"})
        assert r_pwd_on_google.status_code == 400
        assert "google sign-in" in r_pwd_on_google.json()["detail"].lower()
