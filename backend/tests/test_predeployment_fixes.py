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
import storage_service
from database import Base, SessionLocal, engine
from models import AuthRateLimitBucket, AuthVerificationCode, MalwareScan, User, UserSetting
from security import create_access_token, hash_password


def _make_user(db, verified: int = 1) -> tuple[User, str]:
    suffix = uuid.uuid4().hex[:8]
    u = User(
        name=f"PreDeploy {suffix}",
        email=f"predeploy_{suffix}@example.com",
        role="user",
        account_status="active",
        is_verified=verified,
        auth_provider="local",
        password_hash=hash_password("StrongPass!2026"),
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    tok = create_access_token({"sub": str(u.id), "email": u.email, "role": "user"})
    return u, tok


def test_sse_ticket_single_use_and_expiry():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    u, tok = _make_user(db)
    try:
        with TestClient(main.app) as client:
            assert client.post("/api/threats/stream-ticket").status_code == 401

            r_t1 = client.post("/api/threats/stream-ticket", headers={"Authorization": f"Bearer {tok}"})
            assert r_t1.status_code == 200
            ticket = r_t1.json()["ticket"]
            assert ticket in main.SSE_STREAM_TICKETS

            # Expired ticket rejected
            main.SSE_STREAM_TICKETS[ticket]["expires_at"] = time.time() - 5
            r_exp = client.get(f"/api/threats/stream?ticket={ticket}")
            assert r_exp.status_code == 401

            # Fresh ticket consumed once, replay rejected
            r_t2 = client.post("/api/threats/stream-ticket", headers={"Authorization": f"Bearer {tok}"})
            ticket2 = r_t2.json()["ticket"]
            assert ticket2 in main.SSE_STREAM_TICKETS
            # Simulate consumption as done in stream_threat_events
            consumed = main.SSE_STREAM_TICKETS.pop(ticket2, None)
            assert consumed is not None
            r_replay = client.get(f"/api/threats/stream?ticket={ticket2}")
            assert r_replay.status_code == 401
    finally:
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()


def test_storage_service_local_supabase_and_failure_safety(monkeypatch):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    u, tok = _make_user(db)
    try:
        # 1. Path traversal blocked
        with pytest.raises(storage_service.StorageBackendError):
            storage_service.put_bytes("../../escape.bin", b"bad")

        # 2. Supabase mode with missing env fails safely
        monkeypatch.setenv("STORAGE_BACKEND", "supabase")
        monkeypatch.delenv("SUPABASE_URL", raising=False)
        monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
        with pytest.raises(storage_service.StorageBackendError):
            storage_service.put_bytes("malware/1/sample.bin", b"MZtest")

        # 3. Upload endpoint returns 503 and does not create MalwareScan if storage fails
        before_count = db.query(MalwareScan).filter(MalwareScan.user_id == u.id).count()
        with TestClient(main.app) as client:
            r_up = client.post(
                "/api/malware-analysis/upload",
                headers={"Authorization": f"Bearer {tok}"},
                files={"file": ("sample.exe", b"MZ" + b"\x00" * 64, "application/octet-stream")},
            )
            assert r_up.status_code == 503
        after_count = db.query(MalwareScan).filter(MalwareScan.user_id == u.id).count()
        assert after_count == before_count
    finally:
        monkeypatch.setenv("STORAGE_BACKEND", "local")
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()


def test_persistent_verification_codes_and_rate_limits():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    email = f"persist_{uuid.uuid4().hex[:8]}@example.com"
    try:
        with TestClient(main.app) as client:
            r_sig = client.post("/auth/signup", json={
                "name": "Persist User",
                "email": email,
                "password": "StrongPassword!2026",
            })
            assert r_sig.status_code == 200, r_sig.text
            code = main.EMAIL_VERIFICATION_CODES[email]["code"]

            # Verify DB stores SHA-256 hash, NOT raw 6-digit code
            row = db.query(AuthVerificationCode).filter(
                AuthVerificationCode.email == email,
                AuthVerificationCode.purpose == "email_verify",
            ).first()
            assert row is not None
            assert row.code_hash != code
            assert len(row.code_hash) == 64

            # Simulate server restart by clearing in-memory dicts
            main.EMAIL_VERIFICATION_CODES.clear()
            main.AUTH_RATE_LIMITS.clear()

            # Cooldown still enforced from DB after memory clear
            r_cool = client.post("/auth/resend-verification", json={"email": email})
            assert r_cool.status_code == 429

            # Verification still succeeds from DB after memory clear
            r_ver = client.post("/auth/verify-email", json={"email": email, "code": code})
            assert r_ver.status_code == 200
            assert r_ver.json()["user"]["is_verified"] == 1

            # Replay rejected
            r_rep = client.post("/auth/verify-email", json={"email": email, "code": code})
            assert r_rep.status_code == 400

            # Rate limit bucket persisted in DB
            ip = "198.51.100.42"
            db.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == f"auth:{ip}").delete()
            db.commit()
            main.check_auth_rate_limit(ip, limit=2, window_seconds=60, db=db)
            main.AUTH_RATE_LIMITS.clear()
            main.check_auth_rate_limit(ip, limit=2, window_seconds=60, db=db)
            main.AUTH_RATE_LIMITS.clear()
            with pytest.raises(Exception):
                main.check_auth_rate_limit(ip, limit=2, window_seconds=60, db=db)
    finally:
        db.query(AuthVerificationCode).filter(AuthVerificationCode.email == email).delete()
        db.query(AuthRateLimitBucket).filter(AuthRateLimitBucket.bucket_key == "auth:198.51.100.42").delete()
        u_row = db.query(User).filter(User.email == email).first()
        if u_row:
            db.query(UserSetting).filter(UserSetting.user_id == u_row.id).delete()
            db.delete(u_row)
        db.commit()
        db.close()


def test_cloud_mode_agent_process_guards(monkeypatch):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    u, tok = _make_user(db)
    try:
        monkeypatch.setattr(main, "is_production", True)
        with TestClient(main.app) as client:
            for ep in ("/api/agent/launch", "/api/agent/stop", "/api/agent/restart"):
                r = client.post(ep, headers={"Authorization": f"Bearer {tok}"})
                assert r.status_code == 200
                assert r.json()["status"] == "unsupported_in_cloud"
    finally:
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()


def test_postgres_url_normalization_special_chars():
    from sqlalchemy.engine import make_url
    from omni_database_config import _normalize_postgres_url

    raw_special = (
        "postgresql://postgres.projref:Pass@1630#sec:ret/part%val"
        "@aws-0-ap-northeast-2.pooler.supabase.com:5432/postgres?sslmode=require"
    )
    norm = _normalize_postgres_url(raw_special, "postgresql+psycopg://")
    parsed = make_url(norm)
    assert parsed.host == "aws-0-ap-northeast-2.pooler.supabase.com"
    assert parsed.port == 5432
    assert parsed.username == "postgres.projref"
    assert parsed.database == "postgres"
    assert parsed.password == "Pass@1630#sec:ret/part%val"

    already_encoded = (
        "postgres://postgres.projref:Pass%401630%23sec"
        "@aws-0-ap-northeast-2.pooler.supabase.com:5432/postgres"
    )
    norm_idempotent = _normalize_postgres_url(already_encoded, "postgresql+psycopg://")
    assert "%2540" not in norm_idempotent
    assert make_url(norm_idempotent).host == "aws-0-ap-northeast-2.pooler.supabase.com"
    assert make_url(norm_idempotent).password == "Pass@1630#sec"


def test_google_oauth_error_logging_redacts_secrets_and_accepts_verified_email(monkeypatch, capsys):
    from authlib.integrations.base_client.errors import OAuthError
    from urllib.parse import urlparse, parse_qs

    Base.metadata.create_all(bind=engine)
    oauth_email = f"oauth_reg_{uuid.uuid4().hex[:8]}@gmail.com"

    async def _fail_exchange(_request):
        raise OAuthError(
            error="invalid_grant",
            description="Bad request code=secret_auth_code_999&token=secret_access_tok_888",
        )

    monkeypatch.setattr(main.oauth.google, "authorize_access_token", _fail_exchange)
    with TestClient(main.app) as client:
        r_fail = client.get("/auth/google/callback?state=s1&code=c1", headers={"Accept": "application/json"})
        assert r_fail.status_code == 400
    captured = capsys.readouterr().out
    assert "error_type=OAuthError" in captured
    assert "error_code=invalid_grant" in captured
    assert "has_session_cookie=" in captured
    assert "has_state_param=True" in captured
    assert "has_code_param=True" in captured
    assert "secret_auth_code_999" not in captured
    assert "secret_access_tok_888" not in captured
    assert "[REDACTED]" in captured

    async def _ok_exchange(_request):
        return {
            "access_token": "fake_tok",
            "userinfo": {
                "email": oauth_email,
                "verified_email": True,
                "name": "OAuth Regression User",
                "sub": f"google-sub-{uuid.uuid4().hex[:10]}",
            },
        }

    monkeypatch.setattr(main.oauth.google, "authorize_access_token", _ok_exchange)
    try:
        with TestClient(main.app) as client:
            r_ok = client.get("/auth/google/callback?state=s2&code=c2", follow_redirects=False)
            assert r_ok.status_code in (302, 307)
            loc = r_ok.headers["location"]
            assert "/auth-success?" in loc
            handoff_code = parse_qs(urlparse(loc).query)["code"][0]

            r_ex1 = client.post("/auth/google/exchange", json={"code": handoff_code})
            assert r_ex1.status_code == 200
            assert r_ex1.json()["access_token"]
            assert r_ex1.json()["user"]["email"] == oauth_email

            # Single-use enforcement: second exchange must fail
            r_ex2 = client.post("/auth/google/exchange", json={"code": handoff_code})
            assert r_ex2.status_code == 401
    finally:
        from models import ActivityHistory, OAuthHandoffCode

        db = SessionLocal()
        u_row = db.query(User).filter(User.email == oauth_email).first()
        if u_row:
            db.query(OAuthHandoffCode).filter(OAuthHandoffCode.user_id == u_row.id).delete()
            db.query(ActivityHistory).filter(ActivityHistory.user_id == u_row.id).delete()
            db.query(UserSetting).filter(UserSetting.user_id == u_row.id).delete()
            db.delete(u_row)
            db.commit()
        db.close()


def test_google_oauth_provider_lookup_and_programming_error_diagnostics(monkeypatch, capsys):
    from sqlalchemy.exc import ProgrammingError
    from urllib.parse import urlparse, parse_qs
    from models import ActivityHistory, OAuthHandoffCode

    Base.metadata.create_all(bind=engine)
    local_email = f"local_link_{uuid.uuid4().hex[:8]}@gmail.com"
    db = SessionLocal()
    existing_local = User(
        name="Existing Local User",
        email=local_email,
        password_hash="hashed_pw",
        role="user",
        account_status="active",
        is_verified=0,
        auth_provider="local",
    )
    db.add(existing_local)
    db.commit()
    db.refresh(existing_local)
    existing_id = existing_local.id
    db.close()

    async def _ok_existing(_request):
        return {
            "access_token": "fake_tok",
            "userinfo": {
                "email": local_email,
                "email_verified": True,
                "name": "Different Google Name",
                "sub": "google-sub-existing-999",
            },
        }

    monkeypatch.setattr(main.oauth.google, "authorize_access_token", _ok_existing)
    try:
        with TestClient(main.app) as client:
            r_ok = client.get("/auth/google/callback?state=s3&code=c3", follow_redirects=False)
            assert r_ok.status_code in (302, 307)
            handoff = parse_qs(urlparse(r_ok.headers["location"]).query)["code"][0]
            r_ex = client.post("/auth/google/exchange", json={"code": handoff})
            assert r_ex.status_code == 200
            assert r_ex.json()["user"]["email"] == local_email

        # Confirm existing user was not duplicated and unrelated fields (name, auth_provider) preserved
        db_check = SessionLocal()
        users_matching = db_check.query(User).filter(User.email == local_email).all()
        assert len(users_matching) == 1
        assert users_matching[0].id == existing_id
        assert users_matching[0].name == "Existing Local User"
        assert users_matching[0].is_verified == 1
        db_check.close()

        # Simulate PostgreSQL ProgrammingError (missing column/table) with DSN in message
        class _BrokenQuery:
            def filter(self, *args, **kwargs):
                return self

            def first(self):
                raise ProgrammingError(
                    "SELECT users.id FROM users",
                    {},
                    Exception('column users.last_seen_at does not exist postgres://u:secret@host/db'),
                )

        orig_get_db = main.app.dependency_overrides.get(main.get_db)

        class _BrokenSession:
            def query(self, *args, **kwargs):
                return _BrokenQuery()

            def rollback(self):
                pass

            def close(self):
                pass

        def _broken_db_dep():
            yield _BrokenSession()

        main.app.dependency_overrides[main.get_db] = _broken_db_dep
        try:
            with TestClient(main.app) as client:
                r_err = client.get("/auth/google/callback?state=s4&code=c4", headers={"Accept": "application/json"})
                assert r_err.status_code == 500
                assert "migrations" in r_err.json()["detail"].lower()
            out = capsys.readouterr().out
            assert "LOCAL_USER_LOOKUP_FAILED error_type=ProgrammingError" in out
            assert "secret@host" not in out
            assert "[REDACTED_DSN]" in out
        finally:
            if orig_get_db is not None:
                main.app.dependency_overrides[main.get_db] = orig_get_db
            else:
                main.app.dependency_overrides.pop(main.get_db, None)
    finally:
        db_clean = SessionLocal()
        u_row = db_clean.query(User).filter(User.email == local_email).first()
        if u_row:
            db_clean.query(OAuthHandoffCode).filter(OAuthHandoffCode.user_id == u_row.id).delete()
            db_clean.query(ActivityHistory).filter(ActivityHistory.user_id == u_row.id).delete()
            db_clean.delete(u_row)
            db_clean.commit()
        db_clean.close()


def test_cloud_enroll_local_guard_and_windows_folder_preservation(monkeypatch, tmp_path):
    from models import EndpointAgent
    from endpoint_service import EndpointSecurityService
    import importlib.util

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    u, tok = _make_user(db)
    try:
        # 1. In production/cloud, /api/agent/enroll-local must NOT enroll the Render host
        monkeypatch.setattr(main, "is_production", True)
        with TestClient(main.app) as client:
            r = client.post(
                "/api/agent/enroll-local",
                json={"agent_version": "v2.4"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r.status_code == 200
            body = r.json()
            assert body["status"] == "cloud_enrollment_required"
            assert "python agent.py --enroll" in body["enroll_command"]

        enrolled_count = db.query(EndpointAgent).filter(EndpointAgent.user_id == u.id).count()
        assert enrolled_count == 0

        # 2. Explicit Windows monitored_folders from agent must NOT have server ~/Downloads injected
        custom_dl = r"D:\CustomUser\Downloads"
        ag, _ = EndpointSecurityService.enroll_agent(
            db=db,
            user_id=u.id,
            hostname="WIN-LAPTOP-01",
            os_info="Windows 11",
            agent_version="2.4.0",
            monitored_folders=[custom_dl],
        )
        import json as _json
        assert _json.loads(ag.monitored_folders) == [custom_dl]
        assert ag.hostname == "WIN-LAPTOP-01"

        # 3. Windows OneDriveCommercial Downloads discovery
        agent_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "omni-agent", "agent.py")
        spec = importlib.util.spec_from_file_location("omni_agent_mod", agent_path)
        omni_agent_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(omni_agent_mod)
        od_dl = tmp_path / "OneDriveCorp" / "Downloads"
        od_dl.mkdir(parents=True)
        monkeypatch.setenv("OneDriveCommercial", str(tmp_path / "OneDriveCorp"))
        discovered = omni_agent_mod.discover_windows_folders()
        assert str(od_dl) in discovered
    finally:
        db.query(EndpointAgent).filter(EndpointAgent.user_id == u.id).delete()
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()


def test_admin_console_auth_with_env_and_rbac_enforcement(monkeypatch):
    from datetime import timedelta
    from models import AdminCredential
    from security import create_access_token, hash_password

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    normal_user, normal_tok = _make_user(db)
    admin_row = db.query(User).filter(User.email == "admin@omni-guard.local").first()
    cred_row = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
    orig_admin_hash = admin_row.password_hash if admin_row else None
    orig_cred_hash = cred_row.password_hash if cred_row else None
    orig_cred_temp = cred_row.is_temporary if cred_row else None

    test_admin_pwd = "EnvAdminTestPass!2026"
    try:
        # Temporarily set admin credential hash to match test_admin_pwd and restore in finally
        new_hash = hash_password(test_admin_pwd)
        if admin_row:
            admin_row.password_hash = new_hash
        if cred_row:
            cred_row.password_hash = new_hash
            cred_row.is_temporary = 0
        db.commit()

        monkeypatch.setenv("ADMIN_USERNAME", "soc-admin")
        monkeypatch.setenv("ADMIN_PASSWORD", test_admin_pwd)

        with TestClient(main.app) as client:
            # 1. Direct unauthenticated access rejected (401)
            assert client.get("/api/admin/metrics").status_code == 401

            # 2. Normal user JWT cannot access admin APIs (403)
            assert client.get("/api/admin/metrics", headers={"Authorization": f"Bearer {normal_tok}"}).status_code == 403

            # 3. Wrong admin password rejected (401)
            r_bad = client.post("/api/admin/login", json={"username": "soc-admin", "password": "WrongPassword!1"})
            assert r_bad.status_code == 401

            # 4. Correct configured admin credentials succeed even when initiated from normal user session
            r_ok = client.post("/api/admin/login", json={"username": "soc-admin", "password": test_admin_pwd})
            assert r_ok.status_code == 200
            admin_tok = r_ok.json()["access_token"]
            assert admin_tok

            # 5. Admin APIs succeed with short-lived admin session token
            assert client.get("/api/admin/metrics", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200

            # 6. Expired admin token rejected (401)
            exp_tok = create_access_token(
                {"sub": str(admin_row.id), "email": "admin@omni-guard.local", "role": "admin", "admin_session": True},
                expires_delta=timedelta(seconds=-10),
            )
            assert client.get("/api/admin/metrics", headers={"Authorization": f"Bearer {exp_tok}"}).status_code == 401
    finally:
        if admin_row and orig_admin_hash is not None:
            admin_row.password_hash = orig_admin_hash
        if cred_row and orig_cred_hash is not None:
            cred_row.password_hash = orig_cred_hash
            cred_row.is_temporary = orig_cred_temp
        db.query(User).filter(User.id == normal_user.id).delete()
        db.commit()
        db.close()


def test_endpoint_telemetry_enrolled_windows_device_and_remote_containment():
    from models import EndpointAgent

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    user_a, tok_a = _make_user(db)
    user_b, tok_b = _make_user(db)
    try:
        with TestClient(main.app) as client:
            # 1. Unauthenticated rejected
            assert client.get("/api/telemetry/endpoint").status_code == 401
            assert client.post("/api/telemetry/process/action", json={"pid": 1234, "action": "kill"}).status_code == 401

            # 2. User with no enrolled device sees empty unenrolled state (never server psutil)
            r_empty = client.get("/api/telemetry/endpoint", headers={"Authorization": f"Bearer {tok_a}"})
            assert r_empty.status_code == 200
            assert r_empty.json()["enrolled"] is False
            assert r_empty.json()["processes"] == []
            assert "No enrolled endpoint connected" in r_empty.json()["message"]

            # 3. Enroll two Windows devices for user_a
            e1 = client.post(
                "/api/agent/enroll",
                json={"hostname": "WIN-DESKTOP-A1", "os_info": "Windows 11 Pro", "agent_version": "2.4.0"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert e1.status_code == 200
            ag1_id = e1.json()["agent_id"]
            ag1_tok = e1.json()["agent_token"]

            e2 = client.post(
                "/api/agent/enroll",
                json={"hostname": "WIN-LAPTOP-A2", "os_info": "Windows 11 Home", "agent_version": "2.4.0"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert e2.status_code == 200
            ag2_id = e2.json()["agent_id"]

            # 4. Agent 1 sends Windows telemetry heartbeat
            hb1 = client.post(
                "/api/agent/heartbeat",
                json={
                    "agent_id": ag1_id,
                    "hostname": "WIN-DESKTOP-A1",
                    "os_info": "Windows 11 Pro (AMD64)",
                    "cpu_percent": 18.5,
                    "memory_mb": 42.0,
                    "ram_used_gb": 7.4,
                    "ram_total_gb": 16.0,
                    "disk_usage": {"used_gb": 120.5, "total_gb": 512.0, "percent": 23.5},
                    "network_info": {"ip_addresses": ["192.168.1.55"]},
                    "logged_in_user": "Rachana",
                    "startup_apps": [{"name": "OneDrive", "command": "C:\\Program Files\\OneDrive\\OneDrive.exe"}],
                    "processes": [
                        {
                            "pid": 4420,
                            "name": "notepad.exe",
                            "path": "C:\\Windows\\System32\\notepad.exe",
                            "cpu": "0.2%",
                            "ram": "14.5 MB",
                            "status": "Observed",
                            "threat": "No heuristic anomaly detected",
                        }
                    ],
                },
                headers={"X-Agent-Key": ag1_tok},
            )
            assert hb1.status_code == 200

            # 5. Endpoint page retrieves enrolled Windows device telemetry
            r_tel = client.get(
                f"/api/telemetry/endpoint?agent_id={ag1_id}",
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert r_tel.status_code == 200
            td = r_tel.json()
            assert td["enrolled"] is True
            assert td["is_online"] is True
            assert td["hostname"] == "WIN-DESKTOP-A1"
            assert td["loggedInUser"] == "Rachana"
            assert len(td["devices"]) == 2
            assert td["processes"][0]["name"] == "notepad.exe"

            # 6. User B cannot access User A's device
            r_b = client.get(
                f"/api/telemetry/endpoint?agent_id={ag1_id}",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert r_b.status_code == 404

            # 7. Critical Windows process termination blocked (403)
            r_crit = client.post(
                "/api/telemetry/process/action",
                json={"pid": 4, "action": "kill", "device_id": ag1_id, "process_name": "csrss.exe"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert r_crit.status_code == 403

            # 8. Valid process termination queued for enrolled device & delivered on next heartbeat
            r_kill = client.post(
                "/api/telemetry/process/action",
                json={"pid": 4420, "action": "kill", "device_id": ag1_id, "process_name": "notepad.exe"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert r_kill.status_code == 200
            assert r_kill.json()["status"] == "queued"

            hb2 = client.post(
                "/api/agent/heartbeat",
                json={"agent_id": ag1_id, "cpu_percent": 12.0, "memory_mb": 40.0},
                headers={"X-Agent-Key": ag1_tok},
            )
            assert hb2.status_code == 200
            cmds = hb2.json()["pending_commands"]
            assert len(cmds) == 1
            assert cmds[0]["pid"] == 4420
            assert cmds[0]["action"] == "kill"

            # 9. Agent reports command execution result
            r_res = client.post(
                "/api/agent/command-result",
                json={"command_id": cmds[0]["command_id"], "pid": 4420, "status": "completed"},
                headers={"X-Agent-Key": ag1_tok},
            )
            assert r_res.status_code == 200
            assert ag2_id != ag1_id
    finally:
        db.query(EndpointAgent).filter(EndpointAgent.user_id.in_([user_a.id, user_b.id])).delete(synchronize_session=False)
        db.query(User).filter(User.id.in_([user_a.id, user_b.id])).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_admin_console_missing_credentials_returns_503(monkeypatch):
    from models import AdminCredential

    Base.metadata.create_all(bind=engine)
    for var in ("OMNI_ADMIN_INITIAL_PASSWORD", "INITIAL_ADMIN_PASSWORD", "MASTER_ADMIN_PASSWORD", "ADMIN_PASSWORD"):
        monkeypatch.delenv(var, raising=False)

    db = SessionLocal()
    admin_row = db.query(User).filter(User.email == "admin@omni-guard.local").first()
    cred_row = db.query(AdminCredential).filter(AdminCredential.credential_key == "master_admin_password").first()
    orig_admin_hash = admin_row.password_hash if admin_row else None
    orig_cred_hash = cred_row.password_hash if cred_row else None
    try:
        if admin_row:
            admin_row.password_hash = None
        if cred_row:
            db.delete(cred_row)
        db.commit()

        with TestClient(main.app) as client:
            r = client.post("/api/admin/login", json={"username": "admin", "password": "AnyPassword!1"})
            assert r.status_code == 503
            assert "ADMIN_PASSWORD" in r.json()["detail"]
    finally:
        if admin_row and orig_admin_hash is not None:
            admin_row.password_hash = orig_admin_hash
        if orig_cred_hash is not None:
            db.add(AdminCredential(
                credential_key="master_admin_password",
                password_hash=orig_cred_hash,
                is_temporary=0,
            ))
        db.commit()
        db.close()


def test_windows_agent_installer_download_bootstrap_and_self_revoke():
    import io
    import json
    import zipfile
    from models import EndpointAgent

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    u, tok = _make_user(db)
    enrolled_agent_id = None
    try:
        with TestClient(main.app) as client:
            # 1. Unauthenticated request must be rejected
            unauth = client.get("/api/agent/download-installer")
            assert unauth.status_code == 401

            # 2. Authenticated download returns clean ZIP with bootstrap token
            resp = client.get(
                "/api/agent/download-installer",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert resp.status_code == 200
            assert "application/zip" in resp.headers.get("content-type", "")

            with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
                names = set(zf.namelist())
                assert "omni-agent/agent.py" in names
                assert "omni-agent/install_windows.bat" in names
                assert "omni-agent/uninstall_windows.bat" in names
                assert "omni-agent/enroll_bootstrap.json" in names
                assert not any(n.endswith("agent_config.json") for n in names)

                bootstrap = json.loads(zf.read("omni-agent/enroll_bootstrap.json").decode("utf-8"))
                assert bootstrap.get("backend_url")
                assert bootstrap.get("enroll_token")

            # 3. Enroll device using the bootstrap token
            enroll_resp = client.post(
                "/api/agent/enroll",
                headers={"Authorization": f"Bearer {bootstrap['enroll_token']}"},
                json={
                    "hostname": "TEST-WIN-LAPTOP",
                    "os_info": "Windows 11",
                    "agent_version": "1.0.0",
                },
            )
            assert enroll_resp.status_code == 200
            enroll_data = enroll_resp.json()
            enrolled_agent_id = enroll_data.get("agent_id")
            agent_token = enroll_data.get("agent_token")
            assert enrolled_agent_id
            assert agent_token

            db.expire_all()
            agent_row = db.query(EndpointAgent).filter(EndpointAgent.agent_id == enrolled_agent_id).first()
            assert agent_row is not None
            assert agent_row.user_id == u.id
            assert agent_row.status == "active"

            # 4. Self-revoke via X-Agent-Key
            revoke_resp = client.post(
                "/api/agent/self-revoke",
                headers={"X-Agent-Key": agent_token},
            )
            assert revoke_resp.status_code == 200

            db.expire_all()
            agent_row = db.query(EndpointAgent).filter(EndpointAgent.agent_id == enrolled_agent_id).first()
            assert agent_row is not None
            assert agent_row.status == "revoked"
    finally:
        if enrolled_agent_id:
            db.query(EndpointAgent).filter(EndpointAgent.agent_id == enrolled_agent_id).delete()
        db.query(User).filter(User.id == u.id).delete()
        db.commit()
        db.close()
