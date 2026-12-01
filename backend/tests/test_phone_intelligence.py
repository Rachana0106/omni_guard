import os
import sys
import uuid
import pytest
import httpx
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import SessionLocal
from models import User, PhoneInvestigation, AuditLog
from security import create_access_token, hash_password
from phone_intelligence import (
    PhoneIntelligenceService,
    validate_outbound_url_for_ssrf,
    mask_phone_number,
)


@pytest.fixture
def phone_test_users():
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    u1 = User(
        name=f"Phone User 1 {suffix}",
        email=f"phone_u1_{suffix}@example.com",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("PhonePass!2026"),
    )
    u2 = User(
        name=f"Phone User 2 {suffix}",
        email=f"phone_u2_{suffix}@example.com",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("PhonePass!2026"),
    )
    db.add_all([u1, u2])
    db.commit()
    db.refresh(u1)
    db.refresh(u2)

    yield {
        "u1": u1,
        "u2": u2,
        "t1": create_access_token({"sub": str(u1.id), "email": u1.email, "role": "user"}),
        "t2": create_access_token({"sub": str(u2.id), "email": u2.email, "role": "user"}),
    }

    db.query(PhoneInvestigation).filter(PhoneInvestigation.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(AuditLog).filter(AuditLog.actor_user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(User).filter(User.id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.commit()
    db.close()


def test_phone_ssrf_and_masking():
    assert validate_outbound_url_for_ssrf("http://apilayer.net/api/validate")[0] is False
    assert validate_outbound_url_for_ssrf("https://127.0.0.1/api")[0] is False
    assert validate_outbound_url_for_ssrf("https://evil.example.com/api")[0] is False
    assert validate_outbound_url_for_ssrf("https://apilayer.net/api/validate")[0] is True
    assert "***" in mask_phone_number("+14155550199")


def test_phone_endpoints_require_auth_and_isolate_users(phone_test_users):
    h1 = {"Authorization": f"Bearer {phone_test_users['t1']}"}
    h2 = {"Authorization": f"Bearer {phone_test_users['t2']}"}

    with TestClient(main.app) as client:
        # Unauthenticated requests rejected
        assert client.post("/api/voice/phone-intelligence/lookup", json={"phone_number": "+14155550199"}).status_code == 401
        assert client.get("/api/voice/phone-intelligence/history").status_code == 401
        assert client.get("/api/voice/phone-intelligence/status").status_code == 401
        assert client.get("/api/voice/caller-lookup?phone=%2B14155550199").status_code == 401

        # Valid synthetic number lookup for User 1
        r_ok = client.post(
            "/api/voice/phone-intelligence/lookup",
            headers=h1,
            json={"phone_number": "+1 415-555-0199", "default_region": "US"},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["normalized_e164"] == "+14155550199"
        assert "does NOT retrieve private personal names" in body["limitations_disclaimer"]

        # Invalid format handled gracefully
        r_bad = client.post(
            "/api/voice/phone-intelligence/lookup",
            headers=h1,
            json={"phone_number": "not-a-phone-abc", "default_region": "US"},
        )
        assert r_bad.status_code == 200
        assert r_bad.json()["valid"] is False
        assert r_bad.json()["source_status"] == "INVALID_FORMAT"

        # User 2 history does not contain User 1's investigation
        r_h1 = client.get("/api/voice/phone-intelligence/history", headers=h1)
        r_h2 = client.get("/api/voice/phone-intelligence/history", headers=h2)
        assert len(r_h1.json()) >= 1
        assert len(r_h2.json()) == 0


@pytest.mark.anyio
async def test_provider_timeout_and_http_error_handling():
    svc = PhoneIntelligenceService()
    svc.enabled = True
    svc.provider = "numverify"
    svc.api_key = "synthetic_test_key"

    with patch("phone_intelligence.httpx.AsyncClient") as mock_client:
        mock_inst = AsyncMock()
        mock_inst.get.side_effect = httpx.TimeoutException("Timed out")
        mock_client.return_value.__aenter__.return_value = mock_inst

        res_to = await svc.lookup("+14155550199", default_region="US")
        assert res_to.source_status == "PROVIDER_TIMEOUT"

        mock_inst.get.side_effect = None
        mock_inst.get.return_value = httpx.Response(503, json={"error": "unavailable"})
        res_http = await svc.lookup("+14155550199", default_region="US")
        assert res_http.source_status == "PROVIDER_UNAVAILABLE"
