import os
import sys
import uuid
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import Base, SessionLocal, engine
from models import AuditLog, PhoneInvestigation, SecurityScan, User, VoiceConversation
from security import hash_password


def test_google_libphonenumber_phone_intelligence_e2e():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    email_a = f"phone_a_{suffix}@example.com"
    email_b = f"phone_b_{suffix}@example.com"
    pwd = "PhoneIntelPass!2026"

    user_a = User(
        name=f"Phone User A {suffix}",
        email=email_a,
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password(pwd),
    )
    user_b = User(
        name=f"Phone User B {suffix}",
        email=email_b,
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password(pwd),
    )
    db.add_all([user_a, user_b])
    db.commit()
    db.refresh(user_a)
    db.refresh(user_b)

    try:
        with TestClient(main.app) as client:
            r_login_a = client.post("/auth/login", json={"email": email_a, "password": pwd})
            assert r_login_a.status_code == 200
            headers_a = {"Authorization": f"Bearer {r_login_a.json()['access_token']}"}

            r_login_b = client.post("/auth/login", json={"email": email_b, "password": pwd})
            assert r_login_b.status_code == 200
            headers_b = {"Authorization": f"Bearer {r_login_b.json()['access_token']}"}

            # 0. Status confirms local-only Google libphonenumber with zero external requests
            r_status = client.get("/api/voice/phone-intelligence/status", headers=headers_a)
            assert r_status.status_code == 200
            st = r_status.json()
            assert st["external_api_requests"] is False
            assert st["provider_selected"] == "google_libphonenumber_local"
            assert st["source"] == "Google libphonenumber (local metadata)"

            # 1. +919876543210
            r_in = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "+919876543210", "default_region": "IN"},
            )
            assert r_in.status_code == 200, r_in.text
            d_in = r_in.json()
            assert d_in["number_submitted"] == "+919876543210"
            assert d_in["normalized_e164"] == "+919876543210"
            assert d_in["formatted_international"] == "+91 98765 43210"
            assert d_in["international_format"] == "+91 98765 43210"
            assert d_in["country_code"] == "IN"
            assert d_in["country_name"] == "India"
            assert d_in["calling_code"] == "+91"
            assert d_in["possible"] is True
            assert d_in["is_possible"] is True
            assert d_in["valid"] is True
            assert d_in["line_type"] == "Mobile"

            # 1b. Different number types: Fixed Line (UK) & Toll-Free (US)
            r_uk = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "+442079460958", "default_region": "GB"},
            )
            assert r_uk.status_code == 200, r_uk.text
            d_uk = r_uk.json()
            assert d_uk["country_code"] == "GB"
            assert d_uk["calling_code"] == "+44"
            assert d_uk["valid"] is True
            assert d_uk["line_type"] == "Fixed Line"

            r_tf = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "+18005550199", "default_region": "US"},
            )
            assert r_tf.status_code == 200, r_tf.text
            d_tf = r_tf.json()
            assert d_tf["line_type"] == "Toll-Free"
            assert d_tf["business_identity"] is None
            assert d_tf["business_verified"] is False
            assert d_tf["risk_score"] == 0
            assert len(d_in["time_zones"]) >= 1
            assert d_in["source"] == "Google libphonenumber (local metadata)"
            assert d_in["business_identity"] is None
            assert d_in["business_verified"] is False
            assert d_in["risk_score"] == 0

            # 2. +14155550199 (structurally valid US NANP number in Google libphonenumber metadata)
            r_us = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "+14155550199", "default_region": "US"},
            )
            assert r_us.status_code == 200, r_us.text
            d_us = r_us.json()
            assert d_us["normalized_e164"] == "+14155550199"
            assert d_us["international_format"] == "+1 415-555-0199"
            assert d_us["country_code"] == "US"
            assert d_us["calling_code"] == "+1"
            assert d_us["is_possible"] is True
            assert d_us["valid"] is True
            assert d_us["risk_score"] == 0

            # 2b. Possible length but NOT valid assigned range (+910000000000)
            r_poss = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "+910000000000", "default_region": "IN"},
            )
            assert r_poss.status_code == 200, r_poss.text
            d_poss = r_poss.json()
            assert d_poss["is_possible"] is True
            assert d_poss["valid"] is False
            assert d_poss["source_status"] == "POSSIBLE_ONLY"
            assert d_poss["risk_score"] == 0  # Never flagged dangerous merely because invalid

            # 3. Invalid phone number
            r_bad = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "not-a-phone", "default_region": "IN"},
            )
            assert r_bad.status_code == 200, r_bad.text
            d_bad = r_bad.json()
            assert d_bad["valid"] is False
            assert d_bad["is_possible"] is False
            assert d_bad["source_status"] == "INVALID_FORMAT"
            assert d_bad["risk_score"] == 0

            # 4. Empty input
            r_empty = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "   ", "default_region": "IN"},
            )
            assert r_empty.status_code == 400

            # 5. Number without country code using India as default region
            r_local = client.post(
                "/api/voice/phone-intelligence/lookup",
                headers=headers_a,
                json={"phone_number": "9876543210", "default_region": "IN"},
            )
            assert r_local.status_code == 200, r_local.text
            d_local = r_local.json()
            assert d_local["normalized_e164"] == "+919876543210"
            assert d_local["country_code"] == "IN"
            assert d_local["calling_code"] == "+91"
            assert d_local["valid"] is True

            # 6. Integrated into Vishing transcript analysis (with caller number)
            r_vish = client.post(
                "/api/voice/analyze-transcript",
                headers=headers_a,
                json={
                    "transcript": "Your bank account will be frozen immediately unless you share your OTP right now.",
                    "caller_id": "+919876543210",
                    "title": "Vishing + Phone Intel Test",
                    "source_type": "transcript",
                },
            )
            assert r_vish.status_code == 200, r_vish.text
            d_vish = r_vish.json()
            assert d_vish["risk_score"] >= 40
            assert d_vish["phone_intelligence"] is not None
            assert d_vish["phone_intelligence"]["normalized_e164"] == "+919876543210"
            assert d_vish["phone_intelligence"]["source"] == "Google libphonenumber (local metadata)"

            # 7. Integrated into Vishing transcript analysis (without caller number)
            r_no_caller = client.post(
                "/api/voice/analyze-transcript",
                headers=headers_a,
                json={
                    "transcript": "Hello, confirming your appointment tomorrow at 10 AM.",
                    "caller_id": "Unknown",
                    "title": "No Caller Test",
                    "source_type": "transcript",
                },
            )
            assert r_no_caller.status_code == 200, r_no_caller.text
            assert r_no_caller.json()["phone_intelligence"] is None

            # 7b. Upload & Microphone workflows with caller_id
            import io, wave
            wav_buf = io.BytesIO()
            with wave.open(wav_buf, "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(16000)
                wf.writeframes(b"\x00\x00" * 1600)
            wav_bytes = wav_buf.getvalue()

            r_up = client.post(
                "/api/voice/upload",
                headers=headers_a,
                files={"file": ("call.wav", wav_bytes, "audio/wav")},
                data={"title": "Upload Test", "source_type": "upload", "caller_id": "+919876543210", "language": "en-IN"},
            )
            assert r_up.status_code == 200, r_up.text
            assert r_up.json()["phone_intelligence"]["normalized_e164"] == "+919876543210"

            r_mic = client.post(
                "/api/voice/upload",
                headers=headers_a,
                files={"file": ("mic.wav", wav_bytes, "audio/wav")},
                data={"title": "Mic Test", "source_type": "microphone", "caller_id": "+442079460958", "language": "en-IN"},
            )
            assert r_mic.status_code == 200, r_mic.text
            assert r_mic.json()["phone_intelligence"]["country_code"] == "GB"
            assert r_mic.json()["phone_intelligence"]["line_type"] == "Fixed Line"

            # 8. User isolation on history
            hist_a = client.get("/api/voice/phone-intelligence/history", headers=headers_a)
            hist_b = client.get("/api/voice/phone-intelligence/history", headers=headers_b)
            assert hist_a.status_code == 200 and hist_b.status_code == 200
            assert len(hist_a.json()) >= 4
            assert len(hist_b.json()) == 0
    finally:
        uid_list = [user_a.id, user_b.id]
        db.query(SecurityScan).filter(SecurityScan.user_id.in_(uid_list)).delete(synchronize_session=False)
        db.query(AuditLog).filter(AuditLog.actor_user_id.in_(uid_list)).delete(synchronize_session=False)
        db.query(PhoneInvestigation).filter(PhoneInvestigation.user_id.in_(uid_list)).delete(synchronize_session=False)
        db.query(VoiceConversation).filter(VoiceConversation.user_id.in_(uid_list)).delete(synchronize_session=False)
        db.query(User).filter(User.id.in_(uid_list)).delete(synchronize_session=False)
        db.commit()
        db.close()
