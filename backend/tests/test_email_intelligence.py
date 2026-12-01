"""
Comprehensive test suite for OMNI-GUARD Email Intelligence + OMNI Copilot integration.
Uses synthetic safe test emails only.
"""

import io
import os
import sys
import uuid
from email.message import EmailMessage

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from main import app  # noqa: E402
from database import Base, engine, SessionLocal  # noqa: E402
from models import User  # noqa: E402
from security import create_access_token, hash_password  # noqa: E402
import copilot_engine  # noqa: E402


client = TestClient(app)


def _create_user_token(role: str = "user") -> tuple[int, dict]:
    db = SessionLocal()
    try:
        email_addr = f"email_test_{uuid.uuid4().hex[:8]}@example.com"
        user = User(
            name="Email Test User",
            email=email_addr,
            password_hash=hash_password("StrongPass!234"),
            role=role,
            account_status="active",
            is_verified=1,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        token = create_access_token({"sub": str(user.id), "email": user.email, "role": user.role})
        return user.id, {"Authorization": f"Bearer {token}"}
    finally:
        db.close()


def _build_synthetic_phishing_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = '"PayPal Security Team" <support@paypa1-verify.xyz>'
    msg["To"] = "victim@example.com"
    msg["Cc"] = "audit@example.com"
    msg["Reply-To"] = "attacker.drop@gmail.com"
    msg["Return-Path"] = "<bounce@suspicious-relay.top>"
    msg["Subject"] = "URGENT ACTION REQUIRED: Verify your password within 24 hours"
    msg["Date"] = "Tue, 01 Dec 2026 10:00:00 +0000"
    msg["Message-ID"] = "<fake-123@paypa1-verify.xyz>"
    msg["Received"] = "from mail.suspicious-relay.top (198.51.100.42) by mx.example.com; Tue, 01 Dec 2026 10:00:01 +0000"
    msg["Authentication-Results"] = "mx.example.com; spf=fail; dkim=fail; dmarc=fail"

    html_body = """
    <html><body>
    <p>Dear customer, your account will be suspended within 24 hours unless you verify your account immediately.</p>
    <p>Click here: <a href="http://198.51.100.42/login?redirect=https://bit.ly/3phish">https://www.paypal.com/signin</a></p>
    </body></html>
    """
    msg.set_content("Your account will be suspended. Verify your password at http://198.51.100.42/login")
    msg.add_alternative(html_body, subtype="html")
    msg.add_attachment(
        b"MZ_SYNTHETIC_TEST_BYTES_NOT_EXECUTABLE",
        maintype="application",
        subtype="x-msdownload",
        filename="invoice.pdf.exe",
    )
    return msg.as_bytes()


def test_email_intelligence_end_to_end():
    Base.metadata.create_all(bind=engine)
    _, headers_a = _create_user_token("user")
    _, headers_b = _create_user_token("user")

    # 1. Invalid / empty input rejected
    bad_resp = client.post("/api/email/analyze", json={"raw_content": "   "}, headers=headers_a)
    assert bad_resp.status_code == 400

    # 2. Valid header-only analysis with missing SPF/DKIM/DMARC
    hdr_only = (
        "From: newsletter@example.org\n"
        "To: user@example.com\n"
        "Subject: Monthly Digest\n"
        "Date: Tue, 01 Dec 2026 09:00:00 +0000\n"
        "Message-ID: <digest-1@example.org>\n"
        "Received: from mail.example.org (203.0.113.10) by mx.example.com; Tue, 01 Dec 2026 09:00:01 +0000\n"
    )
    r_hdr = client.post(
        "/api/email/analyze",
        json={"raw_content": hdr_only, "input_mode": "headers", "investigation_name": "Digest Check"},
        headers=headers_a,
    )
    assert r_hdr.status_code == 200, r_hdr.text
    d_hdr = r_hdr.json()
    assert d_hdr["spf_status"] == "MISSING"
    assert d_hdr["dkim_status"] == "MISSING"
    assert d_hdr["dmarc_status"] == "MISSING"

    # 3. Full .eml upload with spoofing, Reply-To mismatch, suspicious URLs, double-ext attachment, phishing
    eml_bytes = _build_synthetic_phishing_eml()
    r_eml = client.post(
        "/api/email/upload",
        files={"file": ("phish_test.eml", io.BytesIO(eml_bytes), "message/rfc822")},
        data={"investigation_name": "Synthetic Phish EML"},
        headers=headers_a,
    )
    assert r_eml.status_code == 200, r_eml.text
    d_eml = r_eml.json()
    scan_uid = d_eml["scan_uid"]
    assert d_eml["risk_score"] >= 80
    assert d_eml["risk_classification"] == "Critical"
    assert d_eml["spf_status"] == "FAIL"
    assert d_eml["dkim_status"] == "FAIL"
    assert d_eml["dmarc_status"] == "FAIL"
    assert len(d_eml["spoofing_indicators"]) >= 1
    assert any(u["is_ip_url"] and u["misleading_link_text"] for u in d_eml["urls"])
    assert any(a["has_double_extension"] and a["is_suspicious_type"] for a in d_eml["attachments"])

    # 4. Scan history persistence & search
    r_list = client.get("/api/email/scans?search=Synthetic", headers=headers_a)
    assert r_list.status_code == 200
    assert any(s["scan_uid"] == scan_uid for s in r_list.json()["scans"])

    # 5. User isolation: User B cannot read, export PDF, or delete User A's scan
    assert client.get(f"/api/email/scans/{scan_uid}", headers=headers_b).status_code == 404
    assert client.get(f"/api/email/reports/{scan_uid}/pdf", headers=headers_b).status_code == 404
    assert client.delete(f"/api/email/scans/{scan_uid}", headers=headers_b).status_code == 404

    # 6. PDF report generation
    r_pdf = client.get(f"/api/email/reports/{scan_uid}/pdf", headers=headers_a)
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")

    # 7. OMNI Copilot contextual questions + AI unavailable fallback
    orig_key = copilot_engine.copilot_brain.groq_api_key
    try:
        copilot_engine.copilot_brain.groq_api_key = ""
        r_cop = client.post(
            "/api/email/copilot/chat",
            json={
                "scan_id": scan_uid,
                "message": "Why is this email suspicious? Explain the SPF/DKIM/DMARC findings and compare previous scans.",
            },
            headers=headers_a,
        )
        assert r_cop.status_code == 200, r_cop.text
        reply = r_cop.json()["reply"]
        assert "Forensic Analysis" in reply or "Risk" in reply
    finally:
        copilot_engine.copilot_brain.groq_api_key = orig_key

    # 8. Dashboard & Email statistics
    r_stats = client.get("/api/email/statistics", headers=headers_a)
    assert r_stats.status_code == 200
    assert r_stats.json()["total_analyzed"] >= 2
    assert r_stats.json()["critical_threats"] >= 1

    r_dash = client.get("/api/dashboard/summary", headers=headers_a)
    assert r_dash.status_code == 200
    assert r_dash.json()["emailSecurity"]["totalAnalyzed"] >= 2

    # 9. Delete scan
    r_del = client.delete(f"/api/email/scans/{scan_uid}", headers=headers_a)
    assert r_del.status_code == 200
    assert client.get(f"/api/email/scans/{scan_uid}", headers=headers_a).status_code == 404
