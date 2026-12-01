import json
import os
import sys
import uuid
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import main
from database import SessionLocal
from models import User, SecurityScan
from security import create_access_token, hash_password


@pytest.fixture
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def report_test_users_and_scans(db_session):
    suffix = uuid.uuid4().hex[:8]
    user_a = User(
        name=f"Analyst A {suffix}",
        email=f"analyst_a_{suffix}@test.local",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("TestPass123!"),
    )
    user_b = User(
        name=f"Analyst B {suffix}",
        email=f"analyst_b_{suffix}@test.local",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("TestPass123!"),
    )
    admin_u = db_session.query(User).filter(User.email == "admin@omni-guard.local").first()
    if not admin_u:
        pytest.fail("Consolidated admin@omni-guard.local account is missing")
    db_session.add_all([user_a, user_b])
    db_session.commit()
    db_session.refresh(user_a)
    db_session.refresh(user_b)

    web_scan = SecurityScan(
        user_id=user_a.id,
        scan_type="url",
        target="https://phishing-verify-demo.xyz/login",
        verdict="MALICIOUS",
        risk_score=88,
        confidence_score=92,
        confidence_level="HIGH",
        scanner_version="web-risk-engine-v2.1",
        status="completed",
        hash_val="a" * 64,
        request_metadata=json.dumps({
            "domain": "phishing-verify-demo.xyz",
            "domainEntropy": 4.45,
            "sslVerified": False,
            "ipHostFlag": False,
        }),
        findings=json.dumps({
            "negative_signals": ["Suspicious phishing keyword 'verify' in domain"],
            "positive_signals": [],
            "recommendation": "Block domain in DNS resolver.",
        }),
    )
    file_scan = SecurityScan(
        user_id=user_a.id,
        scan_type="file",
        target="payload_<script>alert(1)</script>.exe",
        verdict="HIGH RISK",
        risk_score=76,
        confidence_score=85,
        confidence_level="HIGH",
        scanner_version="file-risk-engine-v2.1",
        status="completed",
        hash_val="b" * 64,
        request_metadata=json.dumps({
            "fileSize": "124 KB",
            "fileType": "PE32 Executable",
            "peEntropy": 7.6,
        }),
        findings=json.dumps({
            "negative_signals": ["High Shannon entropy (7.6/8.0)"],
            "yaraRuleHit": "Suspicious_Packer_UPX",
        }),
    )
    voice_scan = SecurityScan(
        user_id=user_a.id,
        scan_type="voice",
        target="+1-555-0199",
        verdict="SUSPICIOUS",
        risk_score=62,
        confidence_score=78,
        confidence_level="MEDIUM",
        scanner_version="voice-vishing-v1.0",
        status="completed",
        hash_val="c" * 64,
        request_metadata=json.dumps({
            "caller_id": "+1-555-0199",
            "carrier": "VoIP Gateway",
            "duration": 42.5,
        }),
        findings=json.dumps({
            "indicators": [
                {
                    "category": "Urgency Coercion",
                    "severity": "HIGH",
                    "evidence_text": "Account will be suspended in 10 minutes",
                    "explanation": "Caller used artificial time pressure.",
                }
            ]
        }),
    )
    failed_scan = SecurityScan(
        user_id=user_a.id,
        scan_type="file",
        target="corrupted_archive.zip",
        verdict="UNKNOWN",
        risk_score=0,
        status="failed",
        hash_val=None,
        request_metadata=json.dumps({"fileSize": "0 B"}),
        findings=json.dumps({}),
    )
    other_scan = SecurityScan(
        user_id=user_b.id,
        scan_type="url",
        target="https://private-user-b.example.com",
        verdict="SAFE",
        risk_score=5,
        status="completed",
        hash_val="d" * 64,
        request_metadata=json.dumps({"domain": "private-user-b.example.com"}),
        findings=json.dumps({}),
    )

    db_session.add_all([web_scan, file_scan, voice_scan, failed_scan, other_scan])
    db_session.commit()
    for s in (web_scan, file_scan, voice_scan, failed_scan, other_scan):
        db_session.refresh(s)

    yield {
        "user_a": user_a,
        "user_b": user_b,
        "admin": admin_u,
        "token_a": create_access_token({"sub": str(user_a.id), "email": user_a.email, "role": "user"}),
        "token_b": create_access_token({"sub": str(user_b.id), "email": user_b.email, "role": "user"}),
        "token_admin": create_access_token({"sub": str(admin_u.id), "email": admin_u.email, "role": "admin"}),
        "web_scan": web_scan,
        "file_scan": file_scan,
        "voice_scan": voice_scan,
        "failed_scan": failed_scan,
        "other_scan": other_scan,
    }

    # Cleanup test rows
    db_session.query(SecurityScan).filter(
        SecurityScan.id.in_([web_scan.id, file_scan.id, voice_scan.id, failed_scan.id, other_scan.id])
    ).delete(synchronize_session=False)
    db_session.query(User).filter(
        User.id.in_([user_a.id, user_b.id])
    ).delete(synchronize_session=False)
    db_session.commit()


def test_reports_require_authentication(report_test_users_and_scans):
    scan_id = report_test_users_and_scans["web_scan"].id
    with TestClient(main.app) as client:
        assert client.get("/api/reports/general").status_code == 401
        assert client.get("/api/reports/scans").status_code == 401
        assert client.get(f"/api/reports/scans/{scan_id}").status_code == 401
        assert client.get(f"/api/reports/scans/{scan_id}/export").status_code == 401


def test_ownership_isolation_and_admin_access(report_test_users_and_scans):
    data = report_test_users_and_scans
    headers_a = {"Authorization": f"Bearer {data['token_a']}"}
    headers_b = {"Authorization": f"Bearer {data['token_b']}"}
    headers_admin = {"Authorization": f"Bearer {data['token_admin']}"}

    with TestClient(main.app) as client:
        # User A cannot see User B's scan
        r_forbid = client.get(f"/api/reports/scans/{data['other_scan'].id}", headers=headers_a)
        assert r_forbid.status_code == 404

        # User B's list only contains User B's scan
        r_list_b = client.get("/api/reports/scans", headers=headers_b)
        assert r_list_b.status_code == 200
        ids_b = [item["scan_id"] for item in r_list_b.json()["reports"]]
        assert data["other_scan"].id in ids_b
        assert data["web_scan"].id not in ids_b

        # Admin can access both
        r_admin = client.get(f"/api/reports/scans/{data['other_scan'].id}", headers=headers_admin)
        assert r_admin.status_code == 200
        assert r_admin.json()["scan_id"] == data["other_scan"].id


def test_individual_reports_content_and_no_duplication(db_session, report_test_users_and_scans):
    data = report_test_users_and_scans
    headers_a = {"Authorization": f"Bearer {data['token_a']}"}
    before_count = db_session.query(SecurityScan).count()

    with TestClient(main.app) as client:
        # Web report
        rw = client.get(f"/api/reports/scans/{data['web_scan'].id}", headers=headers_a)
        assert rw.status_code == 200
        web_rep = rw.json()
        assert web_rep["module_name"] == "Web Protection"
        assert web_rep["executive_summary"]["target"] == "https://phishing-verify-demo.xyz/login"
        assert web_rep["executive_summary"]["risk_score"] == 88
        assert "Original URL" in web_rep["scan_details"]["target_metadata"]

        # File report
        rf = client.get(f"/api/reports/scans/{data['file_scan'].id}", headers=headers_a)
        assert rf.status_code == 200
        file_rep = rf.json()
        assert file_rep["module_name"] == "File Protection"
        assert file_rep["scan_details"]["cryptographic_hash"] == "b" * 64
        assert file_rep["scan_details"]["target_metadata"]["File Type"] == "PE32 Executable"

        # Voice report
        rv = client.get(f"/api/reports/scans/{data['voice_scan'].id}", headers=headers_a)
        assert rv.status_code == 200
        voice_rep = rv.json()
        assert voice_rep["module_name"] == "Voice Protection"
        assert len(voice_rep["findings_and_evidence"]["structured_indicators"]) == 1
        assert any("not definitive legal proof" in lim.lower() for lim in voice_rep["limitations"])

        # Failed / incomplete scan must NOT claim safety
        rfail = client.get(f"/api/reports/scans/{data['failed_scan'].id}", headers=headers_a)
        assert rfail.status_code == 200
        fail_rep = rfail.json()
        assert fail_rep["executive_summary"]["scan_status"] == "failed"
        assert "FAILED" in fail_rep["executive_summary"]["risk_level"]
        assert "did not complete" in fail_rep["executive_summary"]["narrative"].lower()
        assert all(c["status"] != "PASSED" for c in fail_rep["security_checks"])

        # General report preserves accurate count for User A (4 scans)
        rgen = client.get("/api/reports/general", headers=headers_a)
        assert rgen.status_code == 200
        assert rgen.json()["total_scans"] == 4

        # Export HTML escapes XSS in filename and returns 200
        rexp = client.get(f"/api/reports/scans/{data['file_scan'].id}/export?format=html", headers=headers_a)
        assert rexp.status_code == 200
        assert "<script>alert(1)</script>" not in rexp.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rexp.text

    after_count = db_session.query(SecurityScan).count()
    assert after_count == before_count
