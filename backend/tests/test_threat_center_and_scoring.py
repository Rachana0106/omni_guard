"""
Regression & End-to-End Tests for Threat Center Actions, False-Positive Risk Scoring,
Notifications, and Folder Monitoring Preservation.
"""

import io
import os
import sys
import uuid
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(os.path.dirname(BACKEND_DIR), "omni-agent")
for p in (BACKEND_DIR, AGENT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from main import app  # noqa: E402
from database import Base, engine, SessionLocal  # noqa: E402
from models import EndpointEvent, Notification, QuarantineRecord, User  # noqa: E402
from security import create_access_token, hash_password  # noqa: E402
import analyzer  # noqa: E402

client = TestClient(app)


def _create_user() -> tuple[int, dict]:
    db = SessionLocal()
    try:
        u = User(
            name="Threat Center Tester",
            email=f"tc_test_{uuid.uuid4().hex[:8]}@example.com",
            password_hash=hash_password("StrongPass!234"),
            role="user",
            account_status="active",
            is_verified=1,
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        tok = create_access_token({"sub": str(u.id), "email": u.email, "role": u.role})
        return u.id, {"Authorization": f"Bearer {tok}"}
    finally:
        db.close()


def test_false_positive_risk_scoring_regression(tmp_path):
    # 1. Ordinary PDF (including high-entropy compressed stream simulation)
    pdf_path = tmp_path / "harmless_report.pdf"
    pdf_path.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + os.urandom(512))
    res_pdf = analyzer.analyze_local_file(str(pdf_path), enable_defender=False)
    assert res_pdf["risk_score"] < 15, res_pdf
    assert res_pdf["risk_level"] == "CLEAN"

    # 2. Ordinary JPG
    jpg_path = tmp_path / "photo.jpg"
    jpg_path.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x11" * 200 + b"\xff\xd9")
    res_jpg = analyzer.analyze_local_file(str(jpg_path), enable_defender=False)
    assert res_jpg["risk_score"] < 15, res_jpg
    assert res_jpg["risk_level"] == "CLEAN"

    # 3. Ordinary TXT
    txt_path = tmp_path / "notes.txt"
    txt_path.write_text("Meeting notes for Q4 security review.\n", encoding="utf-8")
    res_txt = analyzer.analyze_local_file(str(txt_path), enable_defender=False)
    assert res_txt["risk_score"] < 15, res_txt
    assert res_txt["risk_level"] == "CLEAN"

    # 4. Ordinary ZIP
    zip_path = tmp_path / "docs.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("readme.txt", "Safe archive content.")
    res_zip = analyzer.analyze_local_file(str(zip_path), enable_defender=False)
    assert res_zip["risk_score"] < 15, res_zip
    assert res_zip["risk_level"] == "CLEAN"

    # 5. Synthetic suspicious script
    ps_path = tmp_path / "suspicious_test.ps1"
    ps_path.write_text("powershell -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA -WindowStyle Hidden\n", encoding="utf-8")
    res_ps = analyzer.analyze_local_file(str(ps_path), enable_defender=False)
    assert res_ps["risk_score"] >= 40, res_ps
    assert res_ps["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL")

    # 6. EICAR test file in isolated temp dir
    eicar_path = tmp_path / "eicar_test.txt"
    eicar_path.write_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    res_eicar = analyzer.analyze_local_file(str(eicar_path), enable_defender=False)
    assert res_eicar["risk_score"] >= 85, res_eicar
    assert res_eicar["risk_level"] == "CRITICAL"


def test_threat_actions_notifications_and_restore(tmp_path):
    Base.metadata.create_all(bind=engine)
    uid, headers = _create_user()

    # Enroll agent so we can ingest events
    enroll = client.post("/api/agent/enroll", json={"hostname": "TEST-TC-BOX"}, headers=headers)
    assert enroll.status_code == 200
    ag_token = enroll.json()["agent_token"]
    ag_id = enroll.json()["agent_id"]

    # Create a real harmless test file on disk
    test_file = tmp_path / "sample_doc.txt"
    test_file.write_text("Safe document for Threat Center actions.\n", encoding="utf-8")
    ev_id = f"EVT-TC-{uuid.uuid4().hex[:8]}"

    # Ingest completed clean event -> should generate safe-file notification
    ing = client.post(
        "/api/agent/events",
        headers={"X-Agent-Key": ag_token},
        json={
            "event_id": ev_id,
            "agent_id": ag_id,
            "event_type": "file_created",
            "file_name": "sample_doc.txt",
            "file_path": str(test_file),
            "source_path": str(test_file),
            "file_size": test_file.stat().st_size,
            "file_type": "text/plain",
            "status": "completed",
            "risk_score": 0,
            "risk_level": "CLEAN",
            "verdict": "CLEAN",
            "threat_title": "CLEAN: sample_doc.txt",
            "ai_summary": "No threats found.",
            "findings": {"detection_reason": "No malicious signatures found"},
        },
    )
    assert ing.status_code == 200, ing.text

    db = SessionLocal()
    try:
        notif = db.query(Notification).filter(Notification.user_id == uid, Notification.message.like(f"%{ev_id}%")).first()
        assert notif is not None
        assert "No significant threats detected" in notif.title
    finally:
        db.close()

    # 1. Mark Reviewed (must preserve file on disk)
    r_ack = client.post("/api/threats/acknowledge", json={"event_id": ev_id}, headers=headers)
    assert r_ack.status_code == 200
    assert "reviewed_by" in r_ack.json()
    assert test_file.exists()

    # 2. Archive to Evidence Vault (must preserve file on disk)
    r_arch = client.post(
        "/api/quarantine/action",
        json={"file_name": "sample_doc.txt", "file_path": str(test_file), "action": "archive"},
        headers=headers,
    )
    assert r_arch.status_code == 200, r_arch.text
    assert test_file.exists()

    # 3. Enforce Immediate Quarantine (moves file to vault)
    r_q = client.post(
        "/api/quarantine/action",
        json={"file_name": "sample_doc.txt", "file_path": str(test_file), "action": "quarantine"},
        headers=headers,
    )
    assert r_q.status_code == 200, r_q.text
    assert not test_file.exists()
    rec_id = r_q.json()["record_id"]

    # 4. Restore from Quarantine
    r_rest = client.post(
        "/api/quarantine/restore",
        json={"file_name": "sample_doc.txt", "record_id": rec_id, "destination_path": str(test_file)},
        headers=headers,
    )
    assert r_rest.status_code == 200, r_rest.text
    assert test_file.exists()

    # 5. Action History records all actions
    r_hist = client.get("/api/threats/action-history", headers=headers)
    assert r_hist.status_code == 200
    actions = [a["action"] for a in r_hist.json()["actions"]]
    assert "mark_reviewed" in actions
    assert "archive_evidence" in actions
    assert "file_quarantine" in actions
    assert "file_restored" in actions
