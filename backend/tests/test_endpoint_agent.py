import os
import sys
import uuid
import tempfile
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")
AGENT_DIR = os.path.join(PROJECT_ROOT, "omni-agent")
for p in (BACKEND_DIR, AGENT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import main
from database import SessionLocal
from models import User, EndpointAgent, EndpointEvent, SecurityScan, Notification, AuditLog
from security import create_access_token, hash_password
from endpoint_service import is_protected_system_path
from monitor import is_excluded_path, wait_for_file_stability, FolderMonitor
from analyzer import analyze_local_file


@pytest.fixture
def agent_test_users():
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    u1 = User(
        name=f"Agent User 1 {suffix}",
        email=f"agt_u1_{suffix}@example.com",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("AgentPass!2026"),
    )
    u2 = User(
        name=f"Agent User 2 {suffix}",
        email=f"agt_u2_{suffix}@example.com",
        role="user",
        account_status="active",
        is_verified=1,
        auth_provider="local",
        password_hash=hash_password("AgentPass!2026"),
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

    # Cleanup
    db.query(EndpointEvent).filter(EndpointEvent.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(EndpointAgent).filter(EndpointAgent.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(SecurityScan).filter(SecurityScan.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(Notification).filter(Notification.user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(AuditLog).filter(AuditLog.actor_user_id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.query(User).filter(User.id.in_([u1.id, u2.id])).delete(synchronize_session=False)
    db.commit()
    db.close()


def test_agent_enrollment_heartbeat_events_and_revocation(agent_test_users):
    h1 = {"Authorization": f"Bearer {agent_test_users['t1']}"}
    h2 = {"Authorization": f"Bearer {agent_test_users['t2']}"}

    with TestClient(main.app) as client:
        # Unauthenticated enroll/heartbeat/events/quarantine/stream rejected
        assert client.post("/api/agent/enroll", json={"hostname": "HOST-1"}).status_code == 401
        assert client.post("/api/agent/heartbeat", json={"agent_id": "AGT-FAKE"}).status_code == 401
        assert client.post("/api/agent/events", json={"file_name": "a.txt"}).status_code == 401
        assert client.post("/api/quarantine/action", json={"file_name": "a.txt", "action": "quarantine"}).status_code == 401
        assert client.get("/api/threats/stream").status_code == 401

        # Enroll agent for User 1
        r_enr = client.post("/api/agent/enroll", headers=h1, json={
            "hostname": "WIN11-TEST-PC",
            "os_info": "Windows 11",
            "agent_version": "v2.2",
        })
        assert r_enr.status_code == 200
        ag_data = r_enr.json()
        ag_token = ag_data["agent_token"]
        assert ag_token.startswith("omni_agt_")

        # Heartbeat succeeds with agent token
        r_hb = client.post(
            "/api/agent/heartbeat",
            headers={"X-Agent-Key": ag_token},
            json={"agent_id": ag_data["agent_id"], "cpu_percent": 4.2, "memory_mb": 42.0, "defender_available": False},
        )
        assert r_hb.status_code == 200
        assert r_hb.json()["status"] == "acknowledged"

        # Agent ingests a suspicious file event + an unsupported file event
        r_ev1 = client.post(
            "/api/agent/events",
            headers={"X-Agent-Key": ag_token},
            json={
                "agent_id": ag_data["agent_id"],
                "event_type": "file_created",
                "file_name": "invoice_test.pdf",
                "source_path": "C:\\Users\\test\\Downloads\\invoice_test.pdf",
                "file_size": 1024,
                "sha256": "e" * 64,
                "status": "completed",
                "risk_score": 78,
                "verdict": "SUSPICIOUS (EXTENSION MISMATCH)",
                "recommendation": "Do not open this file.",
            },
        )
        assert r_ev1.status_code == 200
        ev1_id = r_ev1.json()["event_id"]

        # Retry of exact same file + sha256 within 60s deduplicates to same event_id
        r_ev1_retry = client.post(
            "/api/agent/events",
            headers={"X-Agent-Key": ag_token},
            json={
                "agent_id": ag_data["agent_id"],
                "event_type": "file_created",
                "file_name": "invoice_test.pdf",
                "source_path": "C:\\Users\\test\\Downloads\\invoice_test.pdf",
                "file_size": 1024,
                "sha256": "e" * 64,
                "status": "completed",
                "risk_score": 78,
                "verdict": "SUSPICIOUS (EXTENSION MISMATCH)",
            },
        )
        assert r_ev1_retry.status_code == 200
        assert r_ev1_retry.json()["event_id"] == ev1_id

        # Notification created for User 1, not User 2
        r_notifs = client.get("/api/notifications", headers=h1)
        assert r_notifs.status_code == 200
        assert any("invoice_test.pdf" in n["title"] for n in r_notifs.json().get("notifications", []))

        r_ev2 = client.post(
            "/api/agent/events",
            headers={"X-Agent-Key": ag_token},
            json={
                "agent_id": ag_data["agent_id"],
                "event_type": "file_created",
                "file_name": "blob.unknownext",
                "status": "unsupported",
                "risk_score": 0,
            },
        )
        assert r_ev2.status_code == 200

        # User 1 sees both events; User 2 sees neither
        r_u1 = client.get("/api/threats/events", headers=h1)
        assert r_u1.status_code == 200
        names_u1 = [t["target"] for t in r_u1.json()["threats"]]
        assert "invoice_test.pdf" in names_u1
        assert "blob.unknownext" in names_u1

        r_u2 = client.get("/api/threats/events", headers=h2)
        assert r_u2.status_code == 200
        names_u2 = [t["target"] for t in r_u2.json()["threats"]]
        assert "invoice_test.pdf" not in names_u2

        # Revoke agent token -> subsequent heartbeat rejected with 401
        r_rev = client.post("/api/agent/revoke", headers=h1)
        assert r_rev.status_code == 200
        assert r_rev.json()["revoked_count"] >= 1
        r_hb_after = client.post(
            "/api/agent/heartbeat",
            headers={"X-Agent-Key": ag_token},
            json={"agent_id": ag_data["agent_id"]},
        )
        assert r_hb_after.status_code == 401


def test_local_agent_monitor_and_analyzer():
    # Exclusion checks for partial browser downloads & Office temp files
    assert is_excluded_path("C:\\Users\\test\\Downloads\\setup.crdownload", []) is True
    assert is_excluded_path("C:\\Users\\test\\Downloads\\~$report.docx", []) is True
    assert is_excluded_path("C:\\Users\\test\\Downloads\\harmless.txt", []) is False

    # Protected OS paths
    assert is_protected_system_path(r"C:\Windows\System32\cmd.exe") is True
    assert is_protected_system_path(r"C:\Users\test\Downloads\sample.txt") is False

    with tempfile.TemporaryDirectory() as tmpdir:
        # 1. Watchdog detects a new harmless file
        mon = FolderMonitor(folders=[tmpdir], debounce_seconds=0.1)
        active = mon.start()
        assert len(active) == 1
        try:
            sample_txt = os.path.join(tmpdir, "harmless_note.txt")
            with open(sample_txt, "w", encoding="utf-8") as fh:
                fh.write("Safe diagnostic text content for OMNI-GUARD.")

            assert wait_for_file_stability(sample_txt, timeout_seconds=3.0, poll_interval=0.1) is True
            res_txt = analyze_local_file(sample_txt, enable_defender=False)
            assert res_txt["status"] == "completed"
            assert res_txt["sha256"] and len(res_txt["sha256"]) == 64
            assert res_txt["risk_level"] in ("CLEAN", "LOW")

            # 2. Extension mismatch: MZ header disguised as .pdf
            fake_pdf = os.path.join(tmpdir, "disguised.pdf")
            with open(fake_pdf, "wb") as fh:
                fh.write(b"MZ" + b"\x00" * 128)
            res_mismatch = analyze_local_file(fake_pdf, enable_defender=False)
            assert res_mismatch["risk_score"] >= 75
            assert res_mismatch["findings"]["extension_mismatch"] is True

            # 3. Unsupported extension -> UNKNOWN, never CLEAN
            unk_file = os.path.join(tmpdir, "data.qzx99")
            with open(unk_file, "wb") as fh:
                fh.write(b"\x11\x22\x33\x44" * 16)
            res_unk = analyze_local_file(unk_file, enable_defender=False)
            assert res_unk["status"] == "unsupported"
            assert res_unk["risk_level"] == "UNKNOWN"
        finally:
            mon.stop()


def test_web_protection_ssrf_blocks(agent_test_users):
    h1 = {"Authorization": f"Bearer {agent_test_users['t1']}"}
    with TestClient(main.app) as client:
        for bad_url in ("http://127.0.0.1:8000/admin", "http://169.254.169.254/latest/meta-data", "http://192.168.1.1/"):
            r = client.post("/api/telemetry/web-scan", headers=h1, json={"url": bad_url})
            assert r.status_code == 400


def test_endpoint_agent_states_watchdog_create_modify_delete_and_timeout(agent_test_users):
    import time
    from datetime import datetime, timedelta, timezone
    from models import EndpointAgent

    h1 = {"Authorization": f"Bearer {agent_test_users['t1']}"}
    h2 = {"Authorization": f"Bearer {agent_test_users['t2']}"}

    with TestClient(main.app) as client:
        # Revoke any prior agents for user 1 so initial state is NOT ENROLLED
        client.post("/api/agent/revoke", headers=h1)
        st0 = client.get("/api/agent/status", headers=h1)
        assert st0.status_code == 200
        assert st0.json()["connection_state"] == "NOT ENROLLED"

        # Enroll user 1 device
        enr = client.post(
            "/api/agent/enroll",
            headers=h1,
            json={"hostname": "WIN11-TEST-HOST", "os_info": "Windows 11", "agent_version": "v2.3"},
        )
        assert enr.status_code == 200
        agt_token = enr.json()["agent_token"]
        agt_id = enr.json()["agent_id"]

        # Invalid agent credentials rejected
        bad_hb = client.post("/api/agent/heartbeat", headers={"X-Agent-Key": "omni_agt_invalid"}, json={"status": "active"})
        assert bad_hb.status_code == 401

        # Valid heartbeat -> CONNECTED & Active monitoring health
        hb = client.post(
            "/api/agent/heartbeat",
            headers={"X-Agent-Key": agt_token},
            json={
                "agent_id": agt_id,
                "cpu_percent": 5.2,
                "memory_mb": 48.0,
                "defender_available": True,
                "status": "active",
                "monitoring_status": "Active",
                "configured_folder_count": 2,
                "active_folder_count": 2,
            },
        )
        assert hb.status_code == 200
        st1 = client.get("/api/agent/status", headers=h1)
        assert st1.json()["connection_state"] == "CONNECTED"
        assert st1.json()["display_status"] == "Connected"
        assert st1.json()["monitoring_status"] == "Active"
        assert st1.json()["is_online"] is True

        # Cross-user isolation: user 2 cannot see user 1's agent
        st_u2 = client.get("/api/agent/status", headers=h2)
        assert st_u2.json().get("agent_id") != agt_id

        # Pause -> STANDBY
        client.post("/api/agent/config", headers=h1, json={"paused": True})
        st_standby = client.get("/api/agent/status", headers=h1)
        assert st_standby.json()["connection_state"] == "STANDBY"

        # Resume -> CONNECTED
        client.post("/api/agent/config", headers=h1, json={"paused": False})
        st_resumed = client.get("/api/agent/status", headers=h1)
        assert st_resumed.json()["connection_state"] == "CONNECTED"

        # Watchdog real-time recursive create -> modify -> rename -> delete + folder recovery
        with tempfile.TemporaryDirectory() as tmpdir:
            nested_dir = os.path.join(tmpdir, "nested_sub")
            os.makedirs(nested_dir, exist_ok=True)
            recoverable = os.path.join(tmpdir, "recoverable_folder")
            mon = FolderMonitor(folders=[tmpdir, tmpdir, recoverable], debounce_seconds=0.05)
            active = mon.start()
            assert len(active) == 1
            assert recoverable in mon.skipped_folders
            assert mon.get_monitoring_state() == "Partially Active"
            try:
                # Recover unavailable folder
                os.makedirs(recoverable, exist_ok=True)
                mon.refresh_watchers()
                assert len(mon.active_folders) == 2
                assert mon.get_monitoring_state() == "Active"

                time.sleep(0.25)
                test_file = os.path.join(nested_dir, "e2e_watchdog_test.txt")
                renamed_file = os.path.join(nested_dir, "e2e_watchdog_renamed.txt")
                with open(test_file, "w", encoding="utf-8") as fh:
                    fh.write("initial content")
                time.sleep(0.3)
                with open(test_file, "a", encoding="utf-8") as fh:
                    fh.write("\nmodified content")
                time.sleep(0.3)
                os.rename(test_file, renamed_file)
                time.sleep(0.3)
                os.remove(renamed_file)

                seen_types = []
                deadline = time.monotonic() + 2.5
                while time.monotonic() < deadline and (
                    "file_created" not in seen_types
                    or "file_renamed" not in seen_types
                    or "file_deleted" not in seen_types
                ):
                    try:
                        ev_type, _ = mon.event_queue.get(timeout=0.1)
                        seen_types.append(ev_type)
                    except Exception:
                        pass
                assert "file_created" in seen_types
                assert "file_renamed" in seen_types
                assert "file_deleted" in seen_types
            finally:
                mon.stop()

        # Ingest file_deleted event and verify it appears in recent_events
        ev_del = client.post(
            "/api/agent/events",
            headers={"X-Agent-Key": agt_token},
            json={
                "agent_id": agt_id,
                "event_type": "file_deleted",
                "file_name": "e2e_watchdog_test.txt",
                "file_path": "C:\\Users\\test\\Downloads\\e2e_watchdog_test.txt",
                "file_size": 0,
                "file_type": "Deleted File",
                "risk_score": 15,
                "risk_level": "LOW RISK",
                "verdict": "File Deleted",
            },
        )
        assert ev_del.status_code == 200
        st_ev = client.get("/api/agent/status", headers=h1).json()
        assert any(e["event_type"] == "file_deleted" for e in st_ev["recent_events"])

        # Simulate heartbeat timeout -> DISCONNECTED
        from database import SessionLocal
        db = SessionLocal()
        try:
            ag_row = db.query(EndpointAgent).filter(EndpointAgent.agent_id == agt_id).first()
            ag_row.last_heartbeat = datetime.now(timezone.utc) - timedelta(seconds=120)
            db.commit()
        finally:
            db.close()

        st_disc = client.get("/api/agent/status", headers=h1).json()
        assert st_disc["connection_state"] == "DISCONNECTED"
        assert st_disc["is_online"] is False

        # Re-send heartbeat -> automatic recovery to CONNECTED
        hb2 = client.post(
            "/api/agent/heartbeat",
            headers={"X-Agent-Key": agt_token},
            json={"agent_id": agt_id, "status": "active"},
        )
        assert hb2.status_code == 200
        assert client.get("/api/agent/status", headers=h1).json()["connection_state"] == "CONNECTED"

        # Cleanup
        client.post("/api/agent/revoke", headers=h1)
        assert client.get("/api/agent/status", headers=h1).json()["connection_state"] == "NOT ENROLLED"

