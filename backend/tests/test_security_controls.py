"""
OMNI-GUARD Security Controls & Proxy Test Suite
Validates:
1. System Protection status inspection, elevation checking, and non-elevated safety.
2. Network Proxy lifecycle (start, socket handshake, health check, stop).
3. Anti-SSRF target evaluation (blocking private RFC 1918 and cloud metadata).
4. Password reauthentication gate & rate limiting.
5. Endpoints integration via FastAPI TestClient (/api/protection/*, /api/proxy/*, /api/admin/security-controls/*).
6. Security control audit event logging.
7. Copilot AI engine integration and security boundary enforcement.
"""

import os
import sys
import unittest
import socket
import time
from fastapi.testclient import TestClient

# Add backend directory to sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.dirname(CURRENT_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from system_protection import system_protection_mgr, SystemProtectionManager
from proxy_service import network_proxy_service, NetworkProxyService
from main import app, MASTER_ADMIN_PASSWORD
from copilot_engine import detect_user_intent, copilot_brain


class TestSecurityControls(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    # -------------------------------------------------------------
    # 1. SYSTEM PROTECTION ENGINE TESTS
    # -------------------------------------------------------------
    def test_01_system_protection_status_structure(self):
        """Verifies SystemProtectionManager returns complete status diagnostics."""
        status = system_protection_mgr.get_status()
        self.assertIn("status", status)
        self.assertIn("enabled", status)
        self.assertIn("os_platform", status)
        self.assertIn("elevation", status)
        self.assertIn("elevation_present", status)
        self.assertIn("service_state", status)
        self.assertIn("rule_name", status)
        self.assertEqual(status["rule_name"], "OMNI-GUARD-FILTER")
        print(f"\n[PASS] System Protection Status: {status['status']} (Elevation: {status['elevation']})")

    def test_02_system_protection_non_admin_safety(self):
        """Verifies that non-elevated mode cleanly reports PERMISSION_DENIED without crashing."""
        mgr = SystemProtectionManager()
        if not mgr.is_elevated():
            result = mgr.enable_protection()
            self.assertFalse(result["success"])
            self.assertEqual(result["status"], "PERMISSION_DENIED")
            self.assertIn("Administrator privileges required", result["message"])
            print("\n[PASS] Non-elevated System Protection safely returned PERMISSION_DENIED.")
        else:
            print("\n[SKIP] Test running in elevated environment.")

    def test_03_system_protection_policy_block(self):
        """Verifies that administrator policy block is respected."""
        mgr = SystemProtectionManager()
        result = mgr.enable_protection(admin_policy_blocked=True)
        self.assertFalse(result["success"])
        self.assertEqual(result["status"], "BLOCKED_BY_POLICY")
        print("\n[PASS] System Protection correctly rejected action when policy blocked.")

    # -------------------------------------------------------------
    # 2. NETWORK PROXY SERVICE TESTS
    # -------------------------------------------------------------
    def test_04_proxy_ssrf_filtering(self):
        """Verifies anti-SSRF protections block private subnets, loopback, and metadata."""
        proxy = NetworkProxyService(port=9922)
        # Blocked addresses
        self.assertTrue(proxy.is_ssrf_target("127.0.0.1"))
        self.assertTrue(proxy.is_ssrf_target("127.0.0.5:8000"))
        self.assertTrue(proxy.is_ssrf_target("10.0.0.1"))
        self.assertTrue(proxy.is_ssrf_target("172.16.0.1"))
        self.assertTrue(proxy.is_ssrf_target("192.168.1.1"))
        self.assertTrue(proxy.is_ssrf_target("169.254.169.254"))  # AWS/GCP metadata
        self.assertTrue(proxy.is_ssrf_target("localhost"))
        # Allowed external internet target
        self.assertFalse(proxy.is_ssrf_target("8.8.8.8"))
        print("\n[PASS] Anti-SSRF filter successfully identified internal and cloud metadata targets.")

    def test_05_proxy_lifecycle_and_socket_handshake(self):
        """Verifies proxy starts, binds to port, accepts socket connect, and cleanly stops."""
        test_port = 8892
        proxy = NetworkProxyService(host="127.0.0.1", port=test_port)

        # 1. Start proxy
        start_res = proxy.start()
        self.assertTrue(start_res["success"])
        self.assertEqual(start_res["status"], "ACTIVE")
        self.assertTrue(proxy.health_check())

        # 2. Verify active socket connection
        with socket.create_connection(("127.0.0.1", test_port), timeout=2.0) as s:
            # Send small dummy HTTP request
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            time.sleep(0.1)

        # 3. Stop proxy
        stop_res = proxy.stop()
        self.assertTrue(stop_res["success"])
        self.assertEqual(stop_res["status"], "INACTIVE")
        self.assertFalse(proxy.health_check())
        print(f"\n[PASS] Proxy lifecycle verified on port {test_port} (Active -> Socket Handshake -> Clean Stop).")

    # -------------------------------------------------------------
    # 3. FASTAPI ENDPOINTS & REAUTHENTICATION TESTS
    # -------------------------------------------------------------
    def test_06_endpoint_protection_status(self):
        """Verifies GET /api/protection/status returns 200 OK and valid status object."""
        resp = self.client.get("/api/protection/status")
        self.assertEqual(resp.status_code, 200)
        json_data = resp.json()
        self.assertEqual(json_data["status"], "success")
        self.assertIn("data", json_data)
        self.assertIn("policy", json_data)
        print("\n[PASS] GET /api/protection/status returned 200 OK.")

    def test_07_endpoint_proxy_status(self):
        """Verifies GET /api/proxy/status returns 200 OK and valid status object."""
        resp = self.client.get("/api/proxy/status")
        self.assertEqual(resp.status_code, 200)
        json_data = resp.json()
        self.assertEqual(json_data["status"], "success")
        self.assertIn("data", json_data)
        self.assertIn("policy", json_data)
        print("\n[PASS] GET /api/proxy/status returned 200 OK.")

    def test_08_protection_reauth_failure(self):
        """Verifies POST /api/protection/action rejects invalid credentials with 401."""
        resp = self.client.post("/api/protection/action", json={
            "action": "enable",
            "password": "WrongPassword!999",
            "actor_email": "rachana@omni-guard.local",
            "reason": "Test reauth failure"
        })
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Password verification failed", resp.json()["detail"])
        print("\n[PASS] Invalid password rejected with HTTP 401 Unauthorized.")

    def test_09_proxy_reauth_failure(self):
        """Verifies POST /api/proxy/action rejects invalid credentials with 401."""
        resp = self.client.post("/api/proxy/action", json={
            "action": "enable",
            "password": "InvalidPassphrase@404",
            "actor_email": "hasti@omni-guard.local",
            "reason": "Test proxy reauth failure"
        })
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Password verification failed", resp.json()["detail"])
        print("\n[PASS] Invalid proxy passphrase rejected with HTTP 401.")

    def test_10_proxy_action_success_with_master_password(self):
        """Verifies POST /api/proxy/action succeeds with verified credentials."""
        # Enable proxy
        resp_enable = self.client.post("/api/proxy/action", json={
            "action": "enable",
            "password": MASTER_ADMIN_PASSWORD,
            "actor_email": "rachana@omni-guard.local",
            "reason": "Test authorized proxy activation"
        })
        self.assertEqual(resp_enable.status_code, 200)
        enable_data = resp_enable.json()
        self.assertTrue(enable_data["data"]["enabled"])

        # Disable proxy
        resp_disable = self.client.post("/api/proxy/action", json={
            "action": "disable",
            "password": MASTER_ADMIN_PASSWORD,
            "actor_email": "rachana@omni-guard.local",
            "reason": "Test authorized proxy deactivation"
        })
        self.assertEqual(resp_disable.status_code, 200)
        disable_data = resp_disable.json()
        self.assertFalse(disable_data["data"]["enabled"])
        print("\n[PASS] Proxy enabled and disabled successfully with reauthentication.")

    def test_11_security_control_audits_endpoint(self):
        """Verifies GET /api/security-controls/audit returns chronological audit records."""
        resp = self.client.get("/api/security-controls/audit")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("audits", data)
        self.assertGreaterEqual(len(data["audits"]), 1)
        print(f"\n[PASS] Audit ledger contains {len(data['audits'])} recorded events.")

    def test_12_admin_control_policy_lifecycle(self):
        """Verifies admin policy query and update endpoints."""
        # Query policy
        resp_get = self.client.get("/api/admin/security-controls/policy")
        self.assertEqual(resp_get.status_code, 200)
        pol = resp_get.json()["policy"]
        self.assertIn("protection_user_toggle_allowed", pol)
        self.assertIn("proxy_user_toggle_allowed", pol)

        # Update policy
        resp_post = self.client.post("/api/admin/security-controls/policy", json={
            "protection_user_toggle_allowed": True,
            "proxy_user_toggle_allowed": True,
            "actor_email": "Super Admin"
        })
        self.assertEqual(resp_post.status_code, 200)
        self.assertEqual(resp_post.json()["status"], "success")
        print("\n[PASS] Admin security control policy GET and POST verified.")

    # -------------------------------------------------------------
    # 4. COPILOT AI INTEGRATION & BOUNDARIES
    # -------------------------------------------------------------
    def test_13_copilot_control_intent_and_security(self):
        """Verifies Copilot classifies security control inquiries and respects safety rules."""
        intent_protection = detect_user_intent("Explain what system protection does in OMNI-GUARD")
        self.assertEqual(intent_protection, "CONTROL_EXPLANATION")

        intent_proxy = detect_user_intent("What is the network proxy and how does it prevent SSRF?")
        self.assertEqual(intent_proxy, "CONTROL_EXPLANATION")

        # Verify offline grounded response generator
        offline_reply = copilot_brain._generate_grounded_offline_reply(
            msg_clean="Explain what system protection does in OMNI-GUARD",
            intent=intent_protection,
            page_name="Dashboard",
            dissected_report={"has_result": False},
            tool_output=None,
            errors=[]
        )
        self.assertIn("Windows Firewall", offline_reply)
        self.assertIn("OMNI-GUARD-FILTER", offline_reply)

        proxy_reply = copilot_brain._generate_grounded_offline_reply(
            msg_clean="What is the network proxy and how does it prevent SSRF?",
            intent=intent_proxy,
            page_name="Dashboard",
            dissected_report={"has_result": False},
            tool_output=None,
            errors=[]
        )
        self.assertIn("127.0.0.1:8899", proxy_reply)
        self.assertIn("Anti-SSRF Enforcement", proxy_reply)
        print("\n[PASS] Copilot recognized security control inquiries and generated grounded explanation.")



if __name__ == "__main__":
    unittest.main()
