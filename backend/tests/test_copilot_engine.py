"""
OMNI COPILOT - Comprehensive Automated Test Suite
Tests:
1. Provider health and discovery
2. Live Scan Report Dissection (Web, File, Voice, Endpoint)
3. Code Debugging & Security Remediation
4. Safe Diagnostic Tool Registry Execution
5. Fallback Resilience & Offline Brain
6. Live HTTP API integration with FastAPI server
"""

import unittest
import sys
import os
import json
import urllib.request
import urllib.error

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from copilot_engine import (
    copilot_brain,
    detect_user_intent,
    dissect_scan_result,
    execute_authorized_tool,
    PROJECT_KNOWLEDGE,
)


class TestCopilotEngine(unittest.TestCase):

    def test_01_copilot_status(self):
        """Verify provider detection and status reporting."""
        status = copilot_brain.get_provider_status()
        self.assertIn("mode", status)
        self.assertIn("active_model", status)
        self.assertIn("groq_online", status)
        self.assertIn("ollama_online", status)
        print(f"\n[PASS] Copilot Provider Status: Mode={status['mode']}, Model={status['active_model']}")

    def test_02_web_scan_dissection(self):
        """Verify Copilot dissects live Web Protection scan results."""
        web_result = {
            "url": "http://g00gle-login-verify.top/auth/update.php",
            "risk_score": 92,
            "verdict": "Malicious Phishing Attack",
            "threatFactors": [
                "Punycode homoglyph spoofing detected (g00gle)",
                "Suspicious TLD (.top) associated with abuse",
                "Credential harvesting pattern detected in query URI"
            ],
            "entropy": 4.88,
            "homoglyph_detected": True
        }
        dissection = dissect_scan_result(web_result, "Web Protection")
        self.assertTrue(dissection["has_result"])
        self.assertEqual(dissection["score"], 92)
        self.assertIn("Homoglyph / Punycode characters detected in domain", dissection["findings"])
        print(f"\n[PASS] Web Dissection Findings: {dissection['findings']}")

    def test_03_file_scan_dissection(self):
        """Verify Copilot dissects live File Analysis & Quarantine results."""
        file_result = {
            "fileName": "invoice_payment_macro.xlsm.exe",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "risk_score": 98,
            "verdict": "Critical Trojan Dropper",
            "is_packed": True
        }
        dissection = dissect_scan_result(file_result, "File Protection")
        self.assertTrue(dissection["has_result"])
        self.assertEqual(dissection["score"], 98)
        self.assertIn("Packed or encrypted sections detected in binary headers", dissection["findings"])
        print(f"\n[PASS] File Dissection: {dissection['evidence']}")

    def test_04_voice_scan_dissection(self):
        """Verify Copilot dissects live Voice Deepfake scan telemetry."""
        voice_result = {
            "risk_score": 89,
            "verdict": "AI-Synthesized Voice Clone",
            "indicators": [
                {
                    "category": "Synthetic Acoustic Artifact",
                    "explanation": "High Mel cepstral distortion and silence flattening",
                    "evidence_text": "Please transfer funds immediately to avoid arrest"
                }
            ],
            "recommendations": [
                "Block wire transfer authorization immediately",
                "Alert SOC Security Operations"
            ]
        }
        dissection = dissect_scan_result(voice_result, "Voice Protection")
        self.assertTrue(dissection["has_result"])
        self.assertEqual(dissection["score"], 89)
        self.assertTrue(len(dissection["findings"]) > 0)
        self.assertTrue(len(dissection["countermeasures"]) > 0)
        print(f"\n[PASS] Voice Dissection: Findings={dissection['findings']}, Countermeasures={dissection['countermeasures']}")

    def test_05_safe_tools_execution(self):
        """Verify diagnostic tool registry securely executes allowed commands."""
        url_res = execute_authorized_tool("tool_scan_url", {"url": "http://evil-tracker-spoof.xyz/login"})
        self.assertIn("risk_score", url_res)
        self.assertIn("verdict", url_res)

        telemetry_res = execute_authorized_tool("tool_endpoint_telemetry", {})
        self.assertIn("cpu_percent", telemetry_res)
        self.assertIn("ram_used_gb", telemetry_res)

        arch_res = execute_authorized_tool("tool_project_architecture", {})
        self.assertEqual(arch_res["name"], "OMNI-GUARD")
        print("\n[PASS] All Authorized Tools (URL scan, telemetry, architecture) executed correctly.")

    def test_06_code_debugging_intent(self):
        """Verify Copilot classifies intent and generates debugging recommendations."""
        faulty_query = "We got a 400 bad request error on /api/telemetry/web-scan because domain parameter was missing"
        intent = detect_user_intent(faulty_query, {"page": "Web Protection"})
        self.assertEqual(intent, "CODE_DEBUG")

        res = copilot_brain.process_chat(
            message=faulty_query,
            history=[],
            page_context={"page": "Web Protection", "route": "/web-protection", "errors": ["400 Bad Request: Missing domain"]}
        )
        self.assertIn("reply", res)
        self.assertTrue(len(res["reply"]) > 50)
        print(f"\n[PASS] Code Debugging Reply Generated (Mode: {res.get('mode')}):\n{res['reply'][:180]}...")

    def test_07_live_http_chat_endpoint(self):
        """Verify HTTP POST /api/chat against the live running server."""
        url = "http://localhost:8000/api/chat"
        payload = {
            "message": "Explain how OMNI-GUARD handles zero-day entropy anomalies in PE files.",
            "page_context": {
                "page": "File Protection",
                "route": "/file-protection",
                "purpose": "Static and dynamic analysis of binaries"
            },
            "history": []
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as res:
                self.assertEqual(res.status, 200)
                data = json.loads(res.read().decode("utf-8"))
                self.assertIn("reply", data)
                self.assertIn("provider", data)
                self.assertTrue(len(data["reply"]) > 20)
                print(f"\n[PASS] HTTP POST /api/chat returned status 200 via {data.get('provider')}")
        except urllib.error.URLError as e:
            self.fail(f"HTTP request to /api/chat failed: {e}")

    def test_08_live_http_status_endpoint(self):
        """Verify HTTP GET /api/copilot/status returns active health."""
        url = "http://localhost:8000/api/copilot/status"
        req = urllib.request.Request(url)
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                self.assertEqual(res.status, 200)
                data = json.loads(res.read().decode("utf-8"))
                self.assertIn("active_provider", data)
                self.assertIn("tools_count", data)
                self.assertTrue(data["tools_count"] >= 3)
                print(f"\n[PASS] HTTP GET /api/copilot/status returned 200: {data}")
        except urllib.error.URLError as e:
            self.fail(f"HTTP request to /api/copilot/status failed: {e}")


if __name__ == "__main__":
    unittest.main()
