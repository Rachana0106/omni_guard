import sys
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app, SCAN_RATE_LIMITS, check_scan_rate_limit
from web_protection_engine import WebProtectionEngine
from malware_engine import MalwareAnalysisEngine

client = TestClient(app)


def test_security_headers_and_auth_cache_control():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "default-src 'none'" in res.headers.get("content-security-policy", "")

    auth_res = client.post("/auth/check-email", json={"email": "nonexistent@example.com"})
    assert auth_res.headers.get("cache-control") == "no-store"


def test_oversized_non_upload_payload_returns_413():
    res = client.post(
        "/api/telemetry/web-scan",
        headers={"Content-Length": str(3 * 1024 * 1024)},
        json={"url": "https://example.com"},
    )
    assert res.status_code == 413


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::1]/",
        "http://10.0.0.1/admin",
        "http://0x7f000001/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://example.com\\test",
    ],
)
def test_ssrf_defenses_block_restricted_targets(blocked_url):
    with pytest.raises(ValueError):
        WebProtectionEngine.validate_url(blocked_url)

    res = client.post("/api/telemetry/web-scan", json={"url": blocked_url})
    assert res.status_code == 400


def test_file_protection_rejects_empty_and_detects_magic_spoofing():
    empty_res = client.post(
        "/api/telemetry/scan-file",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_res.status_code == 400

    # Minimal PE header ("MZ" + e_lfanew=64 + "PE\x00\x00") disguised as .pdf
    pe_bytes = bytearray(128)
    pe_bytes[0:2] = b"MZ"
    pe_bytes[60:64] = (64).to_bytes(4, "little")
    pe_bytes[64:68] = b"PE\x00\x00"

    analysis = MalwareAnalysisEngine.analyze_file(
        contents=bytes(pe_bytes),
        original_filename="../../invoices/payment\nIGNORE_SYSTEM.pdf",
    )
    assert analysis["fileName"] == "paymentIGNORE_SYSTEM.pdf"
    assert analysis["extension_mismatch"] is True
    assert analysis["riskScore"] >= 45
    assert "Spoofing" in analysis["yaraRuleHit"] or analysis["riskScore"] >= 45
    assert "\n" not in analysis["aiExplanation"]


def test_admin_table_allowlist_blocks_sqli_without_auth():
    res = client.get("/api/admin/database/table/users;DROP TABLE users")
    assert res.status_code in (401, 403)


def test_scan_rate_limit_enforces_429():
    test_key = "test-rate-limit-unit"
    SCAN_RATE_LIMITS.pop(test_key, None)
    for _ in range(3):
        check_scan_rate_limit(test_key, limit=3, window_seconds=60)
    with pytest.raises(Exception) as exc_info:
        check_scan_rate_limit(test_key, limit=3, window_seconds=60)
    assert getattr(exc_info.value, "status_code", None) == 429
    SCAN_RATE_LIMITS.pop(test_key, None)
