import sys
from pathlib import Path
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from risk_assessment import build_assessment, deduplicate_findings, WEBSITE_FACTOR_WEIGHTS
from web_protection_engine import WebProtectionEngine
from malware_engine import MalwareAnalysisEngine, EICAR_TEST_SIGNATURE


@pytest.mark.parametrize(
    "url",
    [
        "https://google.com",
        "https://whatsapp.com",
        "https://microsoft.com",
        "https://github.com",
        "https://wikipedia.org",
        "https://youtube.com",
        "https://amazon.com",
    ],
)
def test_trusted_websites_receive_accurate_high_security_scores(url):
    res = WebProtectionEngine.scan_destination(url)
    assert res["assessment_status"] in ("Safe", "Incomplete")
    if res["assessment_status"] == "Safe":
        assert res["security_score"] >= 85
        assert res["risk_score"] <= 15
        assert res["security_score"] + res["risk_score"] == 100
        assert res["coverage_score"] >= 60
        assert res["security_grade"] in ("Excellent", "Good")


def test_website_redirects_lookalike_and_unreachable_handling(monkeypatch):
    # 1. Valid HTTPS with missing optional headers -> remains Safe/Excellent, not penalized heavily
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_tls_certificate",
        classmethod(lambda cls, host, port=443: {"available": True, "verified": True, "version": "TLSv1.3", "issuer": "DigiCert", "days_until_expiry": 90, "details": "Valid TLS"}),
    )
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_dns_infrastructure",
        classmethod(lambda cls, host: {"a_records": ["93.184.216.34"], "mx_records": ["mail.example.com"], "ns_records": ["ns1.example.com"], "status": "VERIFIED"}),
    )
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_http_transport_and_headers",
        classmethod(lambda cls, u: {"accessible": True, "status_code": 200, "final_url": u, "redirects": [], "headers": {}, "missing_headers": ["Content-Security-Policy", "Permissions-Policy"], "present_headers": ["Strict-Transport-Security"]}),
    )
    monkeypatch.setattr(
        WebProtectionEngine,
        "_query_threat_intelligence",
        classmethod(lambda cls, d, u: {"sources": [{"name": "VirusTotal", "status": "NOT_CONFIGURED", "malicious": False, "details": "No key", "confidence_weight": 0}]}),
    )

    clean = WebProtectionEngine.scan_destination("https://example.com")
    assert clean["security_score"] >= 90
    assert clean["assessment_status"] == "Safe"
    assert len(clean["unavailable_checks"]) >= 1  # External TI unavailable does NOT tank score!

    # 2. Suspicious HTTPS -> HTTP downgrade + cross-domain redirect
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_http_transport_and_headers",
        classmethod(lambda cls, u: {
            "accessible": True,
            "status_code": 200,
            "final_url": "http://evil-relay.example.net/login",
            "redirects": [{"from": "https://example.com/go", "to": "http://evil-relay.example.net/login", "status": 302}],
            "headers": {},
            "missing_headers": [],
            "present_headers": [],
        }),
    )
    redir = WebProtectionEngine.scan_destination("https://example.com/go")
    assert redir["risk_score"] >= 20
    assert redir["security_score"] <= 80

    # 3. Lookalike / phishing domain
    phish = WebProtectionEngine.scan_destination("https://xn--pypal-4ve.top/login")
    assert phish["risk_score"] >= 60
    assert phish["security_score"] <= 40

    # 4. Unreachable website -> Incomplete assessment (not fake Safe 100 or fake Critical 0)
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_tls_certificate",
        classmethod(lambda cls, host, port=443: {"available": False, "verified": False, "error": "Timeout", "details": "Unreachable"}),
    )
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_dns_infrastructure",
        classmethod(lambda cls, host: {"a_records": [], "mx_records": [], "ns_records": [], "status": "UNRESOLVED"}),
    )
    monkeypatch.setattr(
        WebProtectionEngine,
        "_inspect_http_transport_and_headers",
        classmethod(lambda cls, u: {"accessible": False, "status_code": None, "final_url": u, "redirects": [], "headers": {}, "missing_headers": [], "present_headers": []}),
    )
    unreach = WebProtectionEngine.scan_destination("https://nonexistent-omni-guard-test-999999.com")
    assert unreach["assessment_status"] == "Incomplete"
    assert unreach["security_score"] is None
    assert unreach["coverage_score"] < 35


def test_file_analysis_variants_eicar_unknown_and_determinism():
    # Harmless text, PDF, and script
    txt = MalwareAnalysisEngine.analyze_file(b"Hello OMNI-GUARD", "notes.txt")
    assert txt["assessment_status"] == "Safe"
    assert txt["security_score"] >= 90

    pdf = MalwareAnalysisEngine.analyze_file(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF", "report.pdf")
    assert pdf["assessment_status"] == "Safe"
    assert pdf["security_score"] >= 90

    py_script = MalwareAnalysisEngine.analyze_file(b"def add(a, b):\n    return a + b\n", "utils.py")
    assert py_script["assessment_status"] == "Safe"

    # Controlled EICAR test signature (static only, never executed)
    eicar = MalwareAnalysisEngine.analyze_file(EICAR_TEST_SIGNATURE, "eicar.com.txt")
    assert eicar["assessment_status"] == "Malicious"
    assert eicar["risk_score"] >= 80
    assert eicar["security_score"] <= 20
    assert eicar["findings_detailed"][0]["severity"] == "Critical"

    # Unknown binary file -> Unknown (not Safe, not Malicious)
    unknown = MalwareAnalysisEngine.analyze_file(b"\x01\x02\x03\x04BINARYDATA\x00\xff", "blob.dat")
    assert unknown["assessment_status"] == "Unknown"

    # Determinism check
    txt2 = MalwareAnalysisEngine.analyze_file(b"Hello OMNI-GUARD", "notes.txt")
    assert txt["risk_score"] == txt2["risk_score"]
    assert txt["security_score"] == txt2["security_score"]


def test_scoring_deduplication_and_consistency():
    dups = [
        {"signal_name": "phish_url", "severity": "Medium", "weight": 20},
        {"signal_name": "phish_url", "severity": "High", "weight": 35},
    ]
    deduped = deduplicate_findings(dups)
    assert len(deduped) == 1
    assert deduped[0]["severity"] == "High"

    a = build_assessment(
        raw_risk_points=25,
        findings=deduped,
        completed_checks=4,
        total_checks=5,
        unavailable_checks=[{"check": "VT", "reason": "No key"}],
        confidence_score=80,
        factor_weights=WEBSITE_FACTOR_WEIGHTS,
    )
    assert a["security_score"] == 75
    assert a["risk_score"] == 25
    assert a["security_grade"] == "Good"
    assert a["risk_classification"] == "Guarded"
    assert a["coverage_score"] == 80
