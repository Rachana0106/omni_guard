"""
OMNI-GUARD Centralized Risk Assessment & Scoring Engine (v3.0)
Provides standardized, explainable, deduplicated scoring across Web, File,
Download, and Voice protection modules:
  - Security Score (0-100): Excellent / Good / Moderate / Weak / Critical
  - Risk Score (0-100): Low Risk / Guarded / Moderate Risk / High Risk / Critical Risk
  - Confidence (0-100): High / Moderate / Low / Insufficient Evidence
  - Coverage (0-100%): Percentage of applicable security checks completed
  - Assessment Status: Safe / Suspicious / Malicious / Unknown / Incomplete
"""

from typing import Any, Dict, List, Optional

ENGINE_VERSION = "omni-risk-v3.0"

WEBSITE_FACTOR_WEIGHTS = {
    "malicious_phishing_evidence": 0.35,
    "malware_payload_indicators": 0.25,
    "domain_reputation_impersonation": 0.15,
    "tls_connection_security": 0.10,
    "redirect_behavior": 0.10,
    "security_configuration": 0.05,
}

FILE_FACTOR_WEIGHTS = {
    "known_malware_signatures": 0.40,
    "executable_behavior_imports": 0.25,
    "format_spoofing_obfuscation": 0.20,
    "embedded_network_indicators": 0.10,
    "structural_entropy_anomaly": 0.05,
}

SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}


def normalize_severity_label(raw: Optional[str]) -> str:
    s = (raw or "Informational").strip().lower()
    if s in ("critical", "crit"):
        return "Critical"
    if s in ("high", "high risk"):
        return "High"
    if s in ("medium", "med", "medium risk", "warning"):
        return "Medium"
    if s in ("low", "low risk"):
        return "Low"
    return "Informational"


def classify_security_score(score: Optional[int]) -> str:
    if score is None:
        return "Incomplete"
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 60:
        return "Moderate"
    if score >= 40:
        return "Weak"
    return "Critical"


def classify_risk_score(risk_score: int) -> str:
    if risk_score >= 80:
        return "Critical Risk"
    if risk_score >= 60:
        return "High Risk"
    if risk_score >= 40:
        return "Elevated Risk"
    if risk_score >= 20:
        return "Moderate Risk"
    return "Low Risk"


def classify_confidence(confidence_score: int) -> str:
    if confidence_score >= 80:
        return "High"
    if confidence_score >= 55:
        return "Moderate"
    if confidence_score >= 30:
        return "Low"
    return "Insufficient Evidence"


def deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicates findings by signal_name/title, keeping the highest severity instance."""
    by_key: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        key = str(item.get("signal_name") or item.get("title") or "").strip().lower()
        if not key:
            continue
        sev = normalize_severity_label(item.get("severity"))
        item_copy = dict(item)
        item_copy["severity"] = sev
        existing = by_key.get(key)
        if not existing or SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(existing["severity"], 0):
            by_key[key] = item_copy
    return sorted(
        by_key.values(),
        key=lambda x: (SEVERITY_ORDER.get(x["severity"], 0), float(x.get("score_impact", x.get("weight", 0)))),
        reverse=True,
    )


def build_assessment(
    *,
    raw_risk_points: float,
    findings: List[Dict[str, Any]],
    completed_checks: int,
    total_checks: int,
    unavailable_checks: List[Dict[str, str]],
    confidence_score: int,
    is_unknown_artifact: bool = False,
    is_incomplete: bool = False,
    factor_weights: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    deduped = deduplicate_findings(findings)
    risk_score = int(min(max(round(raw_risk_points), 0), 100))

    coverage_score = int(round((completed_checks / max(total_checks, 1)) * 100))
    coverage_score = min(max(coverage_score, 0), 100)

    if is_incomplete or coverage_score < 35:
        assessment_status = "Incomplete"
        security_score: Optional[int] = None
    else:
        security_score = 100 - risk_score
        if risk_score >= 65 or any(f["severity"] == "Critical" for f in deduped):
            assessment_status = "Malicious"
        elif risk_score >= 25 or any(f["severity"] in ("High", "Medium") for f in deduped):
            assessment_status = "Suspicious"
        elif is_unknown_artifact:
            assessment_status = "Unknown"
        else:
            assessment_status = "Safe"

    highest_sev = deduped[0]["severity"] if deduped else "Informational"

    return {
        "engine_version": ENGINE_VERSION,
        "security_score": security_score,
        "security_grade": classify_security_score(security_score),
        "risk_score": risk_score,
        "risk_classification": classify_risk_score(risk_score),
        "severity": highest_sev,
        "assessment_status": assessment_status,
        "confidence_score": int(min(max(confidence_score, 0), 100)),
        "confidence_level": classify_confidence(int(min(max(confidence_score, 0), 100))),
        "coverage_score": coverage_score,
        "completed_checks": completed_checks,
        "total_checks": total_checks,
        "unavailable_checks": unavailable_checks,
        "findings_detailed": deduped,
        "factor_weights": factor_weights or WEBSITE_FACTOR_WEIGHTS,
    }
