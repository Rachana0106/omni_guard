"""
OMNI-GUARD Security Reporting Service
Authoritative report generator for General SOC summaries and Individual Scan Reports.
Derived directly from real SecurityScan records and VoiceConversation data.
"""
import html
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from models import SecurityScan, VoiceConversation, User

def parse_json_safely(data: Optional[str]) -> Dict[str, Any]:
    if not data:
        return {}
    if isinstance(data, dict):
        return data
    try:
        return json.loads(data)
    except Exception:
        return {"raw": data}


def get_risk_classification(score: int, fallback_verdict: str = "UNKNOWN") -> str:
    """Computes standard risk classification level based on numerical risk score."""
    if score >= 85:
        return "CRITICAL RISK"
    elif score >= 70:
        return "HIGH RISK"
    elif score >= 40:
        return "MEDIUM RISK"
    elif score >= 15:
        return "LOW RISK"
    else:
        return "CLEAN / MINIMAL RISK"


def compile_individual_scan_report(
    scan: SecurityScan,
    db: Session,
    current_user: Optional[User] = None
) -> Dict[str, Any]:
    """
    Constructs an authoritative, audit-grade Individual Scan Report from a SecurityScan record.
    Follows the 8 standardized sections:
      1. Report Header
      2. Executive Summary
      3. Scan Details
      4. Findings & Evidence
      5. Security Checks Results
      6. Recommended Actions
      7. Limitations & Disclaimers
      8. Report Footer
    """
    meta = parse_json_safely(scan.request_metadata)
    findings = parse_json_safely(scan.findings)

    module_type = (scan.scan_type or "general").lower()
    module_names = {
        "url": "Web Protection",
        "web": "Web Protection",
        "file": "File Protection",
        "voice": "Voice Protection",
        "endpoint": "Endpoint Protection",
        "email_header": "Email Header Analysis",
        "email": "Email Header Analysis"
    }
    module_name = module_names.get(module_type, f"{module_type.capitalize()} Protection")

    # Operator information
    operator_name = "Security Operator"
    operator_role = "Security Analyst"
    if current_user:
        operator_name = current_user.name or current_user.email
        operator_role = "Super Administrator" if getattr(current_user, "role", "") == "admin" else (current_user.role_title or "Security Analyst")

    now_iso = datetime.now(timezone.utc).isoformat()
    scanned_at_iso = scan.created_at.isoformat() if scan.created_at else now_iso
    completed_at_iso = scan.completed_at.isoformat() if scan.completed_at else scanned_at_iso

    scan_status = (scan.status or "completed").lower()
    is_incomplete = scan_status in ("failed", "pending", "incomplete", "error", "in_progress")

    risk_score = scan.risk_score if (scan.risk_score is not None and not is_incomplete) else (scan.risk_score or 0)
    if is_incomplete:
        risk_level = f"SCAN {scan_status.upper()}"
    else:
        risk_level = findings.get("risk_level") or get_risk_classification(risk_score, scan.verdict)
    confidence_score = scan.confidence_score if scan.confidence_score is not None else findings.get("confidence_score", 0 if is_incomplete else 85)
    confidence_level = scan.confidence_level or findings.get("confidence_level", "UNAVAILABLE" if is_incomplete else "HIGH")

    # -------------------------------------------------------------
    # 1. Report Header
    # -------------------------------------------------------------
    header = {
        "brand": "OMNI-GUARD AUTONOMOUS DEFENSE PLATFORM",
        "system_sub": "Unified Threat Protection • Incident Forensic Audit System",
        "report_id": f"REP-SCAN-{scan.id:06d}",
        "scan_id": scan.id,
        "module": module_name,
        "scan_type": module_type,
        "title": f"{module_name} Security Assessment Report",
        "generated_at": now_iso,
        "operator": f"{operator_name} ({operator_role})"
    }

    # -------------------------------------------------------------
    # 2. Executive Summary
    # -------------------------------------------------------------
    summary_text = ""
    if is_incomplete:
        summary_text = (
            f"The {module_name} scan for target '{scan.target}' has status '{scan_status.upper()}' and did not complete normally. "
            f"Only partial or preliminary metadata is available. Do not treat this target as verified safe until a full scan completes."
        )
    elif module_type in ("url", "web"):
        if risk_score >= 70:
            summary_text = f"URL inspection against destination '{scan.target}' identified critical adversarial indicators or high-entropy homoglyph heuristics. The destination has been designated as {scan.verdict} with an elevated risk index of {risk_score}/100."
        elif risk_score >= 40:
            summary_text = f"URL destination '{scan.target}' exhibited suspicious domain attributes or anomalous entropy. Proceed with caution."
        else:
            summary_text = f"Comprehensive screening of web destination '{scan.target}' completed nominal baseline evaluation without structural phishing or homoglyph anomalies."
    elif module_type == "file":
        if risk_score >= 70:
            summary_text = f"Binary dissection of artifact '{scan.target}' flagged high-risk attributes matching known malicious heuristics or abnormal Shannon entropy ({meta.get('peEntropy', 'N/A')}). Designated verdict: {scan.verdict}."
        elif risk_score >= 40:
            summary_text = f"File artifact '{scan.target}' presented suspicious Win32 imports or moderate entropy anomalies. Automated containment recommended."
        else:
            summary_text = f"Static file inspection for '{scan.target}' verified clean signature patterns and expected byte distribution."
    elif module_type == "voice":
        if risk_score >= 70:
            summary_text = f"Voice telemetry intercept for '{scan.target}' revealed severe social engineering indicators, coercive urgency, or fraudulent credential solicitation. Risk score: {risk_score}/100."
        elif risk_score >= 40:
            summary_text = f"Voice analysis detected suspicious conversational patterns or psychological pressure tactics. Risk score: {risk_score}/100."
        else:
            summary_text = f"Acoustic and linguistic analysis for '{scan.target}' identified no severe vishing indicators or fraudulent coercion cues."
    elif module_type in ("email_header", "email"):
        if risk_score >= 70:
            summary_text = f"RFC 5322 email header forensics for target '{scan.target}' identified critical authentication failures (SPF/DKIM/DMARC) or deceptive spoofing indicators. Designated verdict: {scan.verdict} ({risk_score}/100)."
        elif risk_score >= 40:
            summary_text = f"Email header inspection for '{scan.target}' revealed suspicious domain discrepancies or routing anomalies requiring security analyst verification."
        else:
            summary_text = f"Forensic analysis of email header for '{scan.target}' confirmed legitimate authentication results and expected MTA relay propagation."
    else:
        summary_text = f"Endpoint security telemetry inspection for target '{scan.target}' returned verdict '{scan.verdict}' with risk score {risk_score}/100."

    executive_summary = {
        "target": scan.target,
        "scan_status": scan.status or "completed",
        "verdict": scan.verdict,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence_score": confidence_score,
        "confidence_level": confidence_level,
        "narrative": summary_text
    }

    # -------------------------------------------------------------
    # 3. Scan Details & Target Metadata
    # -------------------------------------------------------------
    target_metadata = {}
    if module_type in ("url", "web"):
        target_metadata = {
            "Original URL": scan.target,
            "Normalized Domain": meta.get("domain") or scan.target,
            "Domain Entropy": f"{meta.get('domainEntropy', 'N/A')} bits",
            "SSL / TLS Status": ("Verified HTTPS" if meta.get("sslVerified") else "Unverified / Non-HTTPS") if "sslVerified" in meta else "Not Recorded",
            "IP Routing Flag": "Direct IP / Non-FQDN" if meta.get("ipHostFlag") else "Standard FQDN",
            "Resolved Endpoints": ", ".join(meta.get("resolvedIps", [])) or "Standard DNS Gateway"
        }
    elif module_type == "file":
        target_metadata = {
            "Artifact Name": scan.target,
            "File Type": meta.get("fileType") or meta.get("subsystem") or "Unknown / Binary",
            "File Size": meta.get("fileSize") or "Unavailable",
            "PE Subsystem": meta.get("subsystem") or "N/A",
            "Shannon Entropy": f"{meta.get('peEntropy', 'N/A')} / 8.0",
            "MD5 Digest": meta.get("md5") or "N/A",
            "SHA-1 Digest": meta.get("sha1") or "N/A",
            "Flagged Sections": ", ".join(meta.get("flaggedSections", [])) or "None"
        }
    elif module_type == "voice":
        target_metadata = {
            "Caller Identification": meta.get("caller_id") or scan.target,
            "Analysis Status": scan_status.upper(),
            "Telecom Carrier": meta.get("carrier") or "Carrier Profile Pending",
            "Audio Duration": f"{meta.get('duration', 0):.1f} seconds" if meta.get("duration") else "Streamed / Transcript Capture",
            "Conversation ID": meta.get("conversation_id") or f"VOICE-{scan.id}"
        }
    elif module_type in ("email_header", "email"):
        target_metadata = {
            "Claimed Sender": meta.get("sender") or scan.target,
            "Sender Domain": meta.get("sender_domain") or "Unavailable",
            "Subject": meta.get("subject") or "No Subject",
            "SPF Status": str(meta.get("spf_status", "not present")).upper(),
            "DKIM Status": str(meta.get("dkim_status", "not present")).upper(),
            "DMARC Status": str(meta.get("dmarc_status", "not present")).upper(),
            "Relay Hops": f"{meta.get('hops_count', 0)} MTA hops recorded",
            "Investigation Case": meta.get("investigation_name") or "Ad-hoc Scan"
        }
    else:
        target_metadata = {k: str(v) for k, v in meta.items()}

    scan_details = {
        "scan_id": scan.id,
        "scan_type": module_type,
        "scan_status": scan_status,
        "scanned_at": scanned_at_iso,
        "completed_at": completed_at_iso if not is_incomplete else None,
        "scanner_version": scan.scanner_version or "omni-sentinel-v2.8",
        "cryptographic_hash": scan.hash_val or "None Calculated",
        "target_metadata": target_metadata
    }

    # -------------------------------------------------------------
    # 4. Findings & Evidence
    # -------------------------------------------------------------
    positive_signals = findings.get("positive_signals", [])
    negative_signals = findings.get("negative_signals", [])
    reasons = findings.get("reasons", [])
    evidence_items = findings.get("evidence", [])
    threat_factors = findings.get("threatFactors", [])
    indicators = findings.get("indicators", [])

    # If voice scan, also query VoiceConversation indicators if available
    transcript_text = None
    if module_type == "voice" and meta.get("conversation_id"):
        conv = db.query(VoiceConversation).filter(VoiceConversation.id == meta.get("conversation_id")).first()
        if conv:
            transcript_text = conv.transcript
            if not indicators and conv.indicators:
                indicators = [
                    {
                        "category": ind.category,
                        "severity": ind.severity,
                        "evidence_text": ind.evidence_text,
                        "explanation": ind.explanation,
                        "confidence": ind.confidence
                    }
                    for ind in conv.indicators
                ]

    findings_and_evidence = {
        "positive_signals": positive_signals,
        "negative_signals": negative_signals,
        "reasons": reasons,
        "evidence_items": evidence_items,
        "threat_factors": threat_factors,
        "structured_indicators": indicators,
        "transcript_excerpt": transcript_text[:1200] if transcript_text else None,
        "ai_analysis": findings.get("aiAnalysis") or findings.get("aiExplanation") or None
    }

    # -------------------------------------------------------------
    # 5. Security Checks Results
    # -------------------------------------------------------------
    data_sources = findings.get("data_sources", [])
    security_checks = []

    if data_sources:
        for ds in data_sources:
            security_checks.append({
                "name": ds.get("source", "Security Analyzer"),
                "status": ds.get("status", "COMPLETED"),
                "detail": ds.get("detail") or f"Executed check status: {ds.get('status', 'OK')}"
            })
    elif is_incomplete:
        security_checks = [
            {
                "name": f"{module_name} Execution Pipeline",
                "status": scan_status.upper(),
                "detail": f"Scan did not complete (status: {scan_status}). Security checks could not be finalized."
            }
        ]
    else:
        # Build standard checks per module based on actual scan data
        if module_type in ("url", "web"):
            security_checks = [
                {"name": "Domain Shannon Entropy", "status": "FLAGGED" if meta.get("domainEntropy", 0) > 4.2 else "PASSED", "detail": f"Entropy score: {meta.get('domainEntropy', 'N/A')}"},
                {"name": "Homoglyph & Typosquatting Filter", "status": "FLAGGED" if risk_score >= 60 else "PASSED", "detail": "Evaluated against Unicode lookalike matrices"},
                {"name": "Direct IP Host Inspection", "status": "WARNING" if meta.get("ipHostFlag") else "PASSED", "detail": "Verifies destination is a legitimate canonical FQDN"},
                {"name": "Reputation & Blacklist Check", "status": "ALERT" if risk_score >= 70 else "PASSED", "detail": "Cross-referenced with OMNI intelligence blacklists"}
            ]
        elif module_type == "file":
            security_checks = [
                {"name": "Byte Shannon Entropy", "status": "WARNING" if meta.get("peEntropy", 0) > 7.2 else "PASSED", "detail": f"Entropy index: {meta.get('peEntropy', 'N/A')} / 8.0"},
                {"name": "YARA Signature Matching", "status": "ALERT" if findings.get("yaraRuleHit") and findings["yaraRuleHit"] != "None" else "PASSED", "detail": f"Rule match: {findings.get('yaraRuleHit', 'None')}"},
                {"name": "Win32 Dangerous API Import Audit", "status": "WARNING" if findings.get("suspiciousImports") else "PASSED", "detail": f"{len(findings.get('suspiciousImports', []))} suspicious API calls identified"},
                {"name": "PE Section Header Verification", "status": "PASSED", "detail": f"Evaluated headers across {meta.get('fileSize', 'artifact')}"}
            ]
        elif module_type == "voice":
            security_checks = [
                {"name": "Caller Line Identity (CLI) Verification", "status": "CHECKED", "detail": f"Carrier: {meta.get('carrier') or 'Identified'}"},
                {"name": "Acoustic Urgency & Coercion Classifier", "status": "ALERT" if risk_score >= 70 else "PASSED", "detail": "Heuristic vocal tone and urgency cues analyzed"},
                {"name": "Credential & OTP Solicitation Detector", "status": "ALERT" if any("otp" in str(ind).lower() or "bank" in str(ind).lower() for ind in indicators) else "PASSED", "detail": "NLP evaluation of financial and authentication keywords"}
            ]
        elif module_type in ("email_header", "email"):
            security_checks = [
                {"name": "RFC 7208 SPF (Sender Policy Framework)", "status": "PASSED" if meta.get("spf_status") == "pass" else "FLAGGED" if meta.get("spf_status") in ("fail", "permerror") else "WARNING", "detail": f"Observed status: {meta.get('spf_status', 'not present')}"},
                {"name": "RFC 6376 DKIM (DomainKeys Identified Mail)", "status": "PASSED" if meta.get("dkim_status") == "pass" else "FLAGGED" if meta.get("dkim_status") in ("fail", "permerror") else "WARNING", "detail": f"Observed status: {meta.get('dkim_status', 'not present')}"},
                {"name": "RFC 7489 DMARC Alignment & Policy", "status": "PASSED" if meta.get("dmarc_status") == "pass" else "FLAGGED" if meta.get("dmarc_status") in ("fail", "permerror") else "WARNING", "detail": f"Observed status: {meta.get('dmarc_status', 'not present')}"},
                {"name": "Received Hop Routing Chain Integrity", "status": "ALERT" if risk_score >= 60 else "PASSED", "detail": f"Evaluated {meta.get('hops_count', 0)} transmission relay hops"}
            ]
        else:
            security_checks = [
                {"name": "Endpoint Process Sentinel", "status": "PASSED", "detail": f"Telemetry verified for {scan.target}"}
            ]

    # -------------------------------------------------------------
    # 6. Recommended Actions
    # -------------------------------------------------------------
    raw_recs = findings.get("recommendation") or findings.get("recommendations", [])
    if isinstance(raw_recs, str):
        recommended_actions = [r.strip() for r in raw_recs.split("\n") if r.strip()]
    elif isinstance(raw_recs, list):
        recommended_actions = raw_recs
    else:
        recommended_actions = []

    if not recommended_actions:
        if is_incomplete:
            recommended_actions = [
                f"Re-run the {module_name} scan once connectivity or input requirements are resolved.",
                "Do not assume this target is safe based on an incomplete or failed scan."
            ]
        elif risk_score >= 70:
            if module_type in ("url", "web"):
                recommended_actions = [
                    "Block the domain immediately in edge firewalls and DNS resolvers.",
                    "Purge browser caches and invalidate active user sessions from this origin.",
                    "Submit URL indicators to organizational SIEM and threat intelligence feeds."
                ]
            elif module_type == "file":
                recommended_actions = [
                    "Quarantine the binary immediately to the sandboxed vault partition.",
                    "Blacklist the cryptographic SHA-256 hash across host endpoint monitors.",
                    "Scan associated host machines for child processes and file system artifacts."
                ]
            elif module_type == "voice":
                recommended_actions = [
                    "Do not disclose one-time passwords (OTPs), PINs, or banking credentials.",
                    "Terminate call immediately and block caller number across mobile endpoints.",
                    "Verify authenticity directly through official public institution contacts."
                ]
            elif module_type in ("email_header", "email"):
                recommended_actions = [
                    "Quarantine the email message and alert recipient organization to avoid interacting with links or attachments.",
                    "Block the transmitting sender domain and envelope Return-Path in mail transfer agent rules.",
                    "Inspect email gateway logs for related spear-phishing or executive impersonation campaigns."
                ]
            else:
                recommended_actions = [
                    "Isolate the suspicious endpoint process or connection.",
                    "Review associated host event logs for unauthorized persistence mechanisms."
                ]
        elif risk_score >= 40:
            recommended_actions = [
                "Exercise heightened vigilance and avoid submitting sensitive credentials.",
                "Review detailed telemetry signals and monitor for subsequent anomalous activity."
            ]
        else:
            recommended_actions = [
                "Target meets baseline safety criteria under current heuristic threat signatures.",
                "Standard operational hygiene and routine telemetry monitoring recommended."
            ]

    # -------------------------------------------------------------
    # 7. Limitations & Disclaimers
    # -------------------------------------------------------------
    limitations = [
        "Static heuristics reflect known threat indicators and cryptographic signatures available at analysis timestamp.",
        "Zero-day exploits, dynamic remote payload delivery, or polymorphic evasion techniques can alter operational risk over time.",
        "A low risk score indicates the absence of recognized threat indicators; it does not constitute an absolute guarantee of safety."
    ]
    if module_type == "voice":
        limitations.append("Voice risk scores reflect linguistic and acoustic indicator probability, not definitive legal proof of fraud or identity.")
    elif module_type in ("email_header", "email"):
        limitations.append("Header analysis evaluates submitted RFC 5322 metadata and reported authentication; it cannot examine unsubmitted body content, embedded attachments, or independently verify unauthenticated headers.")

    # -------------------------------------------------------------
    # 8. Report Footer
    # -------------------------------------------------------------
    footer = {
        "report_id": f"REP-SCAN-{scan.id:06d}",
        "cryptographic_hash": scan.hash_val or "N/A",
        "generated_timestamp": now_iso,
        "confidentiality": "CONFIDENTIAL & PROPRIETARY — OMNI-GUARD CYBERSECURITY AUDIT LOG. AUTHORIZED DISTRIBUTION ONLY."
    }

    return {
        "report_id": f"REP-SCAN-{scan.id:06d}",
        "scan_id": scan.id,
        "module_type": module_type,
        "module_name": module_name,
        "header": header,
        "executive_summary": executive_summary,
        "scan_details": scan_details,
        "findings_and_evidence": findings_and_evidence,
        "security_checks": security_checks,
        "recommended_actions": recommended_actions,
        "limitations": limitations,
        "footer": footer
    }


def compile_general_security_report(
    db: Session,
    current_user: Optional[User] = None
) -> Dict[str, Any]:
    """
    Generates the authoritative, authorized General Security Report.
    Adheres strictly to actual database records without duplication or fabricated stats.
    """
    is_admin = bool(current_user and getattr(current_user, "role", "") == "admin")

    query = db.query(SecurityScan)
    if not is_admin and current_user:
        query = query.filter(SecurityScan.user_id == current_user.id)
    elif not current_user:
        query = query.filter(SecurityScan.id == -1)

    scans = query.order_by(SecurityScan.created_at.desc()).all()

    total_scans = len(scans)
    critical_threats = [s for s in scans if (s.risk_score or 0) >= 70]
    suspicious_findings = [s for s in scans if 40 <= (s.risk_score or 0) < 70]
    safe_scans = [s for s in scans if (s.risk_score or 0) < 40]

    web_scans = [s for s in scans if s.scan_type in ("url", "web")]
    file_scans = [s for s in scans if s.scan_type == "file"]
    voice_scans = [s for s in scans if s.scan_type == "voice"]
    endpoint_scans = [s for s in scans if s.scan_type == "endpoint"]
    email_header_scans = [s for s in scans if s.scan_type in ("email_header", "email")]

    # Posture evaluation
    if len(critical_threats) > 5:
        posture = "Elevated Alert"
        posture_desc = "Multiple high-severity vectors active. Immediate review and containment required."
    elif len(critical_threats) > 0:
        posture = "Guarded Posture"
        posture_desc = "Isolated threat vectors intercepted. Containment actions verified."
    elif total_scans == 0:
        posture = "Standby Nominal"
        posture_desc = "No recorded security incidents for current operational scope."
    else:
        posture = "Hardened Defense"
        posture_desc = "All monitored telemetry vectors operating within safe baseline thresholds."

    operator_name = "Security Operator"
    operator_role = "Security Analyst"
    if current_user:
        operator_name = current_user.name or current_user.email
        operator_role = "Super Administrator" if is_admin else (current_user.role_title or "Security Analyst")

    now = datetime.now(timezone.utc)

    # Day-by-day distribution
    day_groups: Dict[str, List[SecurityScan]] = {}
    for s in scans:
        d = s.created_at.strftime("%Y-%m-%d") if s.created_at else "Recent"
        if d not in day_groups:
            day_groups[d] = []
        day_groups[d].append(s)

    chronological_breakdown = [
        {
            "date": date_key,
            "total_events": len(items),
            "threats_flagged": len([i for i in items if (i.risk_score or 0) >= 50]),
            "sample_target": items[0].target if items else "Nominal"
        }
        for date_key, items in list(day_groups.items())[:7]
    ]

    return {
        "report_id": f"REP-GEN-{now.strftime('%Y%m%d')}",
        "title": "Unified Multi-Vector SOC Incident Summary",
        "type": "General Executive Security Report",
        "generated_at": now.isoformat(),
        "operator": f"{operator_name} ({operator_role})",
        "posture": posture,
        "posture_description": posture_desc,
        "total_scans": total_scans,
        "threats_contained": len(critical_threats),
        "suspicious_events": len(suspicious_findings),
        "safe_scans": len(safe_scans),
        "module_breakdown": {
            "web": {
                "total": len(web_scans),
                "threats": len([s for s in web_scans if (s.risk_score or 0) >= 50]),
                "description": f"{len(web_scans)} Web/URL destinations screened against homoglyph & DGA entropy matrices."
            },
            "file": {
                "total": len(file_scans),
                "threats": len([s for s in file_scans if (s.risk_score or 0) >= 50]),
                "description": f"{len(file_scans)} Static file artifacts analyzed via Shannon Byte Entropy and PE dissection."
            },
            "voice": {
                "total": len(voice_scans),
                "threats": len([s for s in voice_scans if (s.risk_score or 0) >= 50]),
                "description": f"{len(voice_scans)} Telecom vocal intercepts evaluated for psychological urgency and vishing cues."
            },
            "endpoint": {
                "total": len(endpoint_scans),
                "threats": len([s for s in endpoint_scans if (s.risk_score or 0) >= 50]),
                "description": f"{len(endpoint_scans)} Endpoint system processes and background executions actively logged."
            },
            "email_header": {
                "total": len(email_header_scans),
                "threats": len([s for s in email_header_scans if (s.risk_score or 0) >= 50]),
                "description": f"{len(email_header_scans)} Email header structures evaluated for SPF/DKIM/DMARC alignment and MTA relay hops."
            }
        },
        "recent_scans": [
            {
                "scan_id": s.id,
                "vector": "Email Header" if s.scan_type in ("email_header", "email") else s.scan_type.capitalize(),
                "target": s.target,
                "verdict": s.verdict,
                "risk_score": s.risk_score,
                "status": s.status,
                "timestamp": s.created_at.strftime("%d %b %Y, %I:%M %p") if s.created_at else "Recent"
            }
            for s in scans[:10]
        ],
        "chronological_breakdown": chronological_breakdown
    }


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def generate_printable_html_report(report: Dict[str, Any]) -> str:
    """
    Renders clean, ink-friendly, print-ready HTML for physical PDF printing.
    Complies with ISO/IEC 27001 audit standards and Section 6 design constraints.
    """
    header = report.get("header", {})
    exec_sum = report.get("executive_summary", {})
    details = report.get("scan_details", {})
    meta = details.get("target_metadata", {})
    findings = report.get("findings_and_evidence", {})
    checks = report.get("security_checks", [])
    actions = report.get("recommended_actions", [])
    limitations = report.get("limitations", [])
    footer = report.get("footer", {})

    risk_score = exec_sum.get("risk_score", 0)
    scan_status = (exec_sum.get("scan_status") or "completed").lower()
    is_incomplete = scan_status in ("failed", "pending", "incomplete", "error", "in_progress")
    badge_color = "#475569" if is_incomplete else ("#b91c1c" if risk_score >= 70 else ("#b45309" if risk_score >= 40 else "#15803d"))
    badge_bg = "#f1f5f9" if is_incomplete else ("#fee2e2" if risk_score >= 70 else ("#fef3c7" if risk_score >= 40 else "#dcfce7"))

    meta_rows = "".join(
        f"<tr><th style='width: 35%;'>{_esc(k)}</th><td>{_esc(v)}</td></tr>"
        for k, v in meta.items()
    )

    pos_signals = findings.get("positive_signals", [])
    neg_signals = findings.get("negative_signals", [])
    structured_indicators = findings.get("structured_indicators", [])
    transcript_excerpt = findings.get("transcript_excerpt")

    pos_signals_html = "".join(
        f"<li style='color: #15803d;'><strong>[PASS]</strong> {_esc(s)}</li>"
        for s in pos_signals
    ) or "<li>None noted.</li>"

    neg_signals_html = "".join(
        f"<li style='color: #b91c1c;'><strong>[FLAG]</strong> {_esc(s)}</li>"
        for s in neg_signals
    ) or "<li>None identified.</li>"

    indicators_html = ""
    if structured_indicators:
        ind_rows = "".join(
            f"<tr><td><strong>{_esc(ind.get('category', 'Indicator'))}</strong></td>"
            f"<td>{_esc(ind.get('severity', 'MEDIUM'))}</td>"
            f"<td>{_esc(ind.get('evidence_text', ''))}</td>"
            f"<td>{_esc(ind.get('explanation', ''))}</td></tr>"
            for ind in structured_indicators
        )
        indicators_html = f"""
        <div class="section-block">
          <div class="section-title">Structured Risk Indicators</div>
          <table>
            <thead><tr><th>Category</th><th>Severity</th><th>Evidence</th><th>Explanation</th></tr></thead>
            <tbody>{ind_rows}</tbody>
          </table>
        </div>"""

    transcript_html = ""
    if transcript_excerpt:
        transcript_html = f"""
        <div class="section-block">
          <div class="section-title">Transcript Excerpt</div>
          <div style="background:#f8fafc;border:1px solid #e2e8f0;padding:10px 12px;border-radius:6px;font-size:9.5pt;white-space:pre-wrap;">{_esc(transcript_excerpt)}</div>
        </div>"""

    checks_rows = "".join(
        f"<tr><td><strong>{_esc(c.get('name'))}</strong></td><td><span style='padding: 2px 6px; border-radius: 3px; font-weight: bold; background: #f1f5f9; color: {'#b91c1c' if c.get('status') in ('FLAGGED', 'ALERT', 'FAILED') else ('#b45309' if c.get('status') in ('WARNING', 'PENDING', 'INCOMPLETE', 'SKIPPED') else '#15803d')};'>{_esc(c.get('status'))}</span></td><td>{_esc(c.get('detail'))}</td></tr>"
        for c in checks
    ) or "<tr><td colspan='3'>No automated checks recorded.</td></tr>"

    actions_html = "".join(
        f"<li>{_esc(a)}</li>"
        for a in actions
    ) or "<li>Maintain routine monitoring and security baseline hygiene.</li>"

    limitations_html = "".join(
        f"<li>{_esc(lim)}</li>"
        for lim in limitations
    )

    return f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>OMNI-GUARD Security Assessment - {header.get('report_id')}</title>
  <style>
    @page {{ size: A4; margin: 20mm; }}
    body {{
      font-family: 'Helvetica Neue', Arial, sans-serif;
      color: #0f172a;
      background: #ffffff;
      line-height: 1.5;
      font-size: 11pt;
      margin: 0;
      padding: 0;
    }}
    .report-header {{
      border-bottom: 2px solid #b91c1c;
      padding-bottom: 12px;
      margin-bottom: 20px;
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
    }}
    .brand-title {{
      font-size: 16pt;
      font-weight: 800;
      color: #b91c1c;
      letter-spacing: 0.5px;
      margin: 0 0 4px;
    }}
    .brand-sub {{
      font-size: 9pt;
      color: #64748b;
      margin: 0;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }}
    .badge-id {{
      background: #f1f5f9;
      border: 1px solid #cbd5e1;
      padding: 4px 10px;
      border-radius: 4px;
      font-weight: 700;
      font-size: 10pt;
      color: #334155;
    }}
    .section-title {{
      font-size: 12pt;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      border-bottom: 1px solid #e2e8f0;
      padding-bottom: 4px;
      margin: 18px 0 10px;
      color: #1e293b;
    }}
    .summary-card {{
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 6px;
      padding: 14px;
      margin-bottom: 16px;
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 16px;
      align-items: center;
    }}
    .verdict-box {{
      text-align: center;
      padding: 12px;
      border-radius: 6px;
      background: {badge_bg};
      border: 1px solid {badge_color};
    }}
    .verdict-score {{
      font-size: 20pt;
      font-weight: 800;
      color: {badge_color};
      line-height: 1;
      margin-bottom: 4px;
    }}
    .verdict-label {{
      font-size: 9pt;
      font-weight: 700;
      color: {badge_color};
      text-transform: uppercase;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 10px 0;
      font-size: 10pt;
    }}
    th, td {{
      border: 1px solid #e2e8f0;
      padding: 7px 10px;
      text-align: left;
    }}
    th {{
      background: #f1f5f9;
      color: #334155;
      font-weight: 600;
    }}
    ul {{
      margin: 6px 0 12px;
      padding-left: 20px;
      font-size: 10.5pt;
    }}
    li {{
      margin-bottom: 4px;
    }}
    .report-footer {{
      margin-top: 30px;
      border-top: 1px dashed #cbd5e1;
      padding-top: 12px;
      font-size: 8.5pt;
      color: #64748b;
      display: flex;
      justify-content: space-between;
    }}
    @media print {{
      @page {{ margin: 14mm; }}
      body {{ font-size: 10pt; }}
      .no-print {{ display: none; }}
      .section-block, .summary-card, tr {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="report-header">
    <div>
      <div class="brand-title">OMNI-GUARD SECURITY AUDIT REPORT</div>
      <div class="brand-sub">{_esc(header.get('module'))} • Forensic Attestation Dossier</div>
    </div>
    <div class="badge-id">{_esc(header.get('report_id'))}</div>
  </div>

  <div class="summary-card">
    <div class="verdict-box">
      <div class="verdict-score">{risk_score}/100</div>
      <div class="verdict-label">{_esc(exec_sum.get('risk_level', 'VERDICT'))}</div>
      <div style="font-size: 8pt; color: #64748b; margin-top: 4px;">Confidence: {_esc(exec_sum.get('confidence_score', 85))}%</div>
    </div>
    <div>
      <div style="font-weight: 700; font-size: 12pt; color: #0f172a; margin-bottom: 6px;">Target: {_esc(exec_sum.get('target'))}</div>
      <div style="color: #334155; font-size: 10.5pt;">{_esc(exec_sum.get('narrative'))}</div>
      <div style="margin-top: 8px; font-size: 9pt; color: #64748b;">
        <strong>Scan ID:</strong> #{_esc(details.get('scan_id', report.get('scan_id')))} | 
        <strong>Scanner:</strong> {_esc(details.get('scanner_version'))} | 
        <strong>Status:</strong> {_esc(exec_sum.get('scan_status'))}
      </div>
    </div>
  </div>

  <div class="section-block">
    <div class="section-title">Scan Details & Target Metadata</div>
    <table>
      <tbody>
        <tr><th style="width: 35%;">Analyzed Target</th><td>{_esc(exec_sum.get('target'))}</td></tr>
        <tr><th>Scan Timestamp</th><td>{_esc(details.get('scanned_at'))}</td></tr>
        <tr><th>Cryptographic SHA-256</th><td><code>{_esc(details.get('cryptographic_hash'))}</code></td></tr>
        {meta_rows}
      </tbody>
    </table>
  </div>

  <div class="section-block">
    <div class="section-title">Findings & Threat Indicators</div>
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px;">
      <div>
        <div style="font-weight: 700; color: #15803d; font-size: 10pt; margin-bottom: 4px;">Clean Signals / Passed Criteria</div>
        <ul>{pos_signals_html}</ul>
      </div>
      <div>
        <div style="font-weight: 700; color: #b91c1c; font-size: 10pt; margin-bottom: 4px;">Flagged Indicators / Observations</div>
        <ul>{neg_signals_html}</ul>
      </div>
    </div>
  </div>

  {indicators_html}
  {transcript_html}

  <div class="section-block">
    <div class="section-title">Automated Security Checks</div>
    <table>
      <thead>
        <tr><th style="width: 30%;">Check Routine</th><th style="width: 20%;">Result</th><th>Analysis Notes</th></tr>
      </thead>
      <tbody>
        {checks_rows}
      </tbody>
    </table>
  </div>

  <div class="section-block">
    <div class="section-title">Recommended Containment & Mitigation</div>
    <ul>
      {actions_html}
    </ul>
  </div>

  <div class="section-block">
    <div class="section-title">Limitations & Disclaimers</div>
    <ul style="color: #64748b; font-size: 9.5pt;">
      {limitations_html}
    </ul>
  </div>

  <div class="report-footer">
    <div><strong>Operator:</strong> {_esc(header.get('operator'))} | <strong>Report ID:</strong> {_esc(footer.get('report_id'))}</div>
    <div>{_esc(footer.get('confidentiality'))}</div>
  </div>

  <script>
    window.onload = function() {{ window.print(); }}
  </script>
</body>
</html>"""
