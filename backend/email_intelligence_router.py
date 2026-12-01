"""
OMNI-GUARD Email Intelligence API Router
Provides authenticated, user-isolated endpoints for full email forensics,
phishing/BEC detection, scan history, PDF/JSON reports, statistics,
endpoint-event bridging, and OMNI Copilot contextual investigation.
"""

import json
import uuid
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from auth import get_current_user
from database import get_db
from models import (
    EmailAttachment,
    EmailFinding,
    EmailReport,
    EmailScan,
    EmailUrl,
    EndpointAgent,
    EndpointEvent,
    Notification,
    SecurityScan,
    User,
)
import email_intelligence_engine as engine_svc
from email_pdf_service import generate_email_pdf_bytes
from endpoint_service import EndpointSecurityService

router = APIRouter(prefix="/api/email", tags=["Email Intelligence"])


class EmailAnalyzePayload(BaseModel):
    raw_content: str
    input_mode: str = "raw_email"  # headers | raw_email | eml_upload | txt_upload
    investigation_name: Optional[str] = None


class EmailCopilotChatPayload(BaseModel):
    scan_id: Optional[str] = None
    message: str
    action: Optional[str] = None
    history: Optional[List[Dict[str, str]]] = None


class EmailEndpointEventPayload(BaseModel):
    agent_id: Optional[str] = None
    file_name: str
    file_path: str
    raw_content: str


def _utc_iso(dt_val: Optional[datetime]) -> str:
    if not dt_val:
        return datetime.now(timezone.utc).isoformat()
    if dt_val.tzinfo is None:
        dt_val = dt_val.replace(tzinfo=timezone.utc)
    return dt_val.isoformat()


def _safe_json(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _resolve_user_scan(db: Session, scan_ref: str, user: User) -> EmailScan:
    q = db.query(EmailScan)
    if str(scan_ref).isdigit():
        scan = q.filter(EmailScan.id == int(scan_ref)).first()
    else:
        scan = q.filter(EmailScan.scan_uid == str(scan_ref)).first()
    is_admin = getattr(user, "role", "") == "admin"
    if not scan or (not is_admin and scan.user_id != user.id):
        raise HTTPException(status_code=404, detail=f"Email scan '{scan_ref}' not found.")
    return scan


def _serialize_scan_detail(scan: EmailScan) -> Dict[str, Any]:
    return {
        "id": scan.id,
        "scan_uid": scan.scan_uid,
        "investigation_name": scan.investigation_name,
        "input_mode": scan.input_mode,
        "subject": scan.subject,
        "sender": scan.sender,
        "sender_display_name": scan.sender_display_name,
        "sender_domain": scan.sender_domain,
        "recipient": scan.recipient,
        "cc": scan.cc,
        "bcc": scan.bcc,
        "reply_to": {"address": scan.reply_to, "domain": scan.reply_to.split("@")[-1] if scan.reply_to and "@" in scan.reply_to else None},
        "return_path": {"address": scan.return_path, "domain": scan.return_path.split("@")[-1] if scan.return_path and "@" in scan.return_path else None},
        "message_id": scan.message_id,
        "date_header": scan.date_header,
        "mime_info": _safe_json(scan.mime_info_json, {}),
        "authentication": _safe_json(scan.auth_results_json, {}),
        "spf_status": scan.spf_status,
        "dkim_status": scan.dkim_status,
        "dmarc_status": scan.dmarc_status,
        "domain_alignment": scan.domain_alignment,
        "routing_hops": _safe_json(scan.routing_hops_json, []),
        "hops_count": len(_safe_json(scan.routing_hops_json, [])),
        "normalized_headers": _safe_json(scan.normalized_headers_json, {}),
        "spoofing_indicators": _safe_json(scan.spoofing_indicators_json, []),
        "phishing_indicators": _safe_json(scan.phishing_indicators_json, []),
        "risk_score": scan.risk_score,
        "risk_classification": scan.risk_classification,
        "verdict": scan.verdict,
        "confidence_level": scan.confidence_level,
        "summary": scan.summary,
        "recommendations": _safe_json(scan.recommendations_json, []),
        "timeline": _safe_json(scan.timeline_json, []),
        "raw_headers_sanitized": scan.raw_headers_sanitized,
        "body_preview_sanitized": scan.body_preview_sanitized,
        "engine_version": scan.engine_version,
        "created_at": _utc_iso(scan.created_at),
        "findings": [
            {
                "id": f.id,
                "finding_code": f.finding_code,
                "category": f.category,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "explanation": f.explanation,
                "recommendation": f.recommendation,
            }
            for f in scan.findings
        ],
        "urls": [
            {
                "id": u.id,
                "url": u.url,
                "display_text": u.display_text,
                "domain": u.domain,
                "scheme": u.scheme,
                "is_ip_url": bool(u.is_ip_url),
                "is_shortener": bool(u.is_shortener),
                "is_http": bool(u.is_http),
                "has_homoglyph": bool(u.has_homoglyph),
                "misleading_link_text": bool(u.misleading_link_text),
                "redirect_indicator": bool(u.redirect_indicator),
                "credential_harvesting": bool(u.credential_harvesting),
                "risk_level": u.risk_level,
                "findings_summary": u.findings_summary,
            }
            for u in scan.urls
        ],
        "attachments": [
            {
                "id": a.id,
                "filename": a.filename,
                "extension": a.extension,
                "mime_type": a.mime_type,
                "file_size": a.file_size,
                "sha256": a.sha256,
                "has_double_extension": bool(a.has_double_extension),
                "is_suspicious_type": bool(a.is_suspicious_type),
                "embedded_urls": _safe_json(a.embedded_urls_json, []),
                "risk_level": a.risk_level,
                "findings_summary": a.findings_summary,
            }
            for a in scan.attachments
        ],
        "copilot_assessment": scan.report.copilot_assessment if scan.report else None,
    }


def _persist_email_scan(db: Session, user_id: int, result: Dict[str, Any]) -> EmailScan:
    scan = EmailScan(
        scan_uid=result["scan_uid"],
        user_id=user_id,
        investigation_name=result.get("investigation_name"),
        input_mode=result.get("input_mode", "raw_email"),
        subject=result.get("subject"),
        sender=result.get("sender"),
        sender_display_name=result.get("sender_display_name"),
        sender_domain=result.get("sender_domain"),
        recipient=result.get("recipient"),
        cc=result.get("cc"),
        bcc=result.get("bcc"),
        reply_to=(result.get("reply_to") or {}).get("address"),
        return_path=(result.get("return_path") or {}).get("address"),
        message_id=result.get("message_id"),
        date_header=result.get("date_header"),
        mime_info_json=json.dumps(result.get("mime_info", {}), default=str),
        auth_results_json=json.dumps(result.get("authentication", {}), default=str),
        spf_status=result.get("spf_status", "MISSING"),
        dkim_status=result.get("dkim_status", "MISSING"),
        dmarc_status=result.get("dmarc_status", "MISSING"),
        domain_alignment=result.get("domain_alignment", "INCONCLUSIVE"),
        routing_hops_json=json.dumps(result.get("hops", []), default=str),
        normalized_headers_json=json.dumps(result.get("normalized_headers", {}), default=str),
        spoofing_indicators_json=json.dumps(result.get("spoofing_indicators", []), default=str),
        phishing_indicators_json=json.dumps(result.get("phishing_indicators", []), default=str),
        risk_score=result.get("risk_score", 0),
        risk_classification=result.get("risk_classification", "Safe"),
        verdict=result.get("verdict", "SAFE"),
        confidence_level=result.get("confidence_level", "MEDIUM"),
        summary=result.get("summary"),
        recommendations_json=json.dumps(result.get("recommendations", []), default=str),
        timeline_json=json.dumps(result.get("timeline", []), default=str),
        raw_headers_sanitized=result.get("raw_headers_sanitized"),
        body_preview_sanitized=result.get("body_preview_sanitized"),
        engine_version=result.get("engine_version", "email-intel-v2.0"),
    )
    db.add(scan)
    db.flush()

    for f in result.get("findings", []):
        db.add(EmailFinding(
            email_scan_id=scan.id,
            finding_code=f.get("finding_code", "GEN"),
            category=f.get("category", "general"),
            title=f.get("title", "Finding")[:255],
            severity=f.get("severity", "LOW"),
            confidence=f.get("confidence", "MEDIUM"),
            evidence=f.get("evidence", ""),
            explanation=f.get("explanation"),
            recommendation=f.get("recommendation"),
        ))

    for u in result.get("urls", []):
        db.add(EmailUrl(
            email_scan_id=scan.id,
            url=u.get("url", ""),
            display_text=u.get("display_text"),
            domain=u.get("domain"),
            scheme=u.get("scheme"),
            is_ip_url=1 if u.get("is_ip_url") else 0,
            is_shortener=1 if u.get("is_shortener") else 0,
            is_http=1 if u.get("is_http") else 0,
            has_homoglyph=1 if u.get("has_homoglyph") else 0,
            misleading_link_text=1 if u.get("misleading_link_text") else 0,
            redirect_indicator=1 if u.get("redirect_indicator") else 0,
            credential_harvesting=1 if u.get("credential_harvesting") else 0,
            risk_level=u.get("risk_level", "LOW"),
            findings_summary=u.get("findings_summary"),
        ))

    for a in result.get("attachments", []):
        db.add(EmailAttachment(
            email_scan_id=scan.id,
            filename=a.get("filename", "unnamed"),
            extension=a.get("extension"),
            mime_type=a.get("mime_type"),
            file_size=a.get("file_size", 0),
            sha256=a.get("sha256"),
            has_double_extension=1 if a.get("has_double_extension") else 0,
            is_suspicious_type=1 if a.get("is_suspicious_type") else 0,
            embedded_urls_json=json.dumps(a.get("embedded_urls", []), default=str),
            risk_level=a.get("risk_level", "LOW"),
            findings_summary=a.get("findings_summary"),
        ))

    db.flush()
    db.refresh(scan)

    # Deterministic baseline Copilot assessment (updated if user chats with Copilot)
    baseline_assessment = (
        f"Automated forensic assessment for '{scan.subject}': Risk Score {scan.risk_score}/100 ({scan.risk_classification}). "
        f"Authentication evidence: SPF={scan.spf_status}, DKIM={scan.dkim_status}, DMARC={scan.dmarc_status}, "
        f"Domain Alignment={scan.domain_alignment}. "
        f"Identified {len(scan.findings)} finding(s), {len(scan.urls)} URL(s), and {len(scan.attachments)} attachment(s)."
    )
    report_payload = _serialize_scan_detail(scan)
    report_payload["copilot_assessment"] = baseline_assessment

    db.add(EmailReport(
        email_scan_id=scan.id,
        user_id=user_id,
        report_json=json.dumps(report_payload, default=str),
        copilot_assessment=baseline_assessment,
    ))

    # Sync to unified SecurityScan ledger
    db.add(SecurityScan(
        user_id=user_id,
        scan_type="email_intelligence",
        target=scan.sender or scan.subject or scan.scan_uid,
        verdict=scan.verdict,
        risk_score=scan.risk_score,
        confidence_score=90 if scan.confidence_level == "HIGH" else (70 if scan.confidence_level == "MEDIUM" else 45),
        confidence_level=scan.confidence_level,
        scanner_version=scan.engine_version,
        status="completed",
        findings=json.dumps(result.get("findings", []), default=str),
        request_metadata=json.dumps({
            "email_scan_id": scan.id,
            "scan_uid": scan.scan_uid,
            "subject": scan.subject,
            "sender": scan.sender,
            "sender_domain": scan.sender_domain,
            "risk_classification": scan.risk_classification,
        }, default=str),
    ))

    # Alert generation (deduplicated per scan_uid)
    has_bec = any(f.get("category") == "bec" for f in result.get("findings", []))
    has_risky_att = any(a.get("risk_level") in ("HIGH", "CRITICAL") for a in result.get("attachments", []))
    has_risky_url = any(u.get("risk_level") in ("HIGH", "CRITICAL") for u in result.get("urls", []))
    has_spoofing = bool(result.get("spoofing_indicators"))
    if scan.risk_score >= 55 or has_bec or has_risky_att or has_risky_url or has_spoofing:
        alert_marker = f"[{scan.scan_uid}]"
        existing_notif = db.query(Notification).filter(
            Notification.user_id == user_id,
            Notification.message.like(f"%{alert_marker}%"),
        ).first()
        if not existing_notif:
            reasons = []
            if scan.risk_classification == "Critical":
                reasons.append("Critical phishing risk")
            if has_spoofing:
                reasons.append("Spoofing indicators")
            if has_risky_att:
                reasons.append("Suspicious attachment")
            if has_risky_url:
                reasons.append("High-risk URL")
            if has_bec:
                reasons.append("BEC indicators")
            notif_type = "danger" if scan.risk_score >= 70 else "warning"
            db.add(Notification(
                user_id=user_id,
                title=f"Email Threat Alert: {scan.risk_classification} ({scan.risk_score}/100)",
                message=f"{alert_marker} Subject: '{(scan.subject or 'No Subject')[:80]}' from {scan.sender or 'Unknown'} — {', '.join(reasons)}.",
                notification_type=notif_type,
                is_read=0,
            ))

    db.commit()
    db.refresh(scan)
    return scan


@router.post("/analyze")
def analyze_email_endpoint(
    payload: EmailAnalyzePayload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        result = engine_svc.analyze_email_full(
            raw_content=payload.raw_content,
            input_mode=payload.input_mode,
            investigation_name=payload.investigation_name,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Email forensic analysis failed: {exc}")

    scan = _persist_email_scan(db, current_user.id, result)
    return _serialize_scan_detail(scan)


@router.post("/upload")
async def upload_email_endpoint(
    file: UploadFile = File(...),
    investigation_name: Optional[str] = Form(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    filename = (file.filename or "").lower()
    if not any(filename.endswith(ext) for ext in (".eml", ".txt", ".header", ".headers")):
        raise HTTPException(status_code=400, detail="Unsupported file type. Upload a .eml or .txt email/header file.")

    content_bytes = await file.read(engine_svc.MAX_EMAIL_BYTES + 1)
    if len(content_bytes) > engine_svc.MAX_EMAIL_BYTES:
        raise HTTPException(status_code=400, detail="Uploaded file exceeds maximum size of 10 MB.")
    if not content_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded email file is empty.")

    mode = "eml_upload" if filename.endswith(".eml") else "txt_upload"
    try:
        result = engine_svc.analyze_email_full(
            raw_content=content_bytes.decode("utf-8", errors="replace"),
            input_mode=mode,
            investigation_name=investigation_name or engine_svc.os_basename_safe(file.filename or "upload.eml"),
            raw_bytes=content_bytes if mode == "eml_upload" else None,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Email upload analysis failed: {exc}")

    scan = _persist_email_scan(db, current_user.id, result)
    return _serialize_scan_detail(scan)


@router.get("/scans")
def list_email_scans(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    classification: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(EmailScan)
    if getattr(current_user, "role", "") != "admin":
        query = query.filter(EmailScan.user_id == current_user.id)

    if search:
        s = f"%{search.strip()}%"
        query = query.filter(
            (EmailScan.subject.ilike(s))
            | (EmailScan.sender.ilike(s))
            | (EmailScan.sender_domain.ilike(s))
            | (EmailScan.scan_uid.ilike(s))
            | (EmailScan.investigation_name.ilike(s))
        )
    if classification and classification.lower() != "all":
        query = query.filter(EmailScan.risk_classification.ilike(classification.strip()))

    total = query.count()
    rows = query.order_by(EmailScan.created_at.desc()).offset(max(0, offset)).limit(min(limit, 100)).all()
    return {
        "total": total,
        "scans": [
            {
                "id": r.id,
                "scan_uid": r.scan_uid,
                "investigation_name": r.investigation_name,
                "input_mode": r.input_mode,
                "subject": r.subject or "No Subject",
                "sender": r.sender,
                "sender_domain": r.sender_domain,
                "recipient": r.recipient,
                "risk_score": r.risk_score,
                "risk_classification": r.risk_classification,
                "verdict": r.verdict,
                "spf_status": r.spf_status,
                "dkim_status": r.dkim_status,
                "dmarc_status": r.dmarc_status,
                "findings_count": len(r.findings),
                "urls_count": len(r.urls),
                "attachments_count": len(r.attachments),
                "created_at": _utc_iso(r.created_at),
            }
            for r in rows
        ],
    }


@router.get("/statistics")
def get_email_statistics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(EmailScan)
    if getattr(current_user, "role", "") != "admin":
        query = query.filter(EmailScan.user_id == current_user.id)

    scans = query.order_by(EmailScan.created_at.desc()).all()
    dist = {"Safe": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for s in scans:
        cls = s.risk_classification if s.risk_classification in dist else "Safe"
        dist[cls] += 1

    recent_threats = [
        {
            "id": s.id,
            "scan_uid": s.scan_uid,
            "subject": s.subject or "No Subject",
            "sender": s.sender,
            "risk_score": s.risk_score,
            "risk_classification": s.risk_classification,
            "created_at": _utc_iso(s.created_at),
        }
        for s in scans
        if s.risk_classification in ("Medium", "High", "Critical")
    ][:5]

    return {
        "total_analyzed": len(scans),
        "safe_emails": dist["Safe"] + dist["Low"],
        "suspicious_emails": dist["Medium"],
        "dangerous_emails": dist["High"],
        "critical_threats": dist["Critical"],
        "risk_distribution": dist,
        "recent_threats": recent_threats,
    }


@router.get("/scans/{scan_id}")
def get_email_scan_detail(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _resolve_user_scan(db, scan_id, current_user)
    return _serialize_scan_detail(scan)


@router.get("/reports/{scan_id}")
def get_email_report(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _resolve_user_scan(db, scan_id, current_user)
    data = _serialize_scan_detail(scan)
    return data


@router.get("/reports/{scan_id}/pdf")
def download_email_report_pdf(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _resolve_user_scan(db, scan_id, current_user)
    report_data = _serialize_scan_detail(scan)
    pdf_bytes = generate_email_pdf_bytes(report_data)
    filename = f"OMNI_GUARD_Email_Report_{scan.scan_uid}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/scans/{scan_id}")
def delete_email_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _resolve_user_scan(db, scan_id, current_user)
    matching_sec = db.query(SecurityScan).filter(
        SecurityScan.user_id == scan.user_id,
        SecurityScan.scan_type == "email_intelligence",
        SecurityScan.request_metadata.like(f'%"scan_uid": "{scan.scan_uid}"%'),
    ).all()
    for s in matching_sec:
        db.delete(s)
    db.query(EmailReport).filter(EmailReport.email_scan_id == scan.id).delete(synchronize_session=False)
    db.delete(scan)
    db.commit()
    return {"status": "success", "message": f"Email scan {scan.scan_uid} deleted."}


@router.post("/copilot/chat")
def email_copilot_chat(
    payload: EmailCopilotChatPayload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    import copilot_engine

    scan: Optional[EmailScan] = None
    if payload.scan_id:
        scan = _resolve_user_scan(db, payload.scan_id, current_user)

    sanitized_context: Dict[str, Any] = {}
    if scan:
        sanitized_context = engine_svc.sanitize_for_ai(_serialize_scan_detail(scan))

    # Compare previous scans if requested
    prev_scans = (
        db.query(EmailScan)
        .filter(EmailScan.user_id == current_user.id)
        .order_by(EmailScan.created_at.desc())
        .limit(5)
        .all()
    )
    sanitized_context["previous_scans_summary"] = [
        {
            "scan_uid": s.scan_uid,
            "subject": s.subject,
            "sender_domain": s.sender_domain,
            "risk_score": s.risk_score,
            "risk_classification": s.risk_classification,
            "created_at": _utc_iso(s.created_at),
        }
        for s in prev_scans
        if not scan or s.id != scan.id
    ]

    page_ctx = {
        "page": "Email Intelligence",
        "route": "/email-intelligence",
        "purpose": "Email forensics, phishing/BEC detection, and header/URL/attachment investigation",
        "currentResult": sanitized_context,
        "action": payload.action,
    }

    res = copilot_engine.copilot_brain.process_chat(
        message=payload.message,
        history=payload.history or [],
        page_context=page_ctx,
        user_info={"name": getattr(current_user, "full_name", None) or current_user.email, "role": current_user.role},
    )

    # Persist latest assessment on EmailReport if scan was attached
    if scan and scan.report and res.get("reply"):
        scan.report.copilot_assessment = res["reply"][:4000]
        db.commit()

    return res


@router.post("/endpoint-event")
async def ingest_email_endpoint_event(
    payload: EmailEndpointEventPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authorized bridge for Windows agent .eml detections into Email Intelligence + Endpoint Events."""
    auth_header = request.headers.get("Authorization") or request.headers.get("X-Agent-Key") or request.headers.get("X-Agent-Token") or ""
    token = auth_header.replace("Bearer ", "").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Agent authentication token is required.")

    agent = EndpointSecurityService.verify_agent(db, token)
    if not agent:
        raise HTTPException(status_code=401, detail="Invalid or revoked agent credentials.")

    result = engine_svc.analyze_email_full(
        raw_content=payload.raw_content,
        input_mode="endpoint_eml",
        investigation_name=f"Endpoint: {payload.file_name}",
    )
    scan = _persist_email_scan(db, agent.user_id, result)

    ev = EndpointSecurityService.record_endpoint_event(
        db=db,
        user_id=agent.user_id,
        agent_id=agent.agent_id,
        event_type="email_artifact_detected",
        source_path=payload.file_path,
        file_name=payload.file_name,
        file_size=len(payload.raw_content.encode("utf-8", errors="ignore")),
        file_type="message/rfc822",
        risk_score=scan.risk_score,
        risk_level=scan.risk_classification.upper(),
        verdict=scan.verdict,
        threat_title=f"Email Artifact: {scan.subject or payload.file_name}",
        ai_summary=scan.summary or "Email artifact analyzed.",
        recommendation="; ".join(result.get("recommendations", [])[:2]),
        findings={"email_scan_uid": scan.scan_uid, "findings_count": len(scan.findings)},
    )
    return {
        "status": "success",
        "email_scan_uid": scan.scan_uid,
        "endpoint_event_id": ev.event_id,
        "risk_score": scan.risk_score,
        "risk_classification": scan.risk_classification,
    }
