"""
OMNI-GUARD Email Intelligence & Phishing Forensics Engine
=========================================================
Extends email_header_engine.py with full MIME parsing, evidence-based sender
authentication, spoofing/impersonation detection, URL & attachment forensics,
rule-based phishing/BEC detection, deterministic 0-100 risk scoring, and
AI-safe sanitization.
"""

import re
import html
import hashlib
import uuid
import email
from email import policy
from email.utils import parseaddr, getaddresses
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
from typing import Any, Dict, List, Optional, Tuple

import email_header_engine as header_engine

MAX_EMAIL_BYTES = 10 * 1024 * 1024  # 10 MB upload/payload limit
MAX_TEXT_ATTACHMENT_SCAN_BYTES = 512 * 1024  # 512 KB for embedded URL extraction

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "goo.gl", "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
    "work", "support", "rest", "icu", "buzz", "surf", "monster",
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".iso", ".img",
    ".dll", ".msi", ".msp", ".cpl", ".jar", ".docm", ".xlsm", ".pptm",
    ".dotm", ".xltm", ".html", ".htm", ".svg",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}

HIGH_RISK_MIME_TYPES = {
    "application/x-msdownload",
    "application/x-executable",
    "application/x-sh",
    "application/x-bat",
    "application/javascript",
    "text/javascript",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-word.document.macroenabled.12",
    "text/html",
}

PROTECTED_BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "office365": "microsoft.com",
    "outlook": "outlook.com",
    "google": "google.com",
    "gmail": "gmail.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "docusign": "docusign.com",
    "linkedin": "linkedin.com",
    "dropbox": "dropbox.com",
    "stripe": "stripe.com",
}

CREDENTIAL_PATH_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "auth", "sso",
    "password", "reset", "unlock", "mfa", "2fa", "oauth", "webmail", "secure-update",
)

REDIRECT_PARAM_KEYS = {"url", "redirect", "redirect_uri", "next", "target", "dest", "destination", "continue", "goto", "u"}

PHISHING_RULE_GROUPS: List[Dict[str, Any]] = [
    {
        "code": "PHISH_CREDENTIAL_HARVEST",
        "category": "phishing",
        "title": "Credential Harvesting Language",
        "severity": "HIGH",
        "weight": 18,
        "patterns": [
            r"\bverify\s+your\s+(account|identity|password|login|mailbox|credentials)\b",
            r"\bconfirm\s+your\s+(password|account|credentials|login)\b",
            r"\breset\s+your\s+password\s+immediately\b",
            r"\byour\s+(account|mailbox|access)\s+(will\s+be|has\s+been)\s+(suspended|locked|deactivated|terminated)\b",
            r"\bre-?enter\s+your\s+(password|credentials|pin)\b",
        ],
        "explanation": "Message contains phrases commonly used in credential-harvesting phishing lures.",
        "recommendation": "Do not enter credentials via email links. Navigate directly to the official service portal.",
    },
    {
        "code": "PHISH_URGENCY_INTIMIDATION",
        "category": "phishing",
        "title": "Urgency or Intimidation Tactics",
        "severity": "MEDIUM",
        "weight": 12,
        "patterns": [
            r"\bwithin\s+(24|12|48)\s+hours?\b",
            r"\burgent\s+action\s+required\b",
            r"\bimmediate\s+(action|attention|response)\s+required\b",
            r"\bfinal\s+(notice|warning|reminder)\b",
            r"\baccount\s+closure\b",
            r"\blegal\s+action\b",
            r"\bfailure\s+to\s+(comply|verify|respond)\b",
        ],
        "explanation": "Message uses artificial time pressure or threats of account/legal consequences to bypass scrutiny.",
        "recommendation": "Treat urgent unsolicited demands with skepticism and verify independently.",
    },
    {
        "code": "BEC_CEO_FRAUD",
        "category": "bec",
        "title": "Executive / CEO Fraud & BEC Indicators",
        "severity": "HIGH",
        "weight": 20,
        "patterns": [
            r"\bare\s+you\s+(available|free|at\s+your\s+desk)\b.{0,80}\b(confidential|urgent|task|favor|wire|gift\s+card)\b",
            r"\bkeep\s+this\s+(confidential|between\s+us|discreet)\b",
            r"\bi\s+am\s+in\s+a\s+meeting\b.{0,80}\b(urgent|wire|transfer|gift\s+cards?|payment)\b",
            r"\b(ceo|cfo|president|director|managing\s+partner)\b.{0,60}\b(urgent|wire|transfer|confidential)\b",
            r"\bbuy\s+(apple|google\s+play|amazon|steam)\s+gift\s+cards?\b",
        ],
        "explanation": "Message exhibits Business Email Compromise (BEC) / executive impersonation patterns.",
        "recommendation": "Confirm any executive or confidential financial request via a known phone number before acting.",
    },
    {
        "code": "BEC_PAYMENT_INVOICE_FRAUD",
        "category": "bec",
        "title": "Payment Redirection / Invoice Scam Indicators",
        "severity": "HIGH",
        "weight": 18,
        "patterns": [
            r"\bupdated?\s+(bank|banking|ach|wire|iban|routing)\s+(details|instructions|account)\b",
            r"\bnew\s+(bank\s+account|wire\s+instructions|payment\s+details)\b",
            r"\boverdue\s+invoice\b",
            r"\bremittance\s+advice\b.{0,60}\b(urgent|updated|new\s+account)\b",
            r"\bprocess\s+(the\s+)?(wire\s+transfer|ach\s+payment|urgent\s+payment)\b",
        ],
        "explanation": "Message requests payment processing or banking detail changes typical of vendor/invoice fraud.",
        "recommendation": "Verify bank/vendor payment changes using previously established phone contacts, never via email alone.",
    },
]


def _normalize_auth_status(raw_status: Optional[str], header_present: bool = False) -> str:
    s = (raw_status or "").strip().lower()
    if s == "pass":
        return "PASS"
    if s in ("fail", "hardfail", "softfail"):
        return "FAIL"
    if s in ("temperror", "permerror", "neutral", "unknown"):
        return "INCONCLUSIVE"
    if s in ("none", "not present", ""):
        return "NOT_VERIFIED" if header_present else "MISSING"
    return "INCONCLUSIVE"


def _strip_html_to_text(raw_html: str) -> str:
    if not raw_html:
        return ""
    cleaned = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", raw_html)
    cleaned = re.sub(r"(?s)<[^>]+>", " ", cleaned)
    cleaned = html.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _extract_domain(addr_or_host: Optional[str]) -> Optional[str]:
    if not addr_or_host:
        return None
    val = addr_or_host.strip().lower()
    if "@" in val:
        val = val.rsplit("@", 1)[-1]
    val = val.strip("<>()[]\"' ")
    return val or None


def _lookalike_brand_check(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    d = domain.lower()
    # Normalize common leet substitutions for lookalike check
    norm = d.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m")
    for brand, official in PROTECTED_BRAND_DOMAINS.items():
        if d == official or d.endswith("." + official):
            continue
        if brand in d or brand in norm:
            return f"Domain '{domain}' contains or mimics protected brand '{brand}' (official: {official})"
    return None


def _split_headers_and_body(raw_text: str) -> Tuple[str, str]:
    normalized = raw_text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    if "\n\n" in normalized:
        hdr, body = normalized.split("\n\n", 1)
        return hdr, body
    return normalized, ""


def _extract_urls_from_content(plain_text: str, html_text: str) -> List[Dict[str, Any]]:
    url_map: Dict[str, Dict[str, Any]] = {}

    # 1. Extract <a href="...">display_text</a> pairs from HTML
    if html_text:
        for m in re.finditer(r'(?is)<a\b[^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_text):
            href = html.unescape(m.group(1).strip())
            disp = _strip_html_to_text(m.group(2))
            if href.lower().startswith(("http://", "https://")):
                url_map.setdefault(href, {"url": href, "display_text": disp[:200] if disp else None})

    # 2. Extract raw http(s) URLs from plain text and HTML
    combined = f"{plain_text}\n{html_text}"
    for m in re.finditer(r'https?://[^\s<>"\'\)\]]+', combined, re.IGNORECASE):
        raw_u = m.group(0).rstrip(".,;:!?")
        if raw_u not in url_map:
            url_map[raw_u] = {"url": raw_u, "display_text": None}

    analyzed: List[Dict[str, Any]] = []
    for entry in list(url_map.values())[:50]:  # Cap at 50 URLs
        u = entry["url"]
        disp = entry.get("display_text")
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        scheme = (parsed.scheme or "").lower()
        path_q = f"{parsed.path or ''}?{parsed.query or ''}".lower()

        is_ip = bool(header_engine.extract_ip_from_string(host) == host) if host else False
        is_shortener = host in URL_SHORTENERS
        is_http = scheme == "http"
        homoglyphs = header_engine.detect_homoglyphs(host) if host else []
        has_homoglyph = bool(homoglyphs) or host.startswith("xn--") or ".xn--" in host

        # Misleading link text: anchor text looks like a domain/URL whose host differs from href host
        misleading = False
        if disp and host:
            disp_url_match = re.search(r'(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})', disp.lower())
            if disp_url_match:
                disp_host = disp_url_match.group(1)
                if disp_host != host and not host.endswith("." + disp_host) and not disp_host.endswith("." + host):
                    misleading = True

        qs = parse_qs(parsed.query or "")
        redirect_indicator = any(k.lower() in REDIRECT_PARAM_KEYS for k in qs.keys())
        cred_harvest = any(kw in path_q for kw in CREDENTIAL_PATH_KEYWORDS)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        suspicious_tld = tld in SUSPICIOUS_TLDS
        brand_impersonation = _lookalike_brand_check(host)

        reasons: List[str] = []
        url_score = 0
        if is_ip:
            reasons.append("IP-literal URL instead of domain name")
            url_score += 30
        if has_homoglyph:
            reasons.append("Homoglyph or Punycode (IDN) domain")
            url_score += 35
        if misleading:
            reasons.append(f"Misleading link text ('{disp}' points to '{host}')")
            url_score += 30
        if brand_impersonation:
            reasons.append(brand_impersonation)
            url_score += 25
        if is_shortener:
            reasons.append("URL shortener obscures final destination")
            url_score += 15
        if redirect_indicator:
            reasons.append("Contains open-redirect style query parameter")
            url_score += 15
        if cred_harvest:
            reasons.append("Path matches credential/login/verification keywords")
            url_score += 15
        if suspicious_tld:
            reasons.append(f"High-abuse TLD (.{tld})")
            url_score += 15
        if is_http:
            reasons.append("Unencrypted HTTP transport")
            url_score += 10

        if url_score >= 45:
            r_level = "CRITICAL"
        elif url_score >= 25:
            r_level = "HIGH"
        elif url_score >= 15:
            r_level = "MEDIUM"
        else:
            r_level = "LOW"

        analyzed.append({
            "url": u[:1000],
            "display_text": disp,
            "domain": host[:255] if host else None,
            "scheme": scheme[:16],
            "is_ip_url": is_ip,
            "is_shortener": is_shortener,
            "is_http": is_http,
            "has_homoglyph": has_homoglyph,
            "misleading_link_text": misleading,
            "redirect_indicator": redirect_indicator,
            "credential_harvesting": cred_harvest,
            "suspicious_tld": suspicious_tld,
            "brand_impersonation": brand_impersonation,
            "risk_level": r_level,
            "findings_summary": "; ".join(reasons) if reasons else "No URL anomalies observed.",
        })

    return analyzed


def _inspect_attachments(msg: email.message.Message) -> List[Dict[str, Any]]:
    attachments: List[Dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = str(part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if not filename and disp != "attachment":
            continue
        safe_name = os_basename_safe(filename or "unnamed_attachment")
        payload = part.get_payload(decode=True) or b""
        if len(payload) > MAX_EMAIL_BYTES:
            payload = payload[:MAX_EMAIL_BYTES]
        file_size = len(payload)
        sha256 = hashlib.sha256(payload).hexdigest() if payload else hashlib.sha256(b"").hexdigest()
        mime_type = (part.get_content_type() or "application/octet-stream").lower()

        lower_name = safe_name.lower()
        parts_dots = lower_name.split(".")
        ext = f".{parts_dots[-1]}" if len(parts_dots) > 1 else ""
        has_double_ext = len(parts_dots) >= 3 and f".{parts_dots[-1]}" in (SUSPICIOUS_EXTENSIONS | ARCHIVE_EXTENSIONS)
        is_suspicious_type = (ext in SUSPICIOUS_EXTENSIONS) or (mime_type in HIGH_RISK_MIME_TYPES)
        is_archive = ext in ARCHIVE_EXTENSIONS

        embedded_urls: List[str] = []
        if file_size <= MAX_TEXT_ATTACHMENT_SCAN_BYTES and (
            mime_type.startswith("text/") or ext in (".html", ".htm", ".svg", ".txt", ".xml")
        ):
            try:
                text_content = payload.decode("utf-8", errors="ignore")
                embedded_urls = list(dict.fromkeys(
                    re.findall(r'https?://[^\s<>"\'\)\]]+', text_content, re.IGNORECASE)
                ))[:20]
            except Exception:
                embedded_urls = []

        reasons: List[str] = []
        if has_double_ext:
            reasons.append(f"Double extension detected ({safe_name})")
        if is_suspicious_type:
            reasons.append(f"Potentially dangerous file type ({ext or mime_type})")
        elif is_archive:
            reasons.append(f"Archive attachment ({ext}) may conceal executable payloads")
        if embedded_urls:
            reasons.append(f"Contains {len(embedded_urls)} embedded URL(s)")

        if has_double_ext or (is_suspicious_type and ext in (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".iso")):
            risk_level = "CRITICAL"
        elif is_suspicious_type or is_archive:
            risk_level = "HIGH"
        elif embedded_urls:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        attachments.append({
            "filename": safe_name[:255],
            "extension": ext[:64],
            "mime_type": mime_type[:120],
            "file_size": file_size,
            "sha256": sha256,
            "has_double_extension": has_double_ext,
            "is_suspicious_type": is_suspicious_type,
            "embedded_urls": embedded_urls,
            "risk_level": risk_level,
            "findings_summary": "; ".join(reasons) if reasons else "No static attachment anomalies observed.",
        })
    return attachments


def os_basename_safe(filename: str) -> str:
    cleaned = filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = re.sub(r"[\x00-\x1f<>:\"|?*]", "_", cleaned)
    return cleaned or "unnamed_attachment"


def sanitize_for_ai(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """Redacts secrets, tokens, and sensitive personal credentials before sending context to external AI."""
    def _redact(text: Optional[str]) -> str:
        if not text:
            return ""
        s = re.sub(r"(omni_agt_|gsk_|sk-|Bearer\s+)[A-Za-z0-9_\-\.]+", r"\1***REDACTED***", str(text))
        s = re.sub(r"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*\S+", r"\1=***REDACTED***", s)
        return s[:2000]

    return {
        "scan_uid": scan_data.get("scan_uid"),
        "subject": _redact(scan_data.get("subject")),
        "sender": _redact(scan_data.get("sender")),
        "sender_domain": scan_data.get("sender_domain"),
        "recipient": _redact(scan_data.get("recipient")),
        "reply_to": _redact(scan_data.get("reply_to", {}).get("address") if isinstance(scan_data.get("reply_to"), dict) else scan_data.get("reply_to")),
        "return_path": _redact(scan_data.get("return_path", {}).get("address") if isinstance(scan_data.get("return_path"), dict) else scan_data.get("return_path")),
        "authentication": scan_data.get("authentication"),
        "domain_alignment": scan_data.get("domain_alignment"),
        "risk_score": scan_data.get("risk_score"),
        "risk_classification": scan_data.get("risk_classification"),
        "verdict": scan_data.get("verdict"),
        "confidence_level": scan_data.get("confidence_level"),
        "hops_count": scan_data.get("hops_count"),
        "findings": scan_data.get("findings", [])[:20],
        "urls": [
            {
                "domain": u.get("domain"),
                "scheme": u.get("scheme"),
                "risk_level": u.get("risk_level"),
                "findings_summary": u.get("findings_summary"),
            }
            for u in scan_data.get("urls", [])[:15]
        ],
        "attachments": [
            {
                "filename": a.get("filename"),
                "mime_type": a.get("mime_type"),
                "file_size": a.get("file_size"),
                "sha256": a.get("sha256"),
                "risk_level": a.get("risk_level"),
                "findings_summary": a.get("findings_summary"),
            }
            for a in scan_data.get("attachments", [])[:10]
        ],
        "spoofing_indicators": scan_data.get("spoofing_indicators", []),
        "phishing_indicators": scan_data.get("phishing_indicators", []),
        "body_preview_sanitized": _redact(scan_data.get("body_preview_sanitized")),
    }


def analyze_email_full(
    raw_content: str,
    input_mode: str = "raw_email",
    investigation_name: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Executes full Email Intelligence analysis on raw headers, pasted email text, or .eml/.txt uploads.
    """
    if raw_bytes is not None:
        if len(raw_bytes) > MAX_EMAIL_BYTES:
            raise ValueError(f"Email input exceeds maximum size of {MAX_EMAIL_BYTES // (1024 * 1024)} MB.")
        if not raw_content:
            raw_content = raw_bytes.decode("utf-8", errors="replace")

    if not raw_content or not raw_content.strip():
        raise ValueError("Email input cannot be empty.")

    if len(raw_content.encode("utf-8", errors="ignore")) > MAX_EMAIL_BYTES:
        raise ValueError(f"Email input exceeds maximum size of {MAX_EMAIL_BYTES // (1024 * 1024)} MB.")

    timeline: List[Dict[str, str]] = []
    now_iso = lambda: datetime.now(timezone.utc).isoformat()
    timeline.append({"step": "Input Received", "status": "completed", "timestamp": now_iso(), "detail": f"Mode: {input_mode}"})

    # Parse headers with existing RFC 5322 header engine
    raw_headers_part, fallback_body_part = _split_headers_and_body(raw_content)
    header_analysis = header_engine.analyze_email_header_full(raw_headers_part, investigation_name=investigation_name)
    timeline.append({"step": "Header & Routing Parsing", "status": "completed", "timestamp": now_iso(), "detail": f"Parsed {header_analysis.get('hops_count', 0)} Received hop(s)"})

    # Parse full MIME message for CC, BCC, MIME info, body, and attachments
    if raw_bytes is not None:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    else:
        msg = email.message_from_string(raw_content.replace("\x00", ""), policy=policy.default)

    cc_list = [addr for _, addr in getaddresses(msg.get_all("Cc", [])) if addr]
    bcc_list = [addr for _, addr in getaddresses(msg.get_all("Bcc", [])) if addr]
    mime_info = {
        "mime_version": str(msg.get("MIME-Version", "")).strip() or None,
        "content_type": str(msg.get_content_type() or "").strip() or None,
        "is_multipart": msg.is_multipart(),
        "parts_count": sum(1 for _ in msg.walk()) if msg.is_multipart() else 1,
    }

    plain_parts: List[str] = []
    html_parts: List[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            if str(part.get_content_disposition() or "").lower() == "attachment":
                continue
            ctype = (part.get_content_type() or "").lower()
            try:
                content = part.get_content()
                if not isinstance(content, str):
                    content = str(content)
            except Exception:
                payload_b = part.get_payload(decode=True) or b""
                content = payload_b.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                plain_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)
    else:
        ctype = (msg.get_content_type() or "").lower()
        try:
            content = msg.get_content()
            if not isinstance(content, str):
                content = str(content)
        except Exception:
            content = fallback_body_part
        if ctype == "text/html":
            html_parts.append(content)
        else:
            plain_parts.append(content or fallback_body_part)

    plain_body = "\n".join(plain_parts).strip()
    html_body = "\n".join(html_parts).strip()
    effective_text_body = plain_body or _strip_html_to_text(html_body) or fallback_body_part

    # Authentication normalization (PASS / FAIL / MISSING / INCONCLUSIVE / NOT_VERIFIED)
    auth_raw = header_analysis.get("authentication", {})
    dkim_sig_present = bool(msg.get("DKIM-Signature"))
    spf_status = _normalize_auth_status(auth_raw.get("spf", {}).get("status"))
    dkim_status = _normalize_auth_status(auth_raw.get("dkim", {}).get("status"), header_present=dkim_sig_present)
    dmarc_status = _normalize_auth_status(auth_raw.get("dmarc", {}).get("status"))

    sender_info = header_analysis.get("sender", {})
    sender_domain = _extract_domain(sender_info.get("domain") or sender_info.get("address"))
    rp_domain = _extract_domain(header_analysis.get("return_path", {}).get("domain"))
    dkim_domain = _extract_domain(auth_raw.get("dkim", {}).get("domain"))

    if sender_domain and (rp_domain or dkim_domain):
        spf_aligned = (rp_domain == sender_domain or (rp_domain or "").endswith("." + sender_domain)) if rp_domain else None
        dkim_aligned = (dkim_domain == sender_domain or (dkim_domain or "").endswith("." + sender_domain)) if dkim_domain else None
        if spf_aligned is True and dkim_aligned is True:
            domain_alignment = "ALIGNED"
        elif spf_aligned is True or dkim_aligned is True:
            domain_alignment = "PARTIAL_ALIGNMENT"
        else:
            domain_alignment = "MISALIGNED"
    else:
        domain_alignment = "INCONCLUSIVE"

    auth_summary = {
        "spf": {**auth_raw.get("spf", {}), "status": spf_status},
        "dkim": {**auth_raw.get("dkim", {}), "status": dkim_status, "signature_header_present": dkim_sig_present},
        "dmarc": {**auth_raw.get("dmarc", {}), "status": dmarc_status},
        "domain_alignment": domain_alignment,
        "verification_note": "Authentication statuses are derived from message headers (Authentication-Results / Received-SPF). Live DNS cryptographic verification was not performed.",
    }
    timeline.append({"step": "Authentication & Alignment", "status": "completed", "timestamp": now_iso(), "detail": f"SPF={spf_status}, DKIM={dkim_status}, DMARC={dmarc_status}, Alignment={domain_alignment}"})

    # URL & Attachment Analysis
    urls = _extract_urls_from_content(plain_body, html_body)
    attachments = _inspect_attachments(msg)
    timeline.append({"step": "URL & Attachment Inspection", "status": "completed", "timestamp": now_iso(), "detail": f"Inspected {len(urls)} URL(s) and {len(attachments)} attachment(s)"})

    # Combine findings starting from header_engine findings
    findings: List[Dict[str, Any]] = []
    for f in header_analysis.get("findings", []):
        findings.append({
            "finding_code": f.get("id", "HDR-00"),
            "category": f.get("category", "header"),
            "title": f.get("title", "Header Finding"),
            "severity": (f.get("severity") or "MEDIUM").upper(),
            "confidence": (f.get("confidence") or "HIGH").upper(),
            "evidence": f.get("evidence", ""),
            "explanation": f.get("why_it_matters", ""),
            "recommendation": f.get("recommendation", ""),
        })

    spoofing_indicators: List[str] = []
    phishing_indicators: List[str] = []

    # Extra spoofing checks (lookalike brand domains & suspicious sender TLD)
    score = int(header_analysis.get("risk_score", 0))
    brand_hit = _lookalike_brand_check(sender_domain)
    if brand_hit:
        score += 25
        spoofing_indicators.append(brand_hit)
        findings.append({
            "finding_code": "SPOOF_LOOKALIKE_DOMAIN",
            "category": "spoofing",
            "title": "Lookalike / Brand Impersonation Sender Domain",
            "severity": "HIGH",
            "confidence": "HIGH",
            "evidence": brand_hit,
            "explanation": "Sender domain visually or lexically mimics a well-known brand domain.",
            "recommendation": "Verify sender domain character-by-character and block lookalike domains.",
        })

    if sender_domain and "." in sender_domain and sender_domain.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        score += 10
        spoofing_indicators.append(f"Sender uses high-abuse TLD (.{sender_domain.rsplit('.', 1)[-1]})")

    reply_to_addr = header_analysis.get("reply_to", {}).get("address")
    reply_to_domain = _extract_domain(header_analysis.get("reply_to", {}).get("domain"))
    if reply_to_domain and sender_domain and reply_to_domain != sender_domain:
        spoofing_indicators.append(f"Reply-To domain ({reply_to_domain}) differs from From domain ({sender_domain})")
    if rp_domain and sender_domain and rp_domain != sender_domain:
        spoofing_indicators.append(f"Return-Path domain ({rp_domain}) differs from From domain ({sender_domain})")
    if domain_alignment == "MISALIGNED":
        score += 10
        spoofing_indicators.append("Envelope/DKIM domains are misaligned with From domain")

    # URL findings
    high_risk_urls = [u for u in urls if u["risk_level"] in ("HIGH", "CRITICAL")]
    if high_risk_urls:
        score += min(30, 15 * len(high_risk_urls))
        for u in high_risk_urls[:5]:
            phishing_indicators.append(f"High-risk URL ({u['domain']}): {u['findings_summary']}")
            findings.append({
                "finding_code": "URL_HIGH_RISK",
                "category": "url",
                "title": f"Suspicious URL Detected ({u['domain'] or 'IP/Unknown'})",
                "severity": u["risk_level"],
                "confidence": "HIGH",
                "evidence": f"URL: {u['url']} — {u['findings_summary']}",
                "explanation": "Link exhibits indicators commonly used in phishing or credential-harvesting redirects.",
                "recommendation": "Do not click this link. Inspect destination in an isolated sandbox if required.",
            })

    # Attachment findings
    risky_atts = [a for a in attachments if a["risk_level"] in ("HIGH", "CRITICAL")]
    if risky_atts:
        score += min(35, 20 * len(risky_atts))
        for a in risky_atts[:5]:
            phishing_indicators.append(f"Suspicious attachment '{a['filename']}': {a['findings_summary']}")
            findings.append({
                "finding_code": "ATT_SUSPICIOUS",
                "category": "attachment",
                "title": f"Suspicious Attachment: {a['filename']}",
                "severity": a["risk_level"],
                "confidence": "HIGH",
                "evidence": f"File: {a['filename']} ({a['mime_type']}, {a['file_size']} bytes, SHA-256: {a['sha256'][:16]}...) — {a['findings_summary']}",
                "explanation": "Attachment type or naming convention is associated with malware delivery or macro payloads.",
                "recommendation": "Do not open or execute this attachment. Submit SHA-256 to File Protection for quarantine.",
            })

    # Phishing / BEC / Social Engineering body rules
    subj_and_body = f"{header_analysis.get('subject') or ''}\n{effective_text_body}"
    for rule in PHISHING_RULE_GROUPS:
        matched_snippets: List[str] = []
        for pat in rule["patterns"]:
            m = re.search(pat, subj_and_body, re.IGNORECASE)
            if m:
                matched_snippets.append(m.group(0).strip())
        if matched_snippets:
            score += rule["weight"]
            ev_text = f"Matched phrases: {', '.join(repr(s) for s in matched_snippets[:3])}"
            phishing_indicators.append(f"{rule['title']}: {ev_text}")
            findings.append({
                "finding_code": rule["code"],
                "category": rule["category"],
                "title": rule["title"],
                "severity": rule["severity"],
                "confidence": "HIGH" if len(matched_snippets) >= 2 else "MEDIUM",
                "evidence": ev_text,
                "explanation": rule["explanation"],
                "recommendation": rule["recommendation"],
            })

    final_score = min(max(score, 0), 100)
    if final_score >= 80:
        classification = "Critical"
        verdict = "CRITICAL_PHISHING"
    elif final_score >= 55:
        classification = "High"
        verdict = "DANGEROUS"
    elif final_score >= 30:
        classification = "Medium"
        verdict = "SUSPICIOUS"
    elif final_score >= 15:
        classification = "Low"
        verdict = "LOW_RISK"
    else:
        classification = "Safe"
        verdict = "SAFE"

    # Confidence level based on evidence completeness
    has_body = bool(effective_text_body.strip())
    has_auth = any(s != "MISSING" for s in (spf_status, dkim_status, dmarc_status))
    has_hops = header_analysis.get("hops_count", 0) > 0
    if has_body and (has_auth or has_hops):
        confidence_level = "HIGH"
    elif has_auth or has_hops or has_body:
        confidence_level = "MEDIUM"
    else:
        confidence_level = "LOW"

    recommendations = list(header_analysis.get("recommendations", []))
    if high_risk_urls:
        recommendations.append("Block identified suspicious URLs/domains at the web proxy and email gateway.")
    if risky_atts:
        recommendations.append("Quarantine suspicious attachments and check endpoints for the attachment SHA-256 hash.")
    if any(f["category"] == "bec" for f in findings):
        recommendations.append("Escalate potential BEC/payment fraud attempt to Finance and verify out-of-band.")
    recommendations = list(dict.fromkeys(recommendations))

    timeline.append({"step": "Phishing & Risk Scoring", "status": "completed", "timestamp": now_iso(), "detail": f"Score {final_score}/100 ({classification})"})

    scan_uid = f"EML-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    summary = (
        f"Risk Score {final_score}/100 ({classification}). "
        f"Auth: SPF={spf_status}, DKIM={dkim_status}, DMARC={dmarc_status}. "
        f"Detected {len(findings)} finding(s), {len(urls)} URL(s), {len(attachments)} attachment(s)."
    )

    return {
        "scan_uid": scan_uid,
        "investigation_name": investigation_name.strip() if investigation_name else None,
        "input_mode": input_mode,
        "subject": header_analysis.get("subject") or str(msg.get("Subject", "")).strip() or "No Subject",
        "sender": sender_info.get("address") or parseaddr(str(msg.get("From", "")))[1] or None,
        "sender_display_name": sender_info.get("display_name") or parseaddr(str(msg.get("From", "")))[0] or None,
        "sender_domain": sender_domain,
        "recipient": header_analysis.get("recipient") or str(msg.get("To", "")).strip() or None,
        "cc": ", ".join(cc_list) if cc_list else None,
        "bcc": ", ".join(bcc_list) if bcc_list else None,
        "reply_to": {"address": reply_to_addr, "domain": reply_to_domain},
        "return_path": {"address": header_analysis.get("return_path", {}).get("address"), "domain": rp_domain},
        "message_id": header_analysis.get("message_id"),
        "date_header": header_analysis.get("date_header"),
        "mime_info": mime_info,
        "authentication": auth_summary,
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "domain_alignment": domain_alignment,
        "hops": header_analysis.get("hops", []),
        "hops_count": header_analysis.get("hops_count", 0),
        "normalized_headers": header_analysis.get("normalized_headers", {}),
        "urls": urls,
        "attachments": attachments,
        "spoofing_indicators": list(dict.fromkeys(spoofing_indicators)),
        "phishing_indicators": list(dict.fromkeys(phishing_indicators)),
        "findings": findings,
        "findings_count": len(findings),
        "risk_score": final_score,
        "risk_classification": classification,
        "verdict": verdict,
        "confidence_level": confidence_level,
        "summary": summary,
        "recommendations": recommendations,
        "timeline": timeline,
        "raw_headers_sanitized": header_analysis.get("raw_headers", raw_headers_part)[:65000],
        "body_preview_sanitized": effective_text_body[:4000],
        "engine_version": "email-intel-v2.0",
        "disclaimer": header_analysis.get("disclaimer"),
    }
