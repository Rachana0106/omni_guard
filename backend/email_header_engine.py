"""
OMNI-GUARD Email Header Forensics & Risk Assessment Engine
===========================================================
Standards: RFC 5322 (Internet Message Format), RFC 8601 (Authentication-Results),
           RFC 7208 (Sender Policy Framework), RFC 6376 (DomainKeys Identified Mail),
           RFC 7489 (DMARC).

Provides:
1. Robust multi-line, unfolded, and repeated header parsing.
2. Hop-by-hop Received chain timeline with chronological sorting and hop delay analysis.
3. Structured SPF, DKIM, and DMARC authentication verification extraction.
4. Sender identity, display-name spoofing, Return-Path, and Reply-To mismatch detection.
5. Homoglyph and lookalike domain detection for sender domains.
6. Transparent, evidence-based risk scoring (0-100) with documented severity levels.
7. Structured findings with direct header evidence, risk rationale, confidence, and recommendations.
"""

import re
import ipaddress
import email
from email import policy
from email.parser import HeaderParser
from email.utils import parseaddr, parsedate_to_datetime
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

MAX_HEADER_SIZE_BYTES = 512 * 1024  # 512 KB security threshold

# Cyrillic & Greek homoglyphs commonly used in domain spoofing (mimicking Latin letters)
HOMOGLYPH_MAP = {
    '\u0430': 'a', '\u0441': 'c', '\u0434': 'd', '\u0435': 'e', '\u0456': 'i',
    '\u0458': 'j', '\u043e': 'o', '\u0440': 'p', '\u0455': 's', '\u0443': 'y',
    '\u0445': 'x', '\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E',
    '\u041d': 'H', '\u0406': 'I', '\u0408': 'J', '\u041c': 'M', '\u041e': 'O',
    '\u0420': 'P', '\u0422': 'T', '\u0425': 'X', '\u03b1': 'a', '\u03bf': 'o',
    '\u03c1': 'p', '\u03bd': 'v'
}


def sanitize_input_text(raw_text: str) -> str:
    """Normalizes line endings and removes potential null-byte attacks."""
    if not raw_text:
        return ""
    if len(raw_text.encode("utf-8", errors="ignore")) > MAX_HEADER_SIZE_BYTES:
        raise ValueError(f"Header input exceeds maximum allowable size of {MAX_HEADER_SIZE_BYTES // 1024} KB.")
    # Normalize CRLF to LF, strip null bytes
    cleaned = raw_text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    return cleaned.strip()


def extract_ip_from_string(text: str) -> Optional[str]:
    """Safely extracts the first valid IPv4 or IPv6 address from an arbitrary string."""
    if not text:
        return None
    # IPv4 regex matching standard dotted quad
    ipv4_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    matches = re.findall(ipv4_pattern, text)
    for match in matches:
        try:
            ip = ipaddress.ip_address(match)
            return str(ip)
        except ValueError:
            continue
    # IPv6 regex
    ipv6_pattern = r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
    v6_matches = re.findall(ipv6_pattern, text)
    for match in v6_matches:
        try:
            ip = ipaddress.ip_address(match)
            return str(ip)
        except ValueError:
            continue
    return None


def is_private_ip(ip_str: Optional[str]) -> bool:
    """Returns True if the IP address is an RFC 1918, loopback, or link-local address."""
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def detect_homoglyphs(domain: str) -> List[str]:
    """Detects Cyrillic/Greek characters visually identical to Latin characters in a domain."""
    if not domain:
        return []
    found = []
    for char in domain:
        if char in HOMOGLYPH_MAP:
            found.append(f"'{char}' (U+{ord(char):04X} confusable with Latin '{HOMOGLYPH_MAP[char]}')")
    return list(dict.fromkeys(found))


def parse_received_header(header_value: str, hop_index: int) -> Dict[str, Any]:
    """
    Parses a single RFC 5322 Received header clause:
    'from <sender> by <receiver> with <proto> id <id> for <recipient>; <timestamp>'
    """
    raw_cleaned = " ".join(header_value.split())

    # Split timestamp by the last semicolon
    parts = raw_cleaned.rsplit(";", 1)
    timestamp_str = parts[1].strip() if len(parts) > 1 else ""
    routing_part = parts[0].strip()

    parsed_time: Optional[datetime] = None
    time_iso: Optional[str] = None
    time_warning = None

    if timestamp_str:
        try:
            # email.utils parses RFC 2822 / 5322 date strings robustly
            parsed_time = parsedate_to_datetime(timestamp_str)
            if parsed_time.tzinfo is None:
                parsed_time = parsed_time.replace(tzinfo=timezone.utc)
            time_iso = parsed_time.isoformat()
        except Exception:
            time_warning = f"Could not parse timestamp format: '{timestamp_str}'"

    # Extract 'from' clause
    from_match = re.search(r'\bfrom\s+([^\s;]+(?:\s+\([^)]+\))?)', routing_part, re.IGNORECASE)
    from_val = from_match.group(1).strip() if from_match else "Unknown"

    # Extract 'by' clause
    by_match = re.search(r'\bby\s+([^\s;]+(?:\s+\([^)]+\))?)', routing_part, re.IGNORECASE)
    by_val = by_match.group(1).strip() if by_match else "Unknown"

    # Extract 'with' clause
    with_match = re.search(r'\bwith\s+([^\s;]+)', routing_part, re.IGNORECASE)
    with_val = with_match.group(1).strip() if with_match else "Unknown"

    # Extract 'id'
    id_match = re.search(r'\bid\s+([^\s;]+)', routing_part, re.IGNORECASE)
    id_val = id_match.group(1).strip() if id_match else "Unavailable"

    # Extract 'for'
    for_match = re.search(r'\bfor\s+([^\s;]+)', routing_part, re.IGNORECASE)
    for_val = for_match.group(1).strip() if for_match else None

    # Extract IP associated with the sender or receiver
    extracted_ip = extract_ip_from_string(from_val) or extract_ip_from_string(routing_part)
    ip_is_priv = is_private_ip(extracted_ip) if extracted_ip else False

    confidence = "HIGH"
    if from_val == "Unknown" and by_val == "Unknown":
        confidence = "LOW"
    elif not timestamp_str or time_warning:
        confidence = "MEDIUM"

    return {
        "hop_index": hop_index,
        "from": from_val,
        "by": by_val,
        "with": with_val,
        "id": id_val,
        "for": for_val,
        "ip": extracted_ip,
        "is_private_ip": ip_is_priv,
        "timestamp_raw": timestamp_str or "Unavailable",
        "timestamp_iso": time_iso,
        "parsed_datetime": parsed_time,
        "confidence": confidence,
        "warning": time_warning,
        "raw_text": raw_cleaned
    }


def parse_authentication_results(auth_headers: List[str], spf_headers: List[str]) -> Dict[str, Any]:
    """
    Parses SPF, DKIM, and DMARC results from RFC 8601 Authentication-Results
    and RFC 7208 Received-SPF headers.
    """
    spf_res = {"status": "not present", "details": None, "source_header": None}
    dkim_res = {"status": "not present", "details": None, "domain": None, "selector": None, "source_header": None}
    dmarc_res = {"status": "not present", "details": None, "policy": None, "disposition": None, "source_header": None}

    combined_auth_text = " \n ".join(auth_headers)

    # 1. Parse SPF from Authentication-Results
    spf_match = re.search(r'\bspf=(\w+)(?:\s+\(([^)]*)\))?(?:.*?smtp\.mailfrom=([^\s;]+))?', combined_auth_text, re.IGNORECASE)
    if spf_match:
        spf_res["status"] = spf_match.group(1).lower()
        spf_res["details"] = spf_match.group(2) or spf_match.group(3) or "Reported in Authentication-Results"
        spf_res["source_header"] = "Authentication-Results"

    # Fallback to Received-SPF if not found or None in Auth-Results
    if spf_res["status"] in ("not present", "unknown") and spf_headers:
        for spf_hdr in spf_headers:
            clean_spf = " ".join(spf_hdr.split())
            m = re.match(r'^(\w+)\b(?:\s+\(([^)]*)\))?', clean_spf, re.IGNORECASE)
            if m:
                spf_res["status"] = m.group(1).lower()
                spf_res["details"] = m.group(2) or clean_spf
                spf_res["source_header"] = "Received-SPF"
                break

    # 2. Parse DKIM from Authentication-Results
    dkim_match = re.search(r'\bdkim=(\w+)(?:\s+\(([^)]*)\))?(?:.*?header\.[id]=([^\s;]+))?', combined_auth_text, re.IGNORECASE)
    if dkim_match:
        dkim_res["status"] = dkim_match.group(1).lower()
        dkim_res["details"] = dkim_match.group(2) or "Reported in Authentication-Results"
        dkim_res["domain"] = dkim_match.group(3)
        dkim_res["source_header"] = "Authentication-Results"

    # 3. Parse DMARC from Authentication-Results
    dmarc_match = re.search(r'\bdmarc=(\w+)(?:\s+\(([^)]*)\))?(?:.*?header\.from=([^\s;]+))?', combined_auth_text, re.IGNORECASE)
    if dmarc_match:
        dmarc_res["status"] = dmarc_match.group(1).lower()
        dmarc_details_raw = dmarc_match.group(2) or ""
        dmarc_res["details"] = dmarc_details_raw or "Reported in Authentication-Results"
        dmarc_res["source_header"] = "Authentication-Results"

        # Extract policy p= and disposition dis= if present
        p_match = re.search(r'\bp=(\w+)', dmarc_details_raw, re.IGNORECASE)
        if p_match:
            dmarc_res["policy"] = p_match.group(1).lower()
        dis_match = re.search(r'\bdis=(\w+)', dmarc_details_raw, re.IGNORECASE)
        if dis_match:
            dmarc_res["disposition"] = dis_match.group(1).lower()

    return {
        "spf": spf_res,
        "dkim": dkim_res,
        "dmarc": dmarc_res,
        "has_auth_results": len(auth_headers) > 0 or len(spf_headers) > 0
    }


def parse_email_headers(raw_content: str) -> Dict[str, Any]:
    """
    Parses raw email header string into normalized fields, repeated lists,
    and routing structures.
    """
    cleaned_input = sanitize_input_text(raw_content)
    if not cleaned_input:
        raise ValueError("Header input is empty. Please provide a valid RFC 5322 email header.")

    # In case a full .eml payload was provided (headers + body), separate headers before the first double newline
    if "\n\n" in cleaned_input:
        header_text = cleaned_input.split("\n\n", 1)[0]
    else:
        header_text = cleaned_input

    # Parse using HeaderParser
    parser = HeaderParser(policy=policy.default)
    msg = parser.parsestr(header_text)

    # If HeaderParser yielded no keys (malformed text without colons), throw error
    if not msg.keys():
        raise ValueError("No recognizable email headers detected. Ensure headers contain 'Field: Value' syntax.")

    # Gather normalized single values and repeated multi-values
    normalized_headers: Dict[str, str] = {}
    repeated_headers: Dict[str, List[str]] = {}

    for key, value in msg.items():
        k_lower = key.lower()
        clean_val = str(value).strip()

        # Track first occurrence in normalized map
        if k_lower not in normalized_headers:
            normalized_headers[k_lower] = clean_val

        # Track all occurrences in repeated map
        if k_lower not in repeated_headers:
            repeated_headers[k_lower] = []
        repeated_headers[k_lower].append(clean_val)

    # Core metadata fields
    raw_from = normalized_headers.get("from", "")
    from_name, from_email = parseaddr(raw_from)
    from_domain = from_email.split("@")[1].lower() if "@" in from_email else ""

    raw_reply_to = normalized_headers.get("reply-to", "")
    reply_name, reply_email = parseaddr(raw_reply_to)
    reply_domain = reply_email.split("@")[1].lower() if "@" in reply_email else ""

    raw_return_path = normalized_headers.get("return-path", "")
    _, return_path_email = parseaddr(raw_return_path)
    return_path_domain = return_path_email.split("@")[1].lower() if "@" in return_path_email else ""

    subject = normalized_headers.get("subject", "No Subject")
    message_id = normalized_headers.get("message-id", "")
    date_header = normalized_headers.get("date", "")
    to_header = normalized_headers.get("to", "")

    # Date header parsed
    parsed_date_dt = None
    date_iso = None
    if date_header:
        try:
            parsed_date_dt = parsedate_to_datetime(date_header)
            if parsed_date_dt.tzinfo is None:
                parsed_date_dt = parsed_date_dt.replace(tzinfo=timezone.utc)
            date_iso = parsed_date_dt.isoformat()
        except Exception:
            pass

    # Parse Received headers (hop chain)
    raw_received_list = repeated_headers.get("received", [])
    parsed_hops = []
    for idx, r_val in enumerate(raw_received_list, start=1):
        parsed_hops.append(parse_received_header(r_val, hop_index=idx))

    # Received headers in an email are prepended in reverse chronological order:
    # index 1 (top of header) = final recipient MX hop
    # index N (bottom of header) = initial submission / origin hop
    # For forensic timeline analysis, we traverse the physical transmission path
    # from origin (bottom of header) to destination (top of header).
    chronological_hops = list(reversed(parsed_hops))
    order_method = "Physical transmission sequence (bottom-to-top MTA relay traversal)"

    # Compute delays between hops
    hops_with_delays = []
    prev_hop_time = None
    for i, hop in enumerate(chronological_hops, start=1):
        hop_copy = dict(hop)
        hop_copy["timeline_step"] = i
        curr_time = hop.get("parsed_datetime")

        delay_seconds = None
        delay_formatted = "Origin hop / N/A"

        if prev_hop_time and curr_time:
            delta = (curr_time - prev_hop_time).total_seconds()
            delay_seconds = int(delta)
            if delay_seconds < 0:
                delay_formatted = f"ANOMALY: {abs(delay_seconds)}s backward in time"
            elif delay_seconds < 60:
                delay_formatted = f"{delay_seconds}s"
            elif delay_seconds < 3600:
                delay_formatted = f"{delay_seconds // 60}m {delay_seconds % 60}s"
            else:
                delay_formatted = f"{delay_seconds // 3600}h {(delay_seconds % 3600) // 60}m"

        hop_copy["delay_seconds"] = delay_seconds
        hop_copy["delay_formatted"] = delay_formatted
        # Remove non-serializable datetime object so the hop dictionary is purely JSON serializable
        hop_copy.pop("parsed_datetime", None)
        hops_with_delays.append(hop_copy)
        if curr_time:
            prev_hop_time = curr_time

    # Authentication parsing
    auth_headers = repeated_headers.get("authentication-results", [])
    spf_headers = repeated_headers.get("received-spf", [])
    auth_summary = parse_authentication_results(auth_headers, spf_headers)

    return {
        "raw_header_text": header_text,
        "normalized_headers": normalized_headers,
        "repeated_headers": repeated_headers,
        "sender": {
            "raw": raw_from,
            "display_name": from_name,
            "address": from_email,
            "domain": from_domain
        },
        "recipient": to_header,
        "reply_to": {
            "raw": raw_reply_to,
            "name": reply_name,
            "address": reply_email,
            "domain": reply_domain
        },
        "return_path": {
            "raw": raw_return_path,
            "address": return_path_email,
            "domain": return_path_domain
        },
        "subject": subject,
        "message_id": message_id,
        "date_header": date_header,
        "date_iso": date_iso,
        "hops": hops_with_delays,
        "hops_count": len(hops_with_delays),
        "order_method": order_method,
        "authentication": auth_summary,
        "total_fields_count": len(normalized_headers)
    }


def evaluate_email_header_risk(parsed_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Executes an evidence-backed deterministic risk evaluation.
    Scoring model: 0 (Low) to 100 (Critical).
    Returns score, risk classification, structured findings, and actionable recommendations.
    """
    findings: List[Dict[str, Any]] = []
    risk_score = 0
    finding_counter = 1

    sender = parsed_data["sender"]
    reply_to = parsed_data["reply_to"]
    return_path = parsed_data["return_path"]
    auth = parsed_data["authentication"]
    hops = parsed_data["hops"]
    msg_id = parsed_data["message_id"]

    # -------------------------------------------------------------
    # 1. AUTHENTICATION EVALUATION (SPF, DKIM, DMARC)
    # -------------------------------------------------------------
    spf_status = auth["spf"]["status"]
    dkim_status = auth["dkim"]["status"]
    dmarc_status = auth["dmarc"]["status"]

    # Critical triad failure
    if spf_status == "fail" and dkim_status == "fail" and dmarc_status == "fail":
        risk_score += 40
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "Comprehensive Email Authentication Failure (SPF, DKIM, DMARC Failed)",
            "severity": "CRITICAL",
            "category": "authentication",
            "header_field": "Authentication-Results",
            "evidence": f"SPF: {spf_status}; DKIM: {dkim_status}; DMARC: {dmarc_status}",
            "why_it_matters": "All three foundational email authentication mechanisms failed simultaneously, providing strong evidence of unauthorized sender forgery or spoofing.",
            "confidence": "HIGH",
            "recommendation": "Reject or isolate this message immediately. Do not trust any branding, links, or attachments in this communication."
        })
        finding_counter += 1
    else:
        # Individual SPF Failures
        if spf_status == "fail":
            risk_score += 20
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "SPF Hard Failure (Sender IP Unauthorized)",
                "severity": "HIGH",
                "category": "authentication",
                "header_field": auth["spf"].get("source_header") or "Received-SPF",
                "evidence": f"SPF status: 'fail'. {auth['spf'].get('details') or ''}",
                "why_it_matters": "The sending mail server's IP address is explicitly excluded by the sender domain's SPF policy (-all), indicating unauthorized transmission.",
                "confidence": "HIGH",
                "recommendation": "Investigate relay server IP against domain SPF records; flag message as potentially spoofed."
            })
            finding_counter += 1
        elif spf_status == "softfail":
            risk_score += 10
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "SPF Softfail (Sender IP Questionable)",
                "severity": "MEDIUM",
                "category": "authentication",
                "header_field": auth["spf"].get("source_header") or "Received-SPF",
                "evidence": f"SPF status: 'softfail'. {auth['spf'].get('details') or ''}",
                "why_it_matters": "The sending server IP is discouraged (~all) by the sending domain's SPF record.",
                "confidence": "MEDIUM",
                "recommendation": "Treat email with elevated scrutiny; verify whether legitimate forwarding caused the softfail."
            })
            finding_counter += 1

        # Individual DKIM Failure
        if dkim_status == "fail":
            risk_score += 18
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "DKIM Cryptographic Signature Failure",
                "severity": "HIGH",
                "category": "authentication",
                "header_field": "Authentication-Results",
                "evidence": f"DKIM status: 'fail'. Domain: {auth['dkim'].get('domain') or 'Unavailable'}",
                "why_it_matters": "The cryptographic signature on the email header/body did not verify against the published public key, indicating possible tampering in transit or signature forgery.",
                "confidence": "HIGH",
                "recommendation": "Inspect for content alteration between sender and recipient gateway."
            })
            finding_counter += 1

        # Individual DMARC Failure
        if dmarc_status == "fail":
            risk_score += 15
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "DMARC Alignment Policy Failure",
                "severity": "HIGH",
                "category": "authentication",
                "header_field": "Authentication-Results",
                "evidence": f"DMARC status: 'fail'. Policy: {auth['dmarc'].get('policy') or 'none'}; Disposition: {auth['dmarc'].get('disposition') or 'none'}",
                "why_it_matters": "The domain in the visible 'From' header failed alignment with authenticated SPF or DKIM domains, breaching the sender organization's published policy.",
                "confidence": "HIGH",
                "recommendation": "Adhere to sender's DMARC policy (reject or quarantine) if supported by receiving server."
            })
            finding_counter += 1

    # Missing Authentication entirely
    if not auth["has_auth_results"] and spf_status == "not present" and dkim_status == "not present":
        risk_score += 10
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "No Inbound Email Authentication Results Found",
            "severity": "LOW",
            "category": "authentication",
            "header_field": "Authentication-Results / Received-SPF",
            "evidence": "Neither Authentication-Results nor Received-SPF headers were detected in the supplied text.",
            "why_it_matters": "The receiving server did not record SPF, DKIM, or DMARC validation, or these headers were truncated during copying.",
            "confidence": "MEDIUM",
            "recommendation": "Verify whether complete raw headers were copied from the email client."
        })
        finding_counter += 1

    # -------------------------------------------------------------
    # 2. SENDER IDENTITY & SPOOFING INDICATORS
    # -------------------------------------------------------------
    # Missing From header
    if not sender["address"]:
        risk_score += 25
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "Missing or Malformed 'From' Address",
            "severity": "HIGH",
            "category": "identity",
            "header_field": "From",
            "evidence": f"Raw From value: '{sender['raw'] or 'None'}'",
            "why_it_matters": "RFC 5322 requires a valid mailbox specification in the From field. Missing or malformed senders frequently correlate with automated spam generators.",
            "confidence": "HIGH",
            "recommendation": "Block or quarantine messages with invalid sender syntax."
        })
        finding_counter += 1
    else:
        # Display Name Spoofing: Display name contains an email address differing from the From address
        # e.g., From: "paypal-support@security.com" <actual-scammer@rogue.ru>
        if "@" in sender["display_name"]:
            inner_email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', sender["display_name"])
            if inner_email_match:
                extracted_display_email = inner_email_match.group(0).lower()
                if extracted_display_email != sender["address"].lower():
                    risk_score += 25
                    findings.append({
                        "id": f"FINDING-{finding_counter:02d}",
                        "title": "Display Name Deceptive Email Injection (Executive Impersonation)",
                        "severity": "HIGH",
                        "category": "identity",
                        "header_field": "From",
                        "evidence": f"Display name contains '{extracted_display_email}', but actual envelope sender is '{sender['address']}'",
                        "why_it_matters": "Attackers frequently embed trusted email addresses into the human-readable Display Name to deceive email client previews into showing a reputable brand.",
                        "confidence": "HIGH",
                        "recommendation": "Treat as intentional phishing/impersonation attempt. Alert recipient organization."
                    })
                    finding_counter += 1

        # Homoglyph / Confusable lookalike characters in From domain
        if sender["domain"]:
            homoglyphs = detect_homoglyphs(sender["domain"])
            if homoglyphs:
                risk_score += 30
                findings.append({
                    "id": f"FINDING-{finding_counter:02d}",
                    "title": "Homoglyph / Punycode Internationalized Domain Spoofing",
                    "severity": "CRITICAL",
                    "category": "identity",
                    "header_field": "From",
                    "evidence": f"Sender domain '{sender['domain']}' contains deceptive unicode glyphs: {', '.join(homoglyphs)}",
                    "why_it_matters": "Homoglyph attacks substitute Latin letters with visually indistinguishable Cyrillic or Greek symbols to impersonate reputable domains.",
                    "confidence": "HIGH",
                    "recommendation": "Block sender domain immediately. Inspect for targeted spear-phishing campaigns."
                })
                finding_counter += 1

        # From vs Reply-To domain mismatch
        if reply_to["domain"] and sender["domain"] and reply_to["domain"] != sender["domain"]:
            # Check if reply-to is a known consumer webmail (e.g. gmail.com, yahoo.com) while From is corporate
            is_consumer_webmail = reply_to["domain"] in ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me")
            severity = "HIGH" if is_consumer_webmail else "MEDIUM"
            added_weight = 15 if is_consumer_webmail else 10
            risk_score += added_weight

            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "From / Reply-To Domain Discrepancy",
                "severity": severity,
                "category": "identity",
                "header_field": "Reply-To",
                "evidence": f"From domain: '{sender['domain']}'; Reply-To domain: '{reply_to['domain']}' ({reply_to['address']})",
                "why_it_matters": "Replies to this email will be routed to a completely different domain than the claimed sender. While sometimes used by newsletter platforms, attackers frequently use this to capture victim credentials.",
                "confidence": "HIGH",
                "recommendation": "Verify whether the business utilizes third-party mail delegation before responding."
            })
            finding_counter += 1

        # From vs Return-Path domain mismatch
        if return_path["domain"] and sender["domain"] and return_path["domain"] != sender["domain"]:
            risk_score += 8
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "From / Return-Path (Envelope-From) Domain Mismatch",
                "severity": "LOW",
                "category": "identity",
                "header_field": "Return-Path",
                "evidence": f"From domain: '{sender['domain']}'; Return-Path domain: '{return_path['domain']}'",
                "why_it_matters": "Bounces (NDRs) are configured to route to a different domain. Common in legitimate bulk email relays (SendGrid, Mailchimp) but also observed in spoofed marketing campaigns.",
                "confidence": "MEDIUM",
                "recommendation": "Correlate with SPF alignment and DKIM signing domains."
            })
            finding_counter += 1

    # -------------------------------------------------------------
    # 3. ROUTING & RECEIVED CHAIN ANOMALIES
    # -------------------------------------------------------------
    if not hops:
        risk_score += 15
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "No 'Received' Routing Hops Detected",
            "severity": "MEDIUM",
            "category": "routing",
            "header_field": "Received",
            "evidence": "Header text contains zero 'Received' lines.",
            "why_it_matters": "Received headers document every mail transfer agent (MTA) that relayed the message. Absence of these headers suggests synthetic header creation or incomplete forensic copying.",
            "confidence": "HIGH",
            "recommendation": "Request complete original RFC 5322 .eml message from the mail server journal."
        })
        finding_counter += 1
    else:
        # Check for negative delays (chronological inconsistencies between consecutive hops)
        negative_delays = [h for h in hops if h.get("delay_seconds") is not None and h["delay_seconds"] < -120]
        if negative_delays:
            risk_score += 15
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "Negative Hop Timestamp Anomaly (Time Inversion)",
                "severity": "MEDIUM",
                "category": "consistency",
                "header_field": "Received",
                "evidence": f"Detected hop with timestamp preceding previous relay: {negative_delays[0]['delay_formatted']}",
                "why_it_matters": "A receiving mail server recorded a timestamp earlier than the transmitting server. While severe clock-skew can cause this, forged intermediate Received headers frequently exhibit impossible timestamps.",
                "confidence": "MEDIUM",
                "recommendation": "Check NTP sync on mail relays or inspect whether intermediate hops were fabricated."
            })
            finding_counter += 1

        # Check for excessively long hop delays (> 24 hours)
        excessive_delays = [h for h in hops if h.get("delay_seconds") is not None and h["delay_seconds"] > 86400]
        if excessive_delays:
            risk_score += 5
            findings.append({
                "id": f"FINDING-{finding_counter:02d}",
                "title": "Extended Mail Relay Delay (>24 Hours)",
                "severity": "LOW",
                "category": "routing",
                "header_field": "Received",
                "evidence": f"Relay delay between hops: {excessive_delays[0]['delay_formatted']}",
                "why_it_matters": "The message was held in a mail queue or quarantine buffer for over 24 hours between transmission hops.",
                "confidence": "LOW",
                "recommendation": "Verify whether greylisting or manual admin approval was applied."
            })
            finding_counter += 1

        # Check if initial originating hop IP is private when message came from external
        if len(hops) > 1:
            origin_hop = hops[0]
            if origin_hop["is_private_ip"]:
                findings.append({
                    "id": f"FINDING-{finding_counter:02d}",
                    "title": "Private / Internal Network Address at Origin Hop",
                    "severity": "INFO",
                    "category": "routing",
                    "header_field": "Received",
                    "evidence": f"Origin hop reported private IP: {origin_hop['ip']} ({origin_hop['from']})",
                    "why_it_matters": "The first hop records an RFC 1918 private IP address, which is normal when the sender submitted the email from a corporate LAN or VPN.",
                    "confidence": "HIGH",
                    "recommendation": "Informational note for SOC analysts tracing internal workstation origins."
                })
                finding_counter += 1

    # -------------------------------------------------------------
    # 4. MESSAGE CONSISTENCY & STRUCTURE
    # -------------------------------------------------------------
    # Message-ID inspection
    if not msg_id:
        risk_score += 10
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "Missing 'Message-ID' Header",
            "severity": "MEDIUM",
            "category": "consistency",
            "header_field": "Message-ID",
            "evidence": "No Message-ID header was present in the submitted text.",
            "why_it_matters": "RFC 5322 section 3.6.4 strongly recommends every message have a globally unique identifier. Poorly configured bulk spam engines often omit this field.",
            "confidence": "HIGH",
            "recommendation": "Flag for spam filtering review."
        })
        finding_counter += 1
    elif not (msg_id.startswith("<") and msg_id.endswith(">") and "@" in msg_id):
        risk_score += 5
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "Non-Standard 'Message-ID' Format",
            "severity": "LOW",
            "category": "consistency",
            "header_field": "Message-ID",
            "evidence": f"Message-ID value: '{msg_id}'",
            "why_it_matters": "The Message-ID does not conform to standard '<id@domain>' syntax specified in RFC 5322.",
            "confidence": "MEDIUM",
            "recommendation": "Check if originating mail client utilizes non-standard message identification."
        })
        finding_counter += 1

    # Missing Date header
    if not parsed_data["date_header"]:
        risk_score += 10
        findings.append({
            "id": f"FINDING-{finding_counter:02d}",
            "title": "Missing 'Date' Header",
            "severity": "MEDIUM",
            "category": "consistency",
            "header_field": "Date",
            "evidence": "No Date header found.",
            "why_it_matters": "RFC 5322 mandates that all valid messages contain an origination date specification.",
            "confidence": "HIGH",
            "recommendation": "Review message origination log."
        })
        finding_counter += 1

    # Normalize final risk score to 0–100 range
    final_score = min(max(risk_score, 0), 100)

    # Risk classification mapping
    if final_score >= 75:
        classification = "CRITICAL"
        verdict = "CRITICAL_THREAT"
        summary_verdict = "Critical threat indicators identified. High probability of sender forgery, domain impersonation, or malicious transmission."
    elif final_score >= 50:
        classification = "HIGH"
        verdict = "MALICIOUS"
        summary_verdict = "High risk detected. Significant authentication or sender identity anomalies require defensive containment."
    elif final_score >= 25:
        classification = "MODERATE"
        verdict = "SUSPICIOUS"
        summary_verdict = "Moderate risk observed. Inconsistencies detected between sender identity, routing, or authentication records."
    else:
        classification = "LOW"
        verdict = "CLEAN"
        summary_verdict = "Low observed risk. Email headers conform to expected standards with no major spoofing or authentication anomalies."

    # Generate contextual recommendations based on specific findings
    recommendations = []
    if final_score >= 50:
        recommendations.append("Block or quarantine this email in the organization's secure email gateway (SEG).")
        recommendations.append("Alert security operations center (SOC) to search for other recipients of emails from this domain.")
    if spf_status == "fail" or dkim_status == "fail":
        recommendations.append("Verify the sender's identity through an out-of-band communication channel (phone/Slack) before acting on requests.")
    if reply_to["domain"] and reply_to["domain"] != sender["domain"]:
        recommendations.append(f"Do not click 'Reply' directly; manual review of '{reply_to['address']}' is strongly recommended.")
    if not recommendations:
        recommendations.append("No immediate containment required. Maintain standard perimeter email filtering.")

    return {
        "risk_score": final_score,
        "classification": classification,
        "verdict": verdict,
        "summary": summary_verdict,
        "findings": findings,
        "findings_count": len(findings),
        "recommendations": recommendations,
        "disclaimer": (
            "FORENSIC LIMITATION NOTICE: Email header analysis evaluates evidence present exclusively within the "
            "supplied header text. Headers originating prior to the final trusted receiving mail transfer agent (MTA) "
            "can theoretically be forged by an adversary. This assessment reflects observable telemetry at analysis time "
            "and should be correlated with email body URL scans, binary attachment analysis, and endpoint logs."
        ),
        "engine_version": "email-header-radar-v1.0"
    }


def analyze_email_header_full(raw_header_text: str, investigation_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Main entrypoint: parses raw header text and evaluates security posture.
    """
    parsed = parse_email_headers(raw_header_text)
    evaluation = evaluate_email_header_risk(parsed)

    # Combine into unified analytical result
    return {
        "investigation_name": investigation_name.strip() if investigation_name else None,
        "risk_score": evaluation["risk_score"],
        "classification": evaluation["classification"],
        "verdict": evaluation["verdict"],
        "summary": evaluation["summary"],
        "findings": evaluation["findings"],
        "findings_count": evaluation["findings_count"],
        "recommendations": evaluation["recommendations"],
        "disclaimer": evaluation["disclaimer"],
        "engine_version": evaluation["engine_version"],
        "sender": parsed["sender"],
        "recipient": parsed["recipient"],
        "reply_to": parsed["reply_to"],
        "return_path": parsed["return_path"],
        "subject": parsed["subject"],
        "message_id": parsed["message_id"],
        "date_header": parsed["date_header"],
        "date_iso": parsed["date_iso"],
        "hops": parsed["hops"],
        "hops_count": parsed["hops_count"],
        "order_method": parsed["order_method"],
        "authentication": parsed["authentication"],
        "normalized_headers": parsed["normalized_headers"],
        "raw_headers": parsed["raw_header_text"]
    }
