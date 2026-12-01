"""
OMNI-GUARD Email Intelligence PDF Forensic Report Generator
Generates clean, multi-section PDF reports using fpdf2 from persisted EmailReport data.
"""

from typing import Any, Dict, List
from fpdf import FPDF


def _latin1_safe(val: Any) -> str:
    if val is None:
        return "N/A"
    return str(val).encode("latin-1", errors="replace").decode("latin-1")


class _ForensicPDF(FPDF):
    def header(self) -> None:
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(30, 41, 59)
        self.cell(0, 7, "OMNI-GUARD | Email Intelligence & Phishing Forensic Report", ln=True)
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(3)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"OMNI-GUARD Forensic Dossier - Page {self.page_no()}", align="C")


def generate_email_pdf_bytes(report: Dict[str, Any]) -> bytes:
    pdf = _ForensicPDF()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    def section_title(title: str) -> None:
        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_fill_color(241, 245, 249)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(pdf.epw, 7, _latin1_safe(title), new_x="LMARGIN", new_y="NEXT", fill=True)
        pdf.ln(1)

    def write_line(text: Any, bold: bool = False, size: float = 8.5, height: float = 4.8) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B" if bold else "", size)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(pdf.epw, height, _latin1_safe(text), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")

    def kv(label: str, value: Any) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(44, 5.5, _latin1_safe(f"{label}:"), border=0)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(pdf.epw - 44, 5.5, _latin1_safe(value), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")

    # 1. Overview
    section_title("1. Executive Summary & Scan Metadata")
    kv("Scan ID", report.get("scan_uid"))
    kv("Scan Date (UTC)", report.get("created_at"))
    kv("Subject", report.get("subject"))
    kv("Sender", report.get("sender"))
    kv("Sender Domain", report.get("sender_domain"))
    kv("Recipient", report.get("recipient"))
    if report.get("cc"):
        kv("CC", report.get("cc"))
    kv("Risk Score", f"{report.get('risk_score', 0)} / 100")
    kv("Classification", f"{report.get('risk_classification')} ({report.get('verdict')})")
    kv("Confidence", report.get("confidence_level"))
    kv("Summary", report.get("summary"))

    # 2. Authentication & Alignment
    section_title("2. Sender Authentication & Alignment")
    auth = report.get("authentication") or {}
    kv("SPF", f"{auth.get('spf', {}).get('status', 'MISSING')} - {auth.get('spf', {}).get('details') or 'No record in headers'}")
    kv("DKIM", f"{auth.get('dkim', {}).get('status', 'MISSING')} - {auth.get('dkim', {}).get('details') or 'No signature verdict in headers'}")
    kv("DMARC", f"{auth.get('dmarc', {}).get('status', 'MISSING')} - {auth.get('dmarc', {}).get('details') or 'No DMARC record in headers'}")
    kv("Domain Alignment", report.get("domain_alignment"))

    # 3. Header & Routing Analysis
    section_title("3. Header & Routing Forensics")
    kv("Reply-To", (report.get("reply_to") or {}).get("address") or "None")
    kv("Return-Path", (report.get("return_path") or {}).get("address") or "None")
    kv("Message-ID", report.get("message_id") or "Missing")
    kv("Date Header", report.get("date_header") or "Missing")
    hops: List[Dict[str, Any]] = report.get("routing_hops") or []
    kv("Routing Hops", f"{len(hops)} hop(s) observed")
    for h in hops[:10]:
        write_line(
            f"  Hop {h.get('hop_index')}: from {h.get('from')} -> by {h.get('by')} | "
            f"IP: {h.get('ip') or 'N/A'} | Time: {h.get('timestamp_raw')}",
            size=8,
            height=4.5,
        )

    # 4. Spoofing & Phishing Indicators
    section_title("4. Spoofing & Phishing Indicators")
    spoof = report.get("spoofing_indicators") or []
    phish = report.get("phishing_indicators") or []
    if not spoof and not phish:
        write_line("No spoofing or phishing indicators detected.", size=9, height=5)
    else:
        for item in spoof + phish:
            write_line(f"- {item}", size=8.5, height=4.8)

    # 5. URL Findings
    section_title("5. Extracted URLs & Link Analysis")
    urls: List[Dict[str, Any]] = report.get("urls") or []
    if not urls:
        write_line("No URLs found in email body.", size=9, height=5)
    else:
        for u in urls[:15]:
            write_line(f"[{u.get('risk_level')}] {u.get('url')}", bold=True, size=8.5, height=4.8)
            write_line(f"   Domain: {u.get('domain')} | {u.get('findings_summary')}", size=8, height=4.3)

    # 6. Attachment Findings
    section_title("6. Attachment Metadata & Risk Inspection")
    atts: List[Dict[str, Any]] = report.get("attachments") or []
    if not atts:
        write_line("No attachments present.", size=9, height=5)
    else:
        for a in atts[:10]:
            write_line(f"[{a.get('risk_level')}] {a.get('filename')} ({a.get('mime_type')}, {a.get('file_size')} bytes)", bold=True, size=8.5, height=4.8)
            write_line(f"   SHA-256: {a.get('sha256')} | {a.get('findings_summary')}", size=8, height=4.3)

    # 7. Detailed Findings & Evidence
    section_title("7. Detailed Forensic Findings")
    findings: List[Dict[str, Any]] = report.get("findings") or []
    if not findings:
        write_line("No security findings recorded.", size=9, height=5)
    else:
        for f in findings[:25]:
            write_line(f"[{f.get('severity')}] {f.get('title')} (Confidence: {f.get('confidence')})", bold=True, size=8.5, height=4.8)
            write_line(f"   Evidence: {f.get('evidence')}", size=8, height=4.3)
            if f.get("explanation"):
                write_line(f"   Explanation: {f.get('explanation')}", size=8, height=4.3)

    # 8. OMNI Copilot Assessment & Recommendations
    section_title("8. OMNI Copilot Assessment & Recommended Actions")
    if report.get("copilot_assessment"):
        write_line(report.get("copilot_assessment"), size=8.5, height=4.8)
        pdf.ln(1)
    for rec in report.get("recommendations") or []:
        write_line(f"- {rec}", size=8.5, height=4.8)

    # 9. Investigation Timeline
    section_title("9. Investigation Timeline")
    for step in report.get("timeline") or []:
        write_line(f"- {step.get('timestamp')} | {step.get('step')}: {step.get('detail')}", size=8, height=4.5)

    return bytes(pdf.output())
