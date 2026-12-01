"""
OMNI-GUARD Read-Only Local File Analyzer
Performs chunked SHA-256/MD5 hashing, magic-byte signature verification,
extension-mismatch detection, static MalwareAnalysisEngine inspection, and
optional read-only Windows Defender CLI checks.
"""

import os
import sys
import math
import hashlib
import mimetypes
import subprocess
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

try:
    from malware_engine import MalwareAnalysisEngine
except Exception:
    MalwareAnalysisEngine = None

MAX_FULL_READ_BYTES = 25 * 1024 * 1024  # 25 MB limit for in-memory static engine

MAGIC_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"MZ", "pe_executable"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip_or_ooxml"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole_office"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"RIFF", "webp_or_riff"),
    (b"\x7fELF", "elf_binary"),
]

SUPPORTED_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".txt", ".log", ".json", ".xml",
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".zip", ".rar", ".7z",
    ".exe", ".dll", ".msi", ".scr",
    ".ps1", ".bat", ".cmd", ".js", ".vbs",
}


def compute_hashes_streaming(file_path: str, chunk_size: int = 1024 * 1024) -> Tuple[str, str, int]:
    """Computes SHA-256 and MD5 in constant memory using streaming reads."""
    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5()
    total_size = 0
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            total_size += len(chunk)
            sha256_h.update(chunk)
            md5_h.update(chunk)
    return sha256_h.hexdigest(), md5_h.hexdigest(), total_size


def detect_magic_signature(head: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if head.startswith(sig):
            return label
    return "unknown"


def check_defender_available() -> Optional[str]:
    """Returns path to Windows Defender MpCmdRun.exe if present and accessible."""
    candidates = [
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform",
    ]
    if os.path.isfile(candidates[0]):
        return candidates[0]
    if os.path.isdir(candidates[1]):
        try:
            versions = sorted(os.listdir(candidates[1]), reverse=True)
            for ver in versions:
                exe = os.path.join(candidates[1], ver, "MpCmdRun.exe")
                if os.path.isfile(exe):
                    return exe
        except OSError:
            pass
    return None


def run_defender_scan(file_path: str, timeout_seconds: int = 15) -> Dict[str, Any]:
    """
    Runs a read-only Microsoft Defender custom scan (-DisableRemediation).
    Never modifies Defender exclusions or settings.
    """
    exe = check_defender_available()
    if not exe:
        return {"available": False, "status": "unavailable", "detail": "Windows Defender CLI not found."}
    try:
        proc = subprocess.run(
            [exe, "-Scan", "-ScanType", "3", "-File", file_path, "-DisableRemediation"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0:
            return {"available": True, "status": "clean", "detail": "Microsoft Defender found no threats."}
        elif proc.returncode == 2:
            return {"available": True, "status": "threat_detected", "detail": proc.stdout.strip() or "Microsoft Defender detected a threat."}
        return {"available": True, "status": "error", "detail": f"Defender exited with code {proc.returncode}."}
    except subprocess.TimeoutExpired:
        return {"available": True, "status": "timeout", "detail": "Defender scan timed out."}
    except Exception as exc:
        return {"available": False, "status": "error", "detail": str(exc)}


def build_contextual_recommendation(ext: str, risk_level: str, status: str, mismatch: bool) -> str:
    if status in ("failed", "unsupported"):
        return (
            f"Analysis status is '{status.upper()}'. Do not assume this file is safe; "
            "run a full scan with an updated local antivirus before opening."
        )
    if mismatch:
        return (
            "File signature does not match its extension (potential masquerading). "
            "Do not open this file; quarantine and inspect its origin immediately."
        )
    if ext == ".pdf":
        if risk_level in ("CRITICAL", "HIGH", "MEDIUM"):
            return "Avoid opening this PDF. Inspect embedded JavaScript/launch actions and verify sender authenticity."
        return "PDF passed static structure checks. Avoid clicking untrusted external links inside the document."
    if ext in (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"):
        return "Do not enable macros or external content unless the document origin is independently verified."
    if ext in (".exe", ".dll", ".msi", ".scr", ".ps1", ".bat", ".cmd", ".js", ".vbs"):
        if risk_level in ("CRITICAL", "HIGH"):
            return "Do not execute this binary or script. Quarantine it immediately and review its SHA-256 hash."
        return "Verify the publisher signature and origin before executing any binary or script."
    if ext in (".zip", ".rar", ".7z"):
        return "Do not extract or run archive contents until all contained files are individually inspected."
    return "Static checks completed. Maintain standard caution for files from external sources."


def analyze_local_file(file_path: str, enable_defender: bool = True) -> Dict[str, Any]:
    """Runs the read-only local file analysis pipeline and returns a backend-ready event payload."""
    file_name = os.path.basename(file_path)
    _, ext = os.path.splitext(file_name.lower())
    mime_type, _ = mimetypes.guess_type(file_name)

    try:
        sha256, md5, file_size = compute_hashes_streaming(file_path)
        with open(file_path, "rb") as fh:
            head = fh.read(64)
    except (PermissionError, OSError) as exc:
        return {
            "file_name": file_name,
            "source_path": file_path,
            "file_size": 0,
            "file_type": mime_type or ext or "unknown",
            "sha256": None,
            "md5": None,
            "status": "failed",
            "verdict": "SCAN FAILED",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "confidence_score": 0,
            "confidence_level": "UNAVAILABLE",
            "threat_title": f"Scan Failed: {file_name}",
            "ai_summary": f"Could not read file for analysis: {exc}",
            "recommendation": build_contextual_recommendation(ext, "UNKNOWN", "failed", False),
            "findings": {"error": str(exc)},
        }

    magic = detect_magic_signature(head)
    ext_mismatch = False
    if magic == "pe_executable" and ext not in (".exe", ".dll", ".msi", ".scr", ".sys"):
        ext_mismatch = True
    elif magic == "pdf" and ext != ".pdf":
        ext_mismatch = True

    if ext and ext not in SUPPORTED_EXTENSIONS and magic == "unknown":
        return {
            "file_name": file_name,
            "source_path": file_path,
            "file_size": file_size,
            "file_type": mime_type or ext or "unknown",
            "sha256": sha256,
            "md5": md5,
            "status": "unsupported",
            "verdict": "UNSUPPORTED / NOT SCANNED",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "confidence_score": 20,
            "confidence_level": "LOW",
            "threat_title": f"Unsupported File Type: {file_name}",
            "ai_summary": f"Extension '{ext}' has no deep static parser. Only SHA-256 and magic bytes were recorded.",
            "recommendation": build_contextual_recommendation(ext, "UNKNOWN", "unsupported", False),
            "findings": {"magic_signature": magic, "coverage": "hash_and_magic_only"},
        }

    risk_score = 0
    verdict = "CLEAN"
    findings: Dict[str, Any] = {
        "magic_signature": magic,
        "extension_mismatch": ext_mismatch,
        "mime_type": mime_type or "application/octet-stream",
    }

    if file_size <= MAX_FULL_READ_BYTES and MalwareAnalysisEngine is not None:
        try:
            with open(file_path, "rb") as fh:
                contents = fh.read()
            engine_res = MalwareAnalysisEngine.analyze_file(
                contents=contents,
                original_filename=file_name,
                content_type=mime_type,
            )
            risk_score = int(engine_res.get("riskScore", 0))
            verdict = engine_res.get("verdict", "CLEAN")
            findings.update({
                "peEntropy": engine_res.get("peEntropy"),
                "yaraRuleHit": engine_res.get("yaraRuleHit"),
                "suspiciousImports": engine_res.get("suspiciousImports", []),
                "negative_signals": engine_res.get("negative_signals", []),
                "positive_signals": engine_res.get("positive_signals", []),
                "data_sources": engine_res.get("data_sources", []),
            })
        except Exception as exc:
            findings["static_engine_error"] = str(exc)
    elif file_size > MAX_FULL_READ_BYTES:
        findings["coverage_note"] = f"File exceeds {MAX_FULL_READ_BYTES // (1024 * 1024)} MB in-memory static analysis limit; hashed via streaming."

    if ext_mismatch:
        risk_score = max(risk_score, 75)
        verdict = "SUSPICIOUS (EXTENSION MISMATCH)"
        findings.setdefault("negative_signals", []).append(
            f"Magic bytes ({magic}) do not match file extension '{ext}'."
        )

    if enable_defender:
        def_res = run_defender_scan(file_path)
        findings["defender"] = def_res
        if def_res.get("status") == "threat_detected":
            risk_score = max(risk_score, 90)
            verdict = "MALICIOUS (DEFENDER)"

    static_ran = file_size <= MAX_FULL_READ_BYTES and MalwareAnalysisEngine is not None and "static_engine_error" not in findings
    defender_ran = enable_defender and findings.get("defender", {}).get("status") in ("clean", "threat_detected")

    if not static_ran and not defender_ran:
        return {
            "file_name": file_name,
            "source_path": file_path,
            "file_size": file_size,
            "file_type": mime_type or ext or "unknown",
            "sha256": sha256,
            "md5": md5,
            "status": "not_scanned",
            "verdict": "SCAN UNAVAILABLE",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "confidence_score": 0,
            "confidence_level": "UNAVAILABLE",
            "threat_title": f"Not Scanned: {file_name}",
            "ai_summary": "Neither static malware engine nor Windows Defender was available to scan this file.",
            "recommendation": build_contextual_recommendation(ext, "UNKNOWN", "failed", ext_mismatch),
            "findings": findings,
        }

    if risk_score >= 85:
        risk_level = "CRITICAL"
    elif risk_score >= 70:
        risk_level = "HIGH"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
    elif risk_score >= 15:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    if risk_score >= 70 and verdict == "CLEAN":
        verdict = "MALICIOUS"
    elif risk_score >= 40 and verdict == "CLEAN":
        verdict = "SUSPICIOUS"
    elif risk_score < 15 and "NOMINAL" in verdict.upper():
        verdict = "CLEAN"

    evidence_rules: List[Dict[str, Any]] = []
    reasons: List[str] = []
    if ext_mismatch:
        reasons.append(f"Extension mismatch ({magic} vs '{ext}')")
        evidence_rules.append({
            "rule_id": "MAGIC_EXTENSION_MISMATCH",
            "evidence": f"Magic '{magic}' vs extension '{ext}'",
            "severity": "HIGH",
            "score_contribution": 75,
            "explanation": "File header bytes do not match the declared file extension.",
        })
    if findings.get("yaraRuleHit") and "None" not in str(findings.get("yaraRuleHit")) and risk_score >= 40:
        reasons.append(f"Static rule match: {findings['yaraRuleHit']}")
        evidence_rules.append({
            "rule_id": str(findings["yaraRuleHit"]),
            "evidence": f"Matched static rule {findings['yaraRuleHit']}",
            "severity": risk_level,
            "score_contribution": risk_score,
            "explanation": "Static analyzer matched a behavioral or signature pattern.",
        })
    if findings.get("defender", {}).get("status") == "threat_detected":
        reasons.append("Windows Defender threat detection")
        evidence_rules.append({
            "rule_id": "DEFENDER_DETECTION",
            "evidence": findings["defender"].get("detail", "Threat detected"),
            "severity": "CRITICAL",
            "score_contribution": 90,
            "explanation": "Microsoft Defender CLI reported a confirmed malware detection.",
        })
    if findings.get("negative_signals"):
        reasons.extend(str(s) for s in findings["negative_signals"][:3])
    if not reasons:
        reasons.append("No malicious signatures or heuristic indicators found")
        evidence_rules.append({
            "rule_id": "CLEAN_STATIC_VERIFIED",
            "evidence": f"Magic={magic}, Size={file_size}B, SHA256={sha256[:12]}...",
            "severity": "SAFE",
            "score_contribution": 0,
            "explanation": "Static structure and available antivirus checks found no threat indicators.",
        })
    findings["evidence_rules"] = evidence_rules
    findings["detection_reason"] = "; ".join(reasons)

    return {
        "file_name": file_name,
        "source_path": file_path,
        "file_size": file_size,
        "file_type": mime_type or ext or "unknown",
        "sha256": sha256,
        "md5": md5,
        "status": "completed",
        "verdict": verdict,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence_score": 85,
        "confidence_level": "HIGH",
        "threat_title": f"{verdict}: {file_name}",
        "ai_summary": f"Local read-only analysis completed ({magic}, {file_size} bytes). Verdict: {verdict}.",
        "recommendation": build_contextual_recommendation(ext, risk_level, "completed", ext_mismatch),
        "findings": findings,
    }
