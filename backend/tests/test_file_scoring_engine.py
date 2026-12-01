import io
import os
import sys
import zipfile

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from malware_engine import MalwareAnalysisEngine


def _make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_diverse_file_scoring_evidence_based():
    # 1. Harmless TXT
    r_txt = MalwareAnalysisEngine.analyze_file(b"Hello, this is a plain text readme.\n", "readme.txt", "text/plain")
    assert r_txt["risk_score"] == 0
    assert r_txt["risk_classification"] == "Low Risk"
    assert r_txt["assessment_status"] == "Safe"

    # 2. Harmless PDF
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
    r_pdf = MalwareAnalysisEngine.analyze_file(pdf_bytes, "report.pdf", "application/pdf")
    assert r_pdf["risk_score"] == 0
    assert r_pdf["assessment_status"] == "Safe"

    # 3. Harmless PNG containing random 'MZ' bytes in pixel payload (previously false-positived as 65/100!)
    png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 80) + b"MZ" + (b"\x11\x22\x33\x44" * 40)
    r_img = MalwareAnalysisEngine.analyze_file(png_bytes, "photo.png", "image/png")
    assert r_img["risk_score"] == 0, f"False positive on clean PNG: {r_img}"
    assert r_img["assessment_status"] == "Safe"

    # 4. Harmless DOCX containing 'VBA' inside compressed bytes (previously false-positived as 65/100!)
    docx_bytes = _make_zip({
        "[Content_Types].xml": b"<Types></Types>",
        "word/document.xml": b"<w:document>Normal lecture notes mentioning VBA in text.</w:document>",
    })
    r_docx = MalwareAnalysisEngine.analyze_file(docx_bytes, "MCA_E19_DFIR_Lab_Manual.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert r_docx["risk_score"] == 0, f"False positive on clean DOCX: {r_docx}"
    assert r_docx["assessment_status"] == "Safe"

    # 5. Harmless ZIP archive
    zip_bytes = _make_zip({"notes.txt": b"clean archive content"})
    r_zip = MalwareAnalysisEngine.analyze_file(zip_bytes, "archive.zip", "application/zip")
    assert r_zip["risk_score"] == 0
    assert r_zip["assessment_status"] == "Safe"

    # 6. Harmless Python & JS scripts
    r_py = MalwareAnalysisEngine.analyze_file(b"def add(a, b):\n    return a + b\n", "utils.py", "text/x-python")
    assert r_py["risk_score"] == 0
    assert r_py["assessment_status"] == "Safe"

    r_js = MalwareAnalysisEngine.analyze_file(b"export function greet(name) { return `Hi ${name}`; }\n", "app.js", "application/javascript")
    assert r_js["risk_score"] == 0
    assert r_js["assessment_status"] == "Safe"

    # 7. EICAR standard antivirus test file
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    r_eicar = MalwareAnalysisEngine.analyze_file(eicar, "eicar.com", "application/octet-stream")
    assert r_eicar["risk_score"] >= 80
    assert r_eicar["risk_classification"] == "Critical Risk"
    assert r_eicar["assessment_status"] == "Malicious"

    # 8. Suspicious PowerShell script
    ps_script = b"powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="
    r_ps = MalwareAnalysisEngine.analyze_file(ps_script, "update.ps1", "text/plain")
    assert r_ps["risk_score"] >= 60
    assert r_ps["assessment_status"] in ("Suspicious", "Malicious")

    # 9. Corrupted / malformed ZIP archive -> Incomplete, Uncertain
    corrupt_zip = b"PK\x03\x04corrupted_not_a_real_zip_body"
    r_corrupt = MalwareAnalysisEngine.analyze_file(corrupt_zip, "broken.zip", "application/zip")
    assert r_corrupt["is_incomplete"] is True
    assert r_corrupt["assessment_status"] == "Incomplete"
    assert r_corrupt["security_score"] is None
    assert r_corrupt["confidence_score"] <= 35

    # 10. Unsupported / unknown binary format
    r_unk = MalwareAnalysisEngine.analyze_file(b"\xde\xad\xbe\xef" * 16, "custom.xyz", "application/octet-stream")
    assert r_unk["risk_score"] == 0
    assert r_unk["assessment_status"] == "Unknown"

    # Print summary table for verification
    cases = [
        ("readme.txt", r_txt),
        ("report.pdf", r_pdf),
        ("photo.png", r_img),
        ("Lab_Manual.docx", r_docx),
        ("archive.zip", r_zip),
        ("utils.py", r_py),
        ("app.js", r_js),
        ("eicar.com", r_eicar),
        ("update.ps1", r_ps),
        ("broken.zip", r_corrupt),
        ("custom.xyz", r_unk),
    ]
    for name, res in cases:
        print(f"CASE {name}: status={res['assessment_status']} score={res['risk_score']} class={res['risk_classification']} conf={res['confidence_score']}%")
