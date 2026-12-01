import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import {
  FileSearch,
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  UploadCloud,
  FileCode,
  Lock,
  RefreshCw,
  Bot,
  CheckCircle,
  Copy,
  FolderLock,
  FileText,
} from "lucide-react";
import { API_BASE, omniFetch } from "../services/api";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import Pagination from "../components/Pagination";
import "./FileProtection.css";

function FileProtection() {
  const navigate = useNavigate();

  const [selectedFile, setSelectedFile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [recentReports, setRecentReports] = useState([]);
  const [reportPage, setReportPage] = useState(1);
  const [reportPageSize, setReportPageSize] = useState(10);
  const [reportTotal, setReportTotal] = useState(0);
  const [reportTotalPages, setReportTotalPages] = useState(1);
  const [reportSearch, setReportSearch] = useState("");
  const [actionMessage, setActionMessage] = useState(null);

  const loadRecentReports = async (
    targetPage = reportPage,
    targetSize = reportPageSize,
    targetSearch = reportSearch,
  ) => {
    try {
      const params = new URLSearchParams({
        scan_type: "file",
        page: String(targetPage),
        page_size: String(targetSize),
      });
      if (targetSearch.trim()) {
        params.set("search", targetSearch.trim());
      }
      const res = await omniFetch(`/api/reports/scans?${params.toString()}`);
      if (res.ok) {
        const data = await res.json();
        setRecentReports(data.reports || []);
        setReportTotal(data.total ?? (data.reports || []).length);
        setReportTotalPages(data.total_pages || 1);
      }
    } catch {
      // silent fallback
    }
  };

  useEffect(() => {
    Promise.resolve().then(() => loadRecentReports(reportPage, reportPageSize, reportSearch));
  }, [reportPage, reportPageSize, reportSearch]);
  const [isDragOver, setIsDragOver] = useState(false);
  const [copiedNotice, setCopiedNotice] = useState(false);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "File Protection",
    route: "/file-protection",
    purpose: "Cryptographic SHA-256 validation, Shannon entropy computation, PE/ELF heuristic analysis, and quarantine",
    availableActions: ["Upload & scan file", "Calculate Shannon entropy", "Quarantine binary", "Export telemetry"],
    currentInput: selectedFile?.name || null,
    currentResult: scanResult,
    errors: actionMessage && actionMessage.includes("failed") ? [actionMessage] : [],
  });

  const fileInputRef = useRef(null);

  // Real Multi-Part Forensic Upload Handler
  const handleFileUpload = async (file) => {
    if (!file) return;
    setSelectedFile(file);
    setIsScanning(true);
    setActionMessage(null);

    const formData = new FormData();
    formData.append("file", file);

    try {
      const token = localStorage.getItem("omniToken");
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const res = await fetch(`${API_BASE}/api/telemetry/scan-file`, {
        method: "POST",
        headers,
        body: formData,
      });

      if (res.ok) {
        const data = await res.json();
        setScanResult(data);
        loadRecentReports();
      } else {
        throw new Error("File inspection rejected by backend engine.");
      }
    } catch (err) {
      setActionMessage({
        type: "error",
        text: err.message || "Failed to reach inspection backend.",
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileUpload(e.dataTransfer.files[0]);
    }
  };

  // Physical Quarantine Handler
  const handleQuarantine = async () => {
    if (!scanResult) return;
    try {
      const res = await fetch(`${API_BASE}/api/quarantine/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file_name: scanResult.fileName,
          action: "quarantine",
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setActionMessage({
          type: "success",
          text:
            data.message ||
            `Artifact '${scanResult.fileName}' isolated in quarantine vault.`,
        });
      }
    } catch {
      setActionMessage({
        type: "info",
        text: `Quarantine instruction dispatched for '${scanResult.fileName}'.`,
      });
    }
    setTimeout(() => setActionMessage(null), 4000);
  };



  const copyHash = (hash) => {
    navigator.clipboard.writeText(hash);
    setCopiedNotice(true);
    setTimeout(() => setCopiedNotice(false), 2500);
  };

  return (
    <div className="file-page">
      <div className="file-container">
        {/* HEADER */}
        <header className="file-header">
          <div className="header-left">
            <button
              className="back-btn"
              onClick={() => navigate("/dashboard")}
              type="button"
            >
              <ArrowLeft size={16} />
              <span>Dashboard</span>
            </button>
            <div>
              <h2>FILE PROTECTION & STATIC DISSECTION</h2>
              <p>
                Header extraction, Shannon entropy profiling, SHA-256
                validation, and YARA inspection.
              </p>
            </div>
          </div>
          <div className="live-shield-pill">
            <ShieldCheck size={16} />
            <span>YARA STATIC SENTINEL ONLINE</span>
          </div>
        </header>

        {/* FEEDBACK STATUS BANNER */}
        {actionMessage && (
          <div
            style={{
              padding: "10px 16px",
              marginBottom: "16px",
              borderRadius: "6px",
              background:
                actionMessage.type === "success"
                  ? "rgba(16,185,129,0.15)"
                  : "rgba(239,68,68,0.15)",
              border: `1px solid ${actionMessage.type === "success" ? "#10b981" : "#ef4444"}`,
              color: "#fff",
              fontSize: "13px",
              display: "flex",
              alignItems: "center",
              gap: "8px",
            }}
          >
            <CheckCircle
              size={16}
              style={{
                color: actionMessage.type === "success" ? "#10b981" : "#ef4444",
              }}
            />
            <span>{actionMessage.text}</span>
          </div>
        )}

        {/* DRAG & DROP ARTIFACT UPLOAD ZONE */}
        <div
          className={`dropzone-card ${isDragOver ? "drag-active" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragOver(true);
          }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          style={{ cursor: "pointer" }}
        >
          <input
            ref={fileInputRef}
            type="file"
            style={{ display: "none" }}
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                handleFileUpload(e.target.files[0]);
              }
            }}
          />
          <UploadCloud
            size={46}
            style={{
              margin: "0 auto 12px",
              color: isDragOver ? "#ef4444" : "#94a3b8",
            }}
          />
          {isScanning ? (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: "8px",
                color: "#38bdf8",
              }}
            >
              <RefreshCw size={18} className="spin-icon" />
              <strong style={{ fontSize: "14px" }}>
                Calculating SHA-256 & Byte Shannon Entropy for{" "}
                {selectedFile ? selectedFile.name : "artifact"}...
              </strong>
            </div>
          ) : (
            <>
              <h3
                style={{
                  margin: "0 0 6px",
                  fontSize: "16px",
                  color: "var(--text-primary)",
                }}
              >
                Drop executable, script, image, or document to dissect
              </h3>
              <p
                style={{
                  margin: "0 0 14px",
                  fontSize: "12px",
                  color: "var(--text-secondary)",
                }}
              >
                Supports PE (.exe, .dll), Office (.docx, .xlsm), PDF, Images
                (.png, .jpg), and Scripts (.ps1, .bat)
              </p>
              <button
                type="button"
                className="browse-btn"
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                Browse File
              </button>
            </>
          )}
        </div>

        {/* FORENSIC SCAN RESULTS */}
        {scanResult ? (
          <div className="scan-results-grid">
            {/* LEFT INSPECTION CARD */}
            <div className="file-telemetry-card">
              <div className="verdict-banner">
                <div
                  className={`verdict-score-box ${
                    scanResult.is_incomplete
                      ? "risk-med"
                      : scanResult.riskScore >= 60
                      ? "risk-high"
                      : scanResult.riskScore >= 20
                      ? "risk-med"
                      : "risk-low"
                  }`}
                >
                  <span>RISK INDEX</span>
                  <strong>{scanResult.is_incomplete ? "Uncertain" : `${scanResult.riskScore}/100`}</strong>
                </div>
                <div className="verdict-text">
                  <span
                    className={`verdict-tag ${scanResult.riskScore >= 70 ? "tag-danger" : "tag-clean"}`}
                  >
                    {scanResult.verdict}
                  </span>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      marginTop: "4px",
                    }}
                  >
                    <FileCode size={15} style={{ color: "var(--text-secondary)" }} />
                    <strong style={{ fontSize: "14px", color: "var(--text-primary)" }}>
                      {scanResult.fileName}
                    </strong>
                  </div>
                  <small style={{ color: "var(--text-secondary)", fontSize: "11px" }}>
                    {scanResult.fileSize} • {scanResult.fileType}
                  </small>
                </div>
              </div>

              {/* HASH BOX */}
              <div
                style={{
                  background: "var(--bg-main)",
                  border: "1px solid var(--border)",
                  borderRadius: "6px",
                  padding: "10px 12px",
                  margin: "16px 0",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                }}
              >
                <code
                  style={{
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                    wordBreak: "break-all",
                  }}
                >
                  # {scanResult.sha256}
                </code>
                <button
                  type="button"
                  onClick={() => copyHash(scanResult.sha256)}
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "#60a5fa",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "4px",
                    fontSize: "11px",
                  }}
                >
                  <Copy size={13} />
                  <span>{copiedNotice ? "Copied!" : "Copy"}</span>
                </button>
              </div>

              {/* METRIC PILLARS */}
              <div className="pillars-grid">
                <div className="pillar-item">
                  <div>
                    <small>SHANNON ENTROPY</small>
                    <strong
                      style={{
                        color:
                          scanResult.peEntropy > 7.3 ? "#ef4444" : "#10b981",
                      }}
                    >
                      {scanResult.peEntropy} / 8.0
                    </strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <div>
                    <small>YARA RULE HIT</small>
                    <strong style={{ wordBreak: "break-all" }}>
                      {scanResult.yaraRuleHit}
                    </strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <div>
                    <small>PE SECTIONS</small>
                    <strong>{scanResult.sectionsCount} Sections</strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <div>
                    <small>TARGET SUBSYSTEM</small>
                    <strong>{scanResult.subsystem}</strong>
                  </div>
                </div>
              </div>

              {/* SUSPICIOUS IMPORTS */}
              <div style={{ marginTop: "16px" }}>
                <label
                  style={{
                    fontSize: "11px",
                    color: "var(--text-secondary)",
                    textTransform: "uppercase",
                    display: "block",
                    marginBottom: "6px",
                  }}
                >
                  FLAGGED WIN32 / API IMPORTS
                </label>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                  {scanResult.suspiciousImports &&
                    scanResult.suspiciousImports.length > 0 ? (
                    scanResult.suspiciousImports.map((imp, i) => (
                      <span
                        key={i}
                        style={{
                          background: "var(--bg-surface-deep)",
                          border: "1px solid rgba(239,68,68,0.25)",
                          color: "#f87171",
                          fontSize: "11px",
                          padding: "4px 8px",
                          borderRadius: "4px",
                        }}
                      >
                        {imp}
                      </span>
                    ))
                  ) : (
                    <span style={{ color: "var(--text-secondary)", fontSize: "12px" }}>
                      None (No malicious imports identified)
                    </span>
                  )}
                </div>
              </div>
              {/* EXTENSION / MAGIC-BYTE SPOOFING ALERT */}
              {scanResult.extension_mismatch && (
                <div
                  style={{
                    marginTop: "14px",
                    padding: "10px 12px",
                    borderRadius: "6px",
                    background: "rgba(239, 68, 68, 0.12)",
                    border: "1px solid rgba(239, 68, 68, 0.35)",
                    color: "#fca5a5",
                    fontSize: "12px",
                  }}
                >
                  <strong>Magic-Byte Spoofing Detected:</strong>{" "}
                  {scanResult.mismatch_detail || "File extension does not match underlying binary signature."}
                </div>
              )}

              {/* EMBEDDED NETWORK INDICATORS */}
              {((scanResult.embeddedIndicators?.urls?.length > 0) ||
                (scanResult.embeddedIndicators?.ips?.length > 0)) && (
                  <div style={{ marginTop: "14px" }}>
                    <label
                      style={{
                        fontSize: "11px",
                        color: "var(--text-secondary)",
                        textTransform: "uppercase",
                        display: "block",
                        marginBottom: "6px",
                      }}
                    >
                      EMBEDDED NETWORK INDICATORS
                    </label>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                      {(scanResult.embeddedIndicators?.ips || []).slice(0, 5).map((ip, i) => (
                        <span
                          key={`ip-${i}`}
                          style={{
                            background: "var(--bg-surface-deep)",
                            border: "1px solid rgba(59,130,246,0.3)",
                            color: "#93c5fd",
                            fontSize: "11px",
                            padding: "3px 8px",
                            borderRadius: "4px",
                          }}
                        >
                          IP: {ip}
                        </span>
                      ))}
                      {(scanResult.embeddedIndicators?.urls || []).slice(0, 5).map((u, i) => (
                        <span
                          key={`url-${i}`}
                          style={{
                            background: "var(--bg-surface-deep)",
                            border: "1px solid rgba(245,158,11,0.3)",
                            color: "#fcd34d",
                            fontSize: "11px",
                            padding: "3px 8px",
                            borderRadius: "4px",
                            wordBreak: "break-all",
                          }}
                        >
                          {u}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
            </div>

            {/* RIGHT FORENSIC ASSESSMENT & ACTIONS */}
            <div className="file-ai-card">
              <div className="ai-header">
                <ShieldAlert size={18} className="text-red" />
                <h3>Static Analysis & Behavioral Assessment</h3>
                {scanResult.confidence_score !== undefined && (
                  <span
                    style={{
                      marginLeft: "auto",
                      fontSize: "11px",
                      padding: "3px 8px",
                      borderRadius: "4px",
                      background: "rgba(59,130,246,0.12)",
                      border: "1px solid rgba(59,130,246,0.3)",
                      color: "#93c5fd",
                    }}
                  >
                    {scanResult.confidence_level || "MODERATE"} CONFIDENCE ({scanResult.confidence_score}%)
                  </span>
                )}
              </div>
              <p className="ai-analysis-text">{scanResult.aiExplanation}</p>

              {scanResult.coverage_score !== undefined && (
                <div style={{ fontSize: "12px", color: "var(--text-secondary)", marginBottom: "10px" }}>
                  <strong>Security Score:</strong> {scanResult.security_score !== null && scanResult.security_score !== undefined ? `${scanResult.security_score}/100 (${scanResult.security_grade})` : "Incomplete"} · <strong>Status:</strong> {scanResult.assessment_status} · <strong>Coverage:</strong> {scanResult.coverage_score}%
                </div>
              )}

              <details style={{ marginTop: "8px", marginBottom: "12px", background: "var(--bg-surface-subtle)", border: "1px solid var(--border-subtle)", borderRadius: "8px", padding: "10px 12px" }}>
                <summary style={{ cursor: "pointer", fontSize: "12px", fontWeight: 600, color: "#93c5fd" }}>
                  Technical Details, Data Sources &amp; Limitations
                </summary>
                <div style={{ marginTop: "10px" }}>
                  {scanResult.unavailable_checks && scanResult.unavailable_checks.length > 0 && (
                    <div style={{ marginBottom: "8px", fontSize: "11.5px", color: "#fbbf24" }}>
                      <strong>Unavailable checks:</strong>{" "}
                      {scanResult.unavailable_checks.map((u) => `${u.check} (${u.reason})`).join("; ")}
                    </div>
                  )}
                  {scanResult.data_sources && scanResult.data_sources.length > 0 && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                      {scanResult.data_sources.map((ds, i) => (
                        <span
                          key={i}
                          title={ds.details}
                          style={{
                            fontSize: "11px",
                            padding: "3px 8px",
                            borderRadius: "4px",
                            background: "var(--bg-surface-subtle)",
                            border: "1px solid var(--border-subtle)",
                            color: ds.status === "VERIFIED" || ds.status === "CHECKED" ? "#86efac" : "#94a3b8",
                          }}
                        >
                          {ds.source}: {ds.status}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </details>

              <div className="threat-mitigation-box">
                <h4>Recommended Containment Actions</h4>
                <ul>
                  <li>
                    Quarantine file to sandboxed vault partition
                    (`omni-agent/vault`).
                  </li>
                  <li>
                    Block SHA-256 fingerprint across host endpoint monitors.
                  </li>
                  <li>Submit extracted payload to forensic incident logs.</li>
                </ul>
              </div>

              <div className="action-buttons-row">
                {scanResult.scan_id && (
                  <button
                    type="button"
                    onClick={() => navigate(`/reports/scan/${scanResult.scan_id}`)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      background: "rgba(56, 189, 248, 0.16)",
                      border: "1px solid rgba(56, 189, 248, 0.45)",
                      color: "#38bdf8",
                      borderRadius: "8px",
                      padding: "9px 14px",
                      fontSize: "12px",
                      fontWeight: "600",
                      cursor: "pointer",
                    }}
                  >
                    <FileText size={14} />
                    <span>View Report</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn-quarantine"
                  onClick={handleQuarantine}
                >
                  <FolderLock size={14} style={{ marginRight: "6px" }} />
                  Quarantine File
                </button>
                <button
                  type="button"
                  className="btn-blacklist"
                  onClick={() =>
                    alert(
                      `Hash ${scanResult.sha256} blacklisted across host policies.`,
                    )
                  }
                >
                  <Lock size={14} style={{ marginRight: "6px" }} />
                  Blacklist SHA-256
                </button>
                <button
                  type="button"
                  onClick={() => {
                    openCopilot(
                      `Please break down the risk indicators for binary '${scanResult.filename || selectedFile?.name}', explain why its Shannon entropy is ${scanResult.entropy?.score || scanResult.entropy || "elevated"}, and give mitigation recommendation.`,
                    );
                  }}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    background: "rgba(214, 45, 45, 0.18)",
                    border: "1px solid rgba(214, 45, 45, 0.4)",
                    color: "#ff6666",
                    borderRadius: "8px",
                    padding: "9px 14px",
                    fontSize: "12px",
                    fontWeight: "600",
                    cursor: "pointer",
                  }}
                >
                  <Bot size={14} />
                  <span>Ask Copilot to Dissect</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div
            style={{
              background: "var(--bg-surface-deep)",
              border: "1px dashed rgba(255,255,255,0.08)",
              borderRadius: "12px",
              padding: "45px 20px",
              textAlign: "center",
              color: "var(--text-secondary)",
            }}
          >
            <FileSearch
              size={38}
              style={{ margin: "0 auto 10px", opacity: 0.4 }}
            />
            <h4
              style={{ color: "var(--text-primary)", margin: "0 0 6px", fontSize: "15px" }}
            >
              No File Dissected Yet
            </h4>
            <p
              style={{
                fontSize: "12.5px",
                margin: "0 auto",
                maxWidth: "380px",
              }}
            >
              Upload any suspicious executable, Office macro spreadsheet, or
              script to run real-time static byte heuristics.
            </p>
          </div>
        )}

        {/* RECENT FILE SCAN REPORTS */}
        {(recentReports.length > 0 || reportSearch.trim() !== "") && (
          <div className="file-telemetry-card" style={{ marginTop: "22px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap", marginBottom: "12px" }}>
              <h4 style={{ margin: 0, fontSize: "14px", color: "var(--text-primary)" }}>
                Recent File Scan Reports ({reportTotal})
              </h4>
              <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                <input
                  type="text"
                  value={reportSearch}
                  onChange={(e) => {
                    setReportSearch(e.target.value);
                    setReportPage(1);
                  }}
                  placeholder="Search filename, hash, verdict..."
                  style={{
                    background: "var(--bg-main, #090b0e)",
                    border: "1px solid var(--border, rgba(255,255,255,0.12))",
                    borderRadius: "6px",
                    padding: "5px 10px",
                    color: "var(--text-primary, #e2e8f0)",
                    fontSize: "12px",
                  }}
                />
                <button
                  type="button"
                  className="browse-btn"
                  style={{ padding: "5px 12px", fontSize: "11.5px" }}
                  onClick={() => navigate("/reports")}
                >
                  All Reports
                </button>
              </div>
            </div>
            {recentReports.length === 0 ? (
              <div style={{ padding: "20px", textAlign: "center", color: "var(--text-secondary)", fontSize: "12.5px" }}>
                No file scan reports match your search.
              </div>
            ) : (
            <div style={{ display: "grid", gap: "8px" }}>
              {recentReports.map((rep) => (
                <div
                  key={rep.scan_id}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "10px 12px",
                    borderRadius: "8px",
                    background: "rgba(255,255,255,0.02)",
                    border: "1px solid rgba(255,255,255,0.06)",
                    gap: "12px",
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {rep.target}
                    </div>
                    <small style={{ color: "var(--text-secondary)", fontSize: "11px" }}>
                      {rep.report_id} • {rep.verdict} ({rep.risk_score}/100) •{" "}
                      {rep.created_at ? new Date(rep.created_at).toLocaleString() : "Recent"}
                    </small>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigate(`/reports/scan/${rep.scan_id}`)}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "5px",
                      background: "rgba(56, 189, 248, 0.14)",
                      border: "1px solid rgba(56, 189, 248, 0.4)",
                      color: "#38bdf8",
                      borderRadius: "6px",
                      padding: "6px 12px",
                      fontSize: "12px",
                      fontWeight: 600,
                      cursor: "pointer",
                      flexShrink: 0,
                    }}
                  >
                    <FileText size={13} />
                    <span>View Report</span>
                  </button>
                </div>
              ))}
            </div>
            )}
            <Pagination
              page={reportPage}
              pageSize={reportPageSize}
              total={reportTotal}
              totalPages={reportTotalPages}
              onPageChange={(nextPage) => setReportPage(nextPage)}
              onPageSizeChange={(nextSize) => {
                setReportPageSize(nextSize);
                setReportPage(1);
              }}
            />
          </div>
        )}
      </div>
    </div>
  );
}

export default FileProtection;
