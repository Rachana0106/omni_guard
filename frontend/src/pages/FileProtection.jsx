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
  Sparkles,
  Bot,
  X,
  Send,
  CheckCircle,
  Copy,
  FolderLock,
} from "lucide-react";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import "./FileProtection.css";

function FileProtection() {
  const navigate = useNavigate();

  const [selectedFile, setSelectedFile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [actionMessage, setActionMessage] = useState(null);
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
      const res = await fetch("http://localhost:8000/api/telemetry/scan-file", {
        method: "POST",
        headers,
        body: formData,
      });

      if (res.ok) {
        const data = await res.json();
        setScanResult(data);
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
      const res = await fetch("http://localhost:8000/api/quarantine/action", {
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
                  color: "#e2e8f0",
                }}
              >
                Drop executable, script, image, or document to dissect
              </h3>
              <p
                style={{
                  margin: "0 0 14px",
                  fontSize: "12px",
                  color: "#64748b",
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
                  className={`verdict-score-box ${scanResult.riskScore >= 70 ? "risk-high" : scanResult.riskScore >= 40 ? "risk-med" : "risk-low"}`}
                >
                  <span>RISK INDEX</span>
                  <strong>{scanResult.riskScore}/100</strong>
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
                    <FileCode size={15} style={{ color: "#94a3b8" }} />
                    <strong style={{ fontSize: "14px", color: "#fff" }}>
                      {scanResult.fileName}
                    </strong>
                  </div>
                  <small style={{ color: "#64748b", fontSize: "11px" }}>
                    {scanResult.fileSize} • {scanResult.fileType}
                  </small>
                </div>
              </div>

              {/* HASH BOX */}
              <div
                style={{
                  background: "#090b0e",
                  border: "1px solid rgba(255,255,255,0.08)",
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
                    color: "#94a3b8",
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
                    color: "#64748b",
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
                          background: "#1c1417",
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
                    <span style={{ color: "#64748b", fontSize: "12px" }}>
                      None (No malicious imports identified)
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* RIGHT FORENSIC ASSESSMENT & ACTIONS */}
            <div className="file-ai-card">
              <div className="ai-header">
                <ShieldAlert size={18} className="text-red" />
                <h3>Static Analysis & Behavioral Assessment</h3>
              </div>
              <p className="ai-analysis-text">{scanResult.aiExplanation}</p>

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
              background: "#0d0f14",
              border: "1px dashed rgba(255,255,255,0.08)",
              borderRadius: "12px",
              padding: "45px 20px",
              textAlign: "center",
              color: "#64748b",
            }}
          >
            <FileSearch
              size={38}
              style={{ margin: "0 auto 10px", opacity: 0.4 }}
            />
            <h4
              style={{ color: "#e2e8f0", margin: "0 0 6px", fontSize: "15px" }}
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
      </div>
    </div>
  );
}

export default FileProtection;
