import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode,
  FileText,
  History,
  Link2,
  Mail,
  MessageSquareCode,
  Paperclip,
  Printer,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { API_BASE, getAuthToken, omniFetch } from "../services/api";
import "./EmailIntelligence.css";

const COPILOT_ACTIONS = [
  { label: "Explain this email", prompt: "Explain this email and summarize what was found." },
  { label: "Why is this email suspicious?", prompt: "Why is this email suspicious? List confirmed findings vs indicators." },
  { label: "Explain SPF/DKIM/DMARC", prompt: "Explain the SPF, DKIM, and DMARC findings and domain alignment." },
  { label: "Explain suspicious sender", prompt: "Explain the sender identity, Reply-To, Return-Path, and spoofing indicators." },
  { label: "Explain suspicious URLs", prompt: "Explain the suspicious URLs extracted from this email." },
  { label: "Explain attachment risks", prompt: "Explain the attachment metadata and risks." },
  { label: "What should I do next?", prompt: "What should I do next regarding this email?" },
  { label: "Compare previous scans", prompt: "Compare this scan with my previous email scans." },
  { label: "Generate incident summary", prompt: "Generate a concise SOC incident summary for this email scan." },
  { label: "Recommend security actions", prompt: "Recommend security actions to contain or remediate this email threat." },
];

const RISK_COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#3b82f6",
  Safe: "#10b981",
};

const AUTH_COLORS = {
  PASS: "#10b981",
  FAIL: "#ef4444",
  MISSING: "#94a3b8",
  INCONCLUSIVE: "#f59e0b",
  NOT_VERIFIED: "#f59e0b",
};

export default function EmailIntelligence() {
  const { openCopilot } = useCopilot();

  const [inputMode, setInputMode] = useState("raw_email");
  const [rawContent, setRawContent] = useState("");
  const [investigationName, setInvestigationName] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  const [activeReport, setActiveReport] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");

  const [historyScans, setHistoryScans] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [filterClass, setFilterClass] = useState("all");

  const [stats, setStats] = useState(null);

  const [copilotMsgs, setCopilotMsgs] = useState([]);
  const [copilotInput, setCopilotInput] = useState("");
  const [copilotBusy, setCopilotBusy] = useState(false);

  const loadHistoryAndStats = async () => {
    setHistoryLoading(true);
    try {
      const params = new URLSearchParams({ limit: "30" });
      if (searchTerm.trim()) params.set("search", searchTerm.trim());
      if (filterClass !== "all") params.set("classification", filterClass);

      const [scansRes, statsRes] = await Promise.all([
        omniFetch(`/api/email/scans?${params.toString()}`),
        omniFetch("/api/email/statistics"),
      ]);
      if (scansRes.ok) {
        const d = await scansRes.json();
        setHistoryScans(d.scans || []);
      }
      if (statsRes.ok) {
        setStats(await statsRes.json());
      }
    } catch {
      // ignore transient network errors
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    Promise.resolve().then(() => loadHistoryAndStats());
  }, [filterClass]);

  usePageCopilotContext({
    page: "Email Intelligence",
    route: "/email-intelligence",
    purpose: "Email forensics, SPF/DKIM/DMARC inspection, URL & attachment analysis, and phishing/BEC detection",
    availableActions: ["Analyze raw headers", "Analyze complete email", "Upload .eml/.txt", "Export PDF report"],
    currentInput: investigationName || (rawContent ? rawContent.slice(0, 120) : null),
    currentResult: activeReport,
    errors: errorMsg ? [errorMsg] : [],
  });

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setErrorMsg("");
    setAnalyzing(true);
    try {
      let res;
      if (inputMode === "upload") {
        if (!selectedFile) {
          setErrorMsg("Please select a .eml or .txt file to analyze.");
          setAnalyzing(false);
          return;
        }
        const fd = new FormData();
        fd.append("file", selectedFile);
        if (investigationName.trim()) fd.append("investigation_name", investigationName.trim());
        const token = getAuthToken();
        res = await fetch(`${API_BASE}/api/email/upload`, {
          method: "POST",
          headers: token ? { Authorization: `Bearer ${token}` } : {},
          body: fd,
        });
      } else {
        if (!rawContent.trim()) {
          setErrorMsg("Please paste email headers or complete email content.");
          setAnalyzing(false);
          return;
        }
        res = await omniFetch("/api/email/analyze", {
          method: "POST",
          body: JSON.stringify({
            raw_content: rawContent,
            input_mode: inputMode,
            investigation_name: investigationName.trim() || null,
          }),
        });
      }

      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data?.detail || "Email analysis failed.");
      } else {
        setActiveReport(data);
        setActiveTab("overview");
        setCopilotMsgs([]);
        await loadHistoryAndStats();
      }
    } catch (err) {
      setErrorMsg(err?.message || "Network error during email analysis.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSelectScan = async (scanUid) => {
    setErrorMsg("");
    try {
      const res = await omniFetch(`/api/email/scans/${encodeURIComponent(scanUid)}`);
      if (res.ok) {
        const data = await res.json();
        setActiveReport(data);
        setActiveTab("overview");
        setCopilotMsgs([]);
      }
    } catch {
      setErrorMsg("Failed to load scan report.");
    }
  };

  const handleDeleteScan = async (scanUid, e) => {
    e.stopPropagation();
    try {
      const res = await omniFetch(`/api/email/scans/${encodeURIComponent(scanUid)}`, { method: "DELETE" });
      if (res.ok) {
        if (activeReport?.scan_uid === scanUid) setActiveReport(null);
        await loadHistoryAndStats();
      }
    } catch {
      // ignore
    }
  };

  const handleDownloadPdf = async () => {
    if (!activeReport?.scan_uid) return;
    try {
      const token = getAuthToken();
      const res = await fetch(`${API_BASE}/api/email/reports/${encodeURIComponent(activeReport.scan_uid)}/pdf`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) return;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `OMNI_GUARD_Email_Report_${activeReport.scan_uid}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      setErrorMsg("PDF download failed.");
    }
  };

  const handleDownloadJson = () => {
    if (!activeReport) return;
    const blob = new Blob([JSON.stringify(activeReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `OMNI_GUARD_Email_Report_${activeReport.scan_uid}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleAskCopilot = async (promptText, actionLabel = null) => {
    const q = (promptText || copilotInput).trim();
    if (!q || copilotBusy) return;
    setCopilotBusy(true);
    if (!promptText) setCopilotInput("");

    const nextHistory = [...copilotMsgs, { sender: "user", text: q }];
    setCopilotMsgs(nextHistory);

    try {
      const res = await omniFetch("/api/email/copilot/chat", {
        method: "POST",
        body: JSON.stringify({
          scan_id: activeReport?.scan_uid || null,
          message: q,
          action: actionLabel,
          history: nextHistory.slice(-8),
        }),
      });
      const data = await res.json();
      setCopilotMsgs((prev) => [
        ...prev,
        { sender: "ai", text: data.reply || "Unable to generate Copilot response.", mode: data.mode || "Local" },
      ]);
    } catch {
      setCopilotMsgs((prev) => [
        ...prev,
        { sender: "ai", text: "Copilot request failed due to a network error.", mode: "Error" },
      ]);
    } finally {
      setCopilotBusy(false);
    }
  };

  const riskColor = RISK_COLORS[activeReport?.risk_classification] || "#94a3b8";

  return (
    <div className="email-page">
      <div className="email-container">
          {/* Header */}
          <div className="email-header">
            <div className="email-header-title">
              <h1>
                <Mail size={20} color="#3b82f6" />
                Email Intelligence &amp; Phishing Forensics
              </h1>
              <p>
                RFC 5322 header forensics, SPF/DKIM/DMARC inspection, URL &amp; attachment analysis, BEC detection, and OMNI Copilot triage.
              </p>
            </div>
            {stats && (
              <div className="email-stats-row">
                <span className="email-stat-pill">
                  Analyzed: <strong>{stats.total_analyzed}</strong>
                </span>
                <span className="email-stat-pill safe">
                  Safe: <strong>{stats.safe_emails}</strong>
                </span>
                <span className="email-stat-pill warn">
                  Suspicious: <strong>{stats.suspicious_emails}</strong>
                </span>
                <span className="email-stat-pill danger">
                  High/Critical: <strong>{(stats.dangerous_emails || 0) + (stats.critical_threats || 0)}</strong>
                </span>
              </div>
            )}
          </div>

          {/* Section 1: Input Panel */}
          <form onSubmit={handleAnalyze} className="email-card">
            <div className="email-mode-bar">
              <div className="email-mode-tabs">
                {[
                  { id: "raw_email", label: "Complete Email Content", icon: Mail },
                  { id: "headers", label: "Raw Email Headers", icon: FileCode },
                  { id: "upload", label: "Upload .eml / .txt", icon: Upload },
                ].map((m) => {
                  const Icon = m.icon;
                  const active = inputMode === m.id;
                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setInputMode(m.id)}
                      className={active ? "email-btn-primary" : "email-btn-secondary"}
                    >
                      <Icon size={14} /> {m.label}
                    </button>
                  );
                })}
              </div>
              <input
                type="text"
                className="email-input email-label-input"
                placeholder="Optional Investigation Label (e.g., Finance Invoice Check)"
                value={investigationName}
                onChange={(e) => setInvestigationName(e.target.value)}
              />
            </div>

            {inputMode === "upload" ? (
              <div className="email-upload-zone">
                <input
                  type="file"
                  accept=".eml,.txt,.header,.headers"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  style={{ fontSize: "12.5px" }}
                />
                <p>
                  Accepts <code>.eml</code> or <code>.txt</code> files up to 10 MB. Attachments inside emails are inspected statically and never executed.
                </p>
              </div>
            ) : (
              <textarea
                rows={5}
                className="email-textarea"
                value={rawContent}
                onChange={(e) => setRawContent(e.target.value)}
                placeholder={
                  inputMode === "headers"
                    ? "Paste raw RFC 5322 email headers (Received, Authentication-Results, From, Reply-To, Return-Path, Subject, Message-ID)..."
                    : "Paste complete raw email source (headers + blank line + body, or MIME content)..."
                }
              />
            )}

            {errorMsg && (
              <div className="email-error-inline" role="alert">
                <AlertTriangle size={15} /> {errorMsg}
              </div>
            )}

            <div className="email-form-actions">
              <button
                type="button"
                className="email-btn-secondary"
                onClick={() => {
                  setRawContent("");
                  setSelectedFile(null);
                  setInvestigationName("");
                  setErrorMsg("");
                }}
              >
                Clear
              </button>
              <button type="submit" disabled={analyzing} className="email-btn-primary">
                {analyzing ? "Analyzing Email..." : "Run Email Security Analysis"}
              </button>
            </div>
          </form>

          {/* Main Grid: Report + Copilot | Scan History */}
          <div className="email-main-grid">
            {/* Left: Detailed Report & Copilot */}
            <div className="email-left-col">
              {activeReport ? (
                <div className="email-card">
                  {/* Report Top Bar */}
                  <div className="email-report-topbar">
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                        <span
                          style={{
                            background: `${riskColor}22`,
                            color: riskColor,
                            border: `1px solid ${riskColor}`,
                            padding: "2px 9px",
                            borderRadius: "999px",
                            fontSize: "11.5px",
                            fontWeight: 700,
                          }}
                        >
                          {activeReport.risk_classification} ({activeReport.risk_score}/100)
                        </span>
                        <span className="email-report-meta">
                          Scan ID: <code>{activeReport.scan_uid}</code> • Confidence: <strong>{activeReport.confidence_level}</strong>
                        </span>
                      </div>
                      <h2 className="email-report-title">{activeReport.subject || "No Subject"}</h2>
                      <div className="email-report-meta">
                        From: <strong>{activeReport.sender || "Unknown"}</strong> ({activeReport.sender_domain || "N/A"}) → To:{" "}
                        <strong>{activeReport.recipient || "Unknown"}</strong>
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                      <button type="button" className="email-btn-secondary email-btn-sm" onClick={() => window.print()}>
                        <Printer size={13} /> Print
                      </button>
                      <button type="button" className="email-btn-secondary email-btn-sm" onClick={handleDownloadPdf}>
                        <FileText size={13} /> PDF
                      </button>
                      <button type="button" className="email-btn-secondary email-btn-sm" onClick={handleDownloadJson}>
                        <Download size={13} /> JSON
                      </button>
                    </div>
                  </div>

                  {/* Auth Badges */}
                  <div className="email-auth-grid">
                    {[
                      { label: "SPF", val: activeReport.spf_status },
                      { label: "DKIM", val: activeReport.dkim_status },
                      { label: "DMARC", val: activeReport.dmarc_status },
                      { label: "Alignment", val: activeReport.domain_alignment },
                    ].map((item) => (
                      <div key={item.label} className="email-auth-box">
                        <div className="email-auth-label">{item.label}</div>
                        <div className="email-auth-value" style={{ color: AUTH_COLORS[item.val] || "var(--text-primary)" }}>
                          {item.val}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Section Tabs */}
                  <div className="email-subtabs">
                    {[
                      { id: "overview", label: `Findings (${activeReport.findings?.length || 0})` },
                      { id: "headers", label: `Headers & Routing (${activeReport.hops_count || 0} hops)` },
                      { id: "urls", label: `URLs (${activeReport.urls?.length || 0})` },
                      { id: "attachments", label: `Attachments (${activeReport.attachments?.length || 0})` },
                      { id: "timeline", label: "Timeline & Actions" },
                    ].map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setActiveTab(t.id)}
                        className={
                          activeTab === t.id
                            ? "email-btn-primary email-btn-sm"
                            : "email-btn-secondary email-btn-sm"
                        }
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>

                  {/* Tab Contents */}
                  {activeTab === "overview" && (
                    <div style={{ display: "grid", gap: "8px" }}>
                      <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-secondary)" }}>{activeReport.summary}</p>
                      {(activeReport.findings || []).length === 0 ? (
                        <div className="email-finding-item" style={{ color: "#10b981", flexDirection: "row", alignItems: "center", gap: "8px" }}>
                          <CheckCircle2 size={15} /> No security anomalies detected in the supplied email data.
                        </div>
                      ) : (
                        activeReport.findings.map((f, idx) => (
                          <div key={idx} className="email-finding-item">
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
                              <strong style={{ fontSize: "12.5px" }}>{f.title}</strong>
                              <span style={{ fontSize: "11px", fontWeight: 700, color: f.severity === "CRITICAL" ? "#ef4444" : f.severity === "HIGH" ? "#f97316" : "#f59e0b" }}>
                                {f.severity} • {f.confidence}
                              </span>
                            </div>
                            <div style={{ color: "var(--text-secondary)" }}><strong>Evidence:</strong> {f.evidence}</div>
                            {f.explanation && <div>{f.explanation}</div>}
                            {f.recommendation && <div style={{ color: "#38bdf8" }}><strong>Action:</strong> {f.recommendation}</div>}
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {activeTab === "headers" && (
                    <div style={{ display: "grid", gap: "10px", fontSize: "12px" }}>
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "8px" }}>
                        <div><strong>Reply-To:</strong> {activeReport.reply_to?.address || "None"}</div>
                        <div><strong>Return-Path:</strong> {activeReport.return_path?.address || "None"}</div>
                        <div><strong>CC:</strong> {activeReport.cc || "None"}</div>
                        <div><strong>BCC:</strong> {activeReport.bcc || "None"}</div>
                        <div><strong>Message-ID:</strong> <code>{activeReport.message_id || "Missing"}</code></div>
                        <div><strong>Date:</strong> {activeReport.date_header || "Missing"}</div>
                      </div>
                      <div>
                        <strong>Received Routing Sequence ({activeReport.routing_hops?.length || 0} hops):</strong>
                        {(activeReport.routing_hops || []).map((h, i) => (
                          <div key={i} className="email-finding-item" style={{ marginTop: "6px" }}>
                            <span>
                              <strong>Hop {h.hop_index}:</strong> from <code>{h.from}</code> → by <code>{h.by}</code> | IP: <code>{h.ip || "N/A"}</code> | {h.timestamp_raw}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {activeTab === "urls" && (
                    <div style={{ display: "grid", gap: "8px" }}>
                      {(activeReport.urls || []).length === 0 ? (
                        <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>No URLs found in email body.</div>
                      ) : (
                        activeReport.urls.map((u, idx) => (
                          <div key={idx} className="email-finding-item">
                            <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                              <strong style={{ wordBreak: "break-all" }}><Link2 size={13} style={{ marginRight: "4px" }} />{u.url}</strong>
                              <span style={{ fontWeight: 700, color: u.risk_level === "CRITICAL" || u.risk_level === "HIGH" ? "#ef4444" : "#10b981" }}>{u.risk_level}</span>
                            </div>
                            {u.display_text && <div style={{ color: "var(--text-secondary)" }}>Link text: &quot;{u.display_text}&quot;</div>}
                            <div style={{ color: "var(--text-secondary)" }}>{u.findings_summary}</div>
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {activeTab === "attachments" && (
                    <div style={{ display: "grid", gap: "8px" }}>
                      {(activeReport.attachments || []).length === 0 ? (
                        <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>No attachments present in this email.</div>
                      ) : (
                        activeReport.attachments.map((a, idx) => (
                          <div key={idx} className="email-finding-item">
                            <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                              <strong><Paperclip size={13} style={{ marginRight: "4px" }} />{a.filename}</strong>
                              <span style={{ fontWeight: 700, color: a.risk_level === "CRITICAL" || a.risk_level === "HIGH" ? "#ef4444" : "#10b981" }}>{a.risk_level}</span>
                            </div>
                            <div>Type: {a.mime_type} | Size: {a.file_size} bytes</div>
                            <div style={{ wordBreak: "break-all", color: "var(--text-secondary)" }}>SHA-256: <code>{a.sha256}</code></div>
                            <div style={{ color: "var(--text-secondary)" }}>{a.findings_summary}</div>
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {activeTab === "timeline" && (
                    <div style={{ display: "grid", gap: "10px", fontSize: "12px" }}>
                      <div>
                        <strong>Recommended Actions:</strong>
                        <ul style={{ margin: "6px 0 0 18px" }}>
                          {(activeReport.recommendations || []).map((r, i) => <li key={i}>{r}</li>)}
                        </ul>
                      </div>
                      <div>
                        <strong>Investigation Timeline:</strong>
                        {(activeReport.timeline || []).map((t, i) => (
                          <div key={i} style={{ marginTop: "4px", color: "var(--text-secondary)" }}>
                            • <strong>{t.step}</strong> ({new Date(t.timestamp).toLocaleTimeString()}): {t.detail}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="email-card email-empty-state">
                  <ShieldCheck size={28} style={{ margin: "0 auto", opacity: 0.7 }} />
                  <h3>No Email Report Selected</h3>
                  <p>Paste an email, upload a .eml/.txt file, or select a saved scan from history to inspect its full forensic report.</p>
                </div>
              )}

              {/* OMNI Copilot Integration Panel */}
              <div className="email-card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: 700, fontSize: "13.5px" }}>
                    <MessageSquareCode size={16} color="#3b82f6" /> OMNI Copilot — Email Investigation Assistant
                  </div>
                  <button type="button" className="email-btn-secondary email-btn-sm" onClick={openCopilot}>
                    Open Global Copilot Drawer
                  </button>
                </div>

                <div className="email-copilot-actions">
                  {COPILOT_ACTIONS.map((act) => (
                    <button
                      key={act.label}
                      type="button"
                      disabled={copilotBusy}
                      onClick={() => handleAskCopilot(act.prompt, act.label)}
                      className="email-btn-secondary email-btn-sm"
                    >
                      {act.label}
                    </button>
                  ))}
                </div>

                {copilotMsgs.length > 0 && (
                  <div className="email-copilot-thread">
                    {copilotMsgs.map((m, i) => (
                      <div key={i} style={{ fontSize: "12px", whiteSpace: "pre-wrap", color: m.sender === "user" ? "#60a5fa" : "var(--text-primary)" }}>
                        <strong>{m.sender === "user" ? "You" : `OMNI Copilot (${m.mode || "AI"})`}:</strong> {m.text}
                      </div>
                    ))}
                  </div>
                )}

                <div className="email-copilot-input-row">
                  <input
                    type="text"
                    className="email-input"
                    value={copilotInput}
                    onChange={(e) => setCopilotInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && handleAskCopilot()}
                    placeholder={activeReport ? `Ask OMNI Copilot about ${activeReport.scan_uid}...` : "Ask OMNI Copilot about email forensics or select a scan..."}
                  />
                  <button type="button" disabled={copilotBusy} onClick={() => handleAskCopilot()} className="email-btn-primary">
                    {copilotBusy ? "Thinking..." : "Ask Copilot"}
                  </button>
                </div>
              </div>
            </div>

            {/* Right: Scan History */}
            <div className="email-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong style={{ fontSize: "13.5px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <History size={15} /> Email Scan History
                </strong>
                <button type="button" className="email-btn-secondary email-btn-sm" onClick={loadHistoryAndStats} aria-label="Refresh email scan history">
                  <RefreshCw size={12} />
                </button>
              </div>

              <div style={{ display: "flex", gap: "6px" }}>
                <input
                  type="text"
                  className="email-input"
                  style={{ flex: 1, minWidth: 0 }}
                  placeholder="Search subject, sender..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && loadHistoryAndStats()}
                />
                <button type="button" className="email-btn-secondary email-btn-sm" onClick={loadHistoryAndStats} aria-label="Search email scans">
                  <Search size={13} />
                </button>
              </div>

              <select
                className="email-select"
                value={filterClass}
                onChange={(e) => setFilterClass(e.target.value)}
                aria-label="Filter email scans by risk level"
              >
                <option value="all">All Risk Levels</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Safe">Safe</option>
              </select>

              <div className="email-history-list">
                {historyLoading ? (
                  <div className="email-history-sub">Loading scans...</div>
                ) : historyScans.length === 0 ? (
                  <div className="email-history-sub">No email scans recorded yet.</div>
                ) : (
                  historyScans.map((s) => (
                    <div
                      key={s.scan_uid}
                      onClick={() => handleSelectScan(s.scan_uid)}
                      className={`email-history-item ${activeReport?.scan_uid === s.scan_uid ? "active" : ""}`}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" }}>
                        <span style={{ fontSize: "11px", fontWeight: 700, color: RISK_COLORS[s.risk_classification] || "#94a3b8" }}>
                          {s.risk_classification} ({s.risk_score}/100)
                        </span>
                        <button
                          type="button"
                          onClick={(e) => handleDeleteScan(s.scan_uid, e)}
                          title="Delete scan"
                          style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer", padding: "2px" }}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                      <div className="email-history-subject">{s.subject}</div>
                      <div className="email-history-sub">{s.sender || "Unknown sender"}</div>
                      <div className="email-history-sub" style={{ fontSize: "10.5px" }}>{new Date(s.created_at).toLocaleString()}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
        </div>
      </div>
    </div>
  );
}
