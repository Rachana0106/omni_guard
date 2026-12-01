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
import AuthenticatedLayout from "../components/AuthenticatedLayout";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { API_BASE, getAuthToken, omniFetch } from "../services/api";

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
    <AuthenticatedLayout>
      <div style={{ padding: "24px", display: "grid", gap: "20px", maxWidth: "1440px", margin: "0 auto" }}>
        {/* Header */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <h1 style={{ margin: 0, fontSize: "22px", fontWeight: 700, display: "flex", alignItems: "center", gap: "10px" }}>
              <Mail size={22} color="#3b82f6" />
              Email Intelligence &amp; Phishing Forensics
            </h1>
            <p style={{ margin: "4px 0 0", color: "var(--text-secondary)", fontSize: "13px" }}>
              RFC 5322 header forensics, SPF/DKIM/DMARC inspection, URL &amp; attachment analysis, BEC detection, and OMNI Copilot triage.
            </p>
          </div>
          {stats && (
            <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
              <span style={{ background: "var(--bg-card)", border: "1px solid var(--border)", padding: "6px 12px", borderRadius: "8px", fontSize: "12px" }}>
                Analyzed: <strong>{stats.total_analyzed}</strong>
              </span>
              <span style={{ background: "var(--bg-card)", border: "1px solid var(--border)", padding: "6px 12px", borderRadius: "8px", fontSize: "12px", color: "#10b981" }}>
                Safe: <strong>{stats.safe_emails}</strong>
              </span>
              <span style={{ background: "var(--bg-card)", border: "1px solid var(--border)", padding: "6px 12px", borderRadius: "8px", fontSize: "12px", color: "#f59e0b" }}>
                Suspicious: <strong>{stats.suspicious_emails}</strong>
              </span>
              <span style={{ background: "var(--bg-card)", border: "1px solid var(--border)", padding: "6px 12px", borderRadius: "8px", fontSize: "12px", color: "#ef4444" }}>
                High/Critical: <strong>{(stats.dangerous_emails || 0) + (stats.critical_threats || 0)}</strong>
              </span>
            </div>
          )}
        </div>

        {/* Section 1: Input Panel */}
        <form
          onSubmit={handleAnalyze}
          style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", padding: "18px", display: "grid", gap: "14px" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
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
                    className={active ? "action-btn-primary" : "action-btn-secondary"}
                    style={{ display: "flex", alignItems: "center", gap: "6px", padding: "7px 12px", fontSize: "12.5px" }}
                  >
                    <Icon size={14} /> {m.label}
                  </button>
                );
              })}
            </div>
            <input
              type="text"
              placeholder="Optional Investigation Label (e.g., Finance Invoice Check)"
              value={investigationName}
              onChange={(e) => setInvestigationName(e.target.value)}
              style={{
                background: "var(--bg-input, #0f172a)",
                border: "1px solid var(--border)",
                borderRadius: "8px",
                padding: "7px 12px",
                color: "var(--text-primary)",
                fontSize: "12.5px",
                minWidth: "260px",
              }}
            />
          </div>

          {inputMode === "upload" ? (
            <div style={{ border: "1px dashed var(--border)", borderRadius: "10px", padding: "20px", textAlign: "center" }}>
              <input
                type="file"
                accept=".eml,.txt,.header,.headers"
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                style={{ fontSize: "13px" }}
              />
              <p style={{ margin: "8px 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>
                Accepts <code>.eml</code> or <code>.txt</code> files up to 10 MB. Attachments inside emails are inspected statically and never executed.
              </p>
            </div>
          ) : (
            <textarea
              rows={8}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              placeholder={
                inputMode === "headers"
                  ? "Paste raw RFC 5322 email headers (Received, Authentication-Results, From, Reply-To, Return-Path, Subject, Message-ID)..."
                  : "Paste complete raw email source (headers + blank line + body, or MIME content)..."
              }
              style={{
                width: "100%",
                background: "var(--bg-input, #0f172a)",
                border: "1px solid var(--border)",
                borderRadius: "8px",
                padding: "12px",
                color: "var(--text-primary)",
                fontFamily: "monospace",
                fontSize: "12px",
                resize: "vertical",
              }}
            />
          )}

          {errorMsg && (
            <div style={{ color: "#ef4444", fontSize: "12.5px", display: "flex", alignItems: "center", gap: "6px" }}>
              <AlertTriangle size={15} /> {errorMsg}
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
            <button
              type="button"
              className="action-btn-secondary"
              onClick={() => {
                setRawContent("");
                setSelectedFile(null);
                setInvestigationName("");
                setErrorMsg("");
              }}
              style={{ padding: "8px 14px", fontSize: "13px" }}
            >
              Clear
            </button>
            <button type="submit" disabled={analyzing} className="action-btn-primary" style={{ padding: "8px 18px", fontSize: "13px", fontWeight: 600 }}>
              {analyzing ? "Analyzing Email..." : "Run Email Security Analysis"}
            </button>
          </div>
        </form>

        {/* Main Grid: Report + Copilot | Scan History */}
        <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 2.2fr) minmax(290px, 1fr)", gap: "20px", alignItems: "start" }}>
          {/* Left: Detailed Report & Copilot */}
          <div style={{ display: "grid", gap: "20px" }}>
            {activeReport ? (
              <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", padding: "18px", display: "grid", gap: "16px" }}>
                {/* Report Top Bar */}
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "12px", flexWrap: "wrap", borderBottom: "1px solid var(--border)", paddingBottom: "14px" }}>
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                      <span style={{ background: `${riskColor}22`, color: riskColor, border: `1px solid ${riskColor}`, padding: "3px 10px", borderRadius: "999px", fontSize: "12px", fontWeight: 700 }}>
                        {activeReport.risk_classification} ({activeReport.risk_score}/100)
                      </span>
                      <span style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                        Scan ID: <code>{activeReport.scan_uid}</code> • Confidence: <strong>{activeReport.confidence_level}</strong>
                      </span>
                    </div>
                    <h2 style={{ margin: "8px 0 4px", fontSize: "17px" }}>{activeReport.subject || "No Subject"}</h2>
                    <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                      From: <strong>{activeReport.sender || "Unknown"}</strong> ({activeReport.sender_domain || "N/A"}) → To: <strong>{activeReport.recipient || "Unknown"}</strong>
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                    <button type="button" className="action-btn-secondary" onClick={() => window.print()} style={{ display: "flex", alignItems: "center", gap: "5px", padding: "6px 10px", fontSize: "12px" }}>
                      <Printer size={14} /> Print
                    </button>
                    <button type="button" className="action-btn-secondary" onClick={handleDownloadPdf} style={{ display: "flex", alignItems: "center", gap: "5px", padding: "6px 10px", fontSize: "12px" }}>
                      <FileText size={14} /> PDF
                    </button>
                    <button type="button" className="action-btn-secondary" onClick={handleDownloadJson} style={{ display: "flex", alignItems: "center", gap: "5px", padding: "6px 10px", fontSize: "12px" }}>
                      <Download size={14} /> JSON
                    </button>
                  </div>
                </div>

                {/* Auth Badges */}
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: "10px" }}>
                  {[
                    { label: "SPF", val: activeReport.spf_status },
                    { label: "DKIM", val: activeReport.dkim_status },
                    { label: "DMARC", val: activeReport.dmarc_status },
                    { label: "Alignment", val: activeReport.domain_alignment },
                  ].map((item) => (
                    <div key={item.label} style={{ border: "1px solid var(--border)", borderRadius: "8px", padding: "8px 12px" }}>
                      <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>{item.label}</div>
                      <div style={{ fontSize: "13px", fontWeight: 700, color: AUTH_COLORS[item.val] || "var(--text-primary)" }}>{item.val}</div>
                    </div>
                  ))}
                </div>

                {/* Section Tabs */}
                <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", borderBottom: "1px solid var(--border)", paddingBottom: "8px" }}>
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
                      className={activeTab === t.id ? "action-btn-primary" : "action-btn-secondary"}
                      style={{ padding: "5px 11px", fontSize: "12px" }}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>

                {/* Tab Contents */}
                {activeTab === "overview" && (
                  <div style={{ display: "grid", gap: "10px" }}>
                    <p style={{ margin: 0, fontSize: "13px", color: "var(--text-secondary)" }}>{activeReport.summary}</p>
                    {(activeReport.findings || []).length === 0 ? (
                      <div style={{ padding: "12px", borderRadius: "8px", border: "1px solid var(--border)", color: "#10b981", display: "flex", alignItems: "center", gap: "8px", fontSize: "13px" }}>
                        <CheckCircle2 size={16} /> No security anomalies detected in the supplied email data.
                      </div>
                    ) : (
                      activeReport.findings.map((f, idx) => (
                        <div key={idx} style={{ border: "1px solid var(--border)", borderRadius: "8px", padding: "10px 12px", display: "grid", gap: "4px" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
                            <strong style={{ fontSize: "13px" }}>{f.title}</strong>
                            <span style={{ fontSize: "11px", fontWeight: 700, color: f.severity === "CRITICAL" ? "#ef4444" : f.severity === "HIGH" ? "#f97316" : "#f59e0b" }}>
                              {f.severity} • {f.confidence}
                            </span>
                          </div>
                          <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}><strong>Evidence:</strong> {f.evidence}</div>
                          {f.explanation && <div style={{ fontSize: "12px" }}>{f.explanation}</div>}
                          {f.recommendation && <div style={{ fontSize: "11.5px", color: "#38bdf8" }}><strong>Action:</strong> {f.recommendation}</div>}
                        </div>
                      ))
                    )}
                  </div>
                )}

                {activeTab === "headers" && (
                  <div style={{ display: "grid", gap: "10px", fontSize: "12.5px" }}>
                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "8px" }}>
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
                        <div key={i} style={{ marginTop: "6px", padding: "8px", border: "1px solid var(--border)", borderRadius: "6px", fontSize: "12px" }}>
                          <strong>Hop {h.hop_index}:</strong> from <code>{h.from}</code> → by <code>{h.by}</code> | IP: <code>{h.ip || "N/A"}</code> | {h.timestamp_raw}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {activeTab === "urls" && (
                  <div style={{ display: "grid", gap: "8px" }}>
                    {(activeReport.urls || []).length === 0 ? (
                      <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>No URLs found in email body.</div>
                    ) : (
                      activeReport.urls.map((u, idx) => (
                        <div key={idx} style={{ border: "1px solid var(--border)", borderRadius: "8px", padding: "10px", fontSize: "12px" }}>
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
                      <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>No attachments present in this email.</div>
                    ) : (
                      activeReport.attachments.map((a, idx) => (
                        <div key={idx} style={{ border: "1px solid var(--border)", borderRadius: "8px", padding: "10px", fontSize: "12px" }}>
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
                  <div style={{ display: "grid", gap: "10px", fontSize: "12.5px" }}>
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
              <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", padding: "28px", textAlign: "center", color: "var(--text-secondary)" }}>
                <ShieldCheck size={32} style={{ marginBottom: "8px", opacity: 0.7 }} />
                <div style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)" }}>No Email Report Selected</div>
                <p style={{ margin: "6px 0 0", fontSize: "12.5px" }}>Paste an email, upload a .eml/.txt file, or select a saved scan from history to inspect its full forensic report.</p>
              </div>
            )}

            {/* OMNI Copilot Integration Panel */}
            <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", padding: "18px", display: "grid", gap: "12px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: 700, fontSize: "14px" }}>
                  <MessageSquareCode size={18} color="#3b82f6" /> OMNI Copilot — Email Investigation Assistant
                </div>
                <button type="button" className="action-btn-secondary" onClick={openCopilot} style={{ fontSize: "12px", padding: "5px 10px" }}>
                  Open Global Copilot Drawer
                </button>
              </div>

              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                {COPILOT_ACTIONS.map((act) => (
                  <button
                    key={act.label}
                    type="button"
                    disabled={copilotBusy}
                    onClick={() => handleAskCopilot(act.prompt, act.label)}
                    className="action-btn-secondary"
                    style={{ fontSize: "11.5px", padding: "5px 9px" }}
                  >
                    {act.label}
                  </button>
                ))}
              </div>

              {copilotMsgs.length > 0 && (
                <div style={{ maxHeight: "260px", overflowY: "auto", display: "grid", gap: "8px", border: "1px solid var(--border)", borderRadius: "8px", padding: "10px" }}>
                  {copilotMsgs.map((m, i) => (
                    <div key={i} style={{ fontSize: "12.5px", whiteSpace: "pre-wrap", color: m.sender === "user" ? "#60a5fa" : "var(--text-primary)" }}>
                      <strong>{m.sender === "user" ? "You" : `OMNI Copilot (${m.mode || "AI"})`}:</strong> {m.text}
                    </div>
                  ))}
                </div>
              )}

              <div style={{ display: "flex", gap: "8px" }}>
                <input
                  type="text"
                  value={copilotInput}
                  onChange={(e) => setCopilotInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleAskCopilot()}
                  placeholder={activeReport ? `Ask OMNI Copilot about ${activeReport.scan_uid}...` : "Ask OMNI Copilot about email forensics or select a scan..."}
                  style={{
                    flex: 1,
                    background: "var(--bg-input, #0f172a)",
                    border: "1px solid var(--border)",
                    borderRadius: "8px",
                    padding: "8px 12px",
                    color: "var(--text-primary)",
                    fontSize: "12.5px",
                  }}
                />
                <button type="button" disabled={copilotBusy} onClick={() => handleAskCopilot()} className="action-btn-primary" style={{ padding: "8px 16px", fontSize: "12.5px" }}>
                  {copilotBusy ? "Thinking..." : "Ask Copilot"}
                </button>
              </div>
            </div>
          </div>

          {/* Right: Scan History */}
          <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", padding: "16px", display: "grid", gap: "12px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: "14px", display: "flex", alignItems: "center", gap: "6px" }}>
                <History size={16} /> Email Scan History
              </strong>
              <button type="button" className="action-btn-secondary" onClick={loadHistoryAndStats} style={{ padding: "4px 8px", fontSize: "11.5px" }}>
                <RefreshCw size={12} />
              </button>
            </div>

            <div style={{ display: "flex", gap: "6px" }}>
              <input
                type="text"
                placeholder="Search subject, sender..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && loadHistoryAndStats()}
                style={{
                  flex: 1,
                  background: "var(--bg-input, #0f172a)",
                  border: "1px solid var(--border)",
                  borderRadius: "6px",
                  padding: "6px 8px",
                  color: "var(--text-primary)",
                  fontSize: "12px",
                }}
              />
              <button type="button" className="action-btn-secondary" onClick={loadHistoryAndStats} style={{ padding: "6px 8px" }}>
                <Search size={13} />
              </button>
            </div>

            <select
              value={filterClass}
              onChange={(e) => setFilterClass(e.target.value)}
              style={{
                background: "var(--bg-input, #0f172a)",
                border: "1px solid var(--border)",
                borderRadius: "6px",
                padding: "6px 8px",
                color: "var(--text-primary)",
                fontSize: "12px",
              }}
            >
              <option value="all">All Risk Levels</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Safe">Safe</option>
            </select>

            <div style={{ display: "grid", gap: "8px", maxHeight: "540px", overflowY: "auto" }}>
              {historyLoading ? (
                <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>Loading scans...</div>
              ) : historyScans.length === 0 ? (
                <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>No email scans recorded yet.</div>
              ) : (
                historyScans.map((s) => (
                  <div
                    key={s.scan_uid}
                    onClick={() => handleSelectScan(s.scan_uid)}
                    style={{
                      cursor: "pointer",
                      border: activeReport?.scan_uid === s.scan_uid ? "1px solid #3b82f6" : "1px solid var(--border)",
                      borderRadius: "8px",
                      padding: "10px",
                      display: "grid",
                      gap: "4px",
                    }}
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
                    <div style={{ fontSize: "12.5px", fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.subject}</div>
                    <div style={{ fontSize: "11.5px", color: "var(--text-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {s.sender || "Unknown sender"}
                    </div>
                    <div style={{ fontSize: "10.5px", color: "var(--text-secondary)" }}>{new Date(s.created_at).toLocaleString()}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </AuthenticatedLayout>
  );
}
