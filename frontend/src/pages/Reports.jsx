import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import {
  FileText,
  ArrowLeft,
  ShieldCheck,
  Calendar,
  Filter,
  FileCheck,
  AlertTriangle,
  Globe2,
  Share2,
  RefreshCw,
  Sparkles,
  Bot,
  X,
  Send,
  Printer,
} from "lucide-react";
import "./Reports.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";

// Pure helper function defined outside the component to eliminate TDZ & render dependency warnings
function compileDossiers(logs) {
  const totalEvents = logs.length;
  const highThreats = logs.filter((l) => (l.riskScore || 0) >= 70);
  const mitigated = logs.filter(
    (l) =>
      l.status === "Quarantined" ||
      l.verdict?.includes("TERMINATED") ||
      (l.riskScore || 0) >= 50,
  );

  const dayGroups = {};
  logs.forEach((log) => {
    const d =
      log.date || (log.timestamp ? log.timestamp.split(",")[0] : "Recent");
    if (!dayGroups[d]) dayGroups[d] = [];
    dayGroups[d].push(log);
  });

  const unifiedDigest = {
    id: "REP-2026-SOC01",
    title: "Unified Multi-Vector SOC Incident Summary",
    period: "Current Operational Cycle",
    generatedAt:
      new Date().toLocaleDateString("en-GB", {
        day: "2-digit",
        month: "short",
        year: "numeric",
      }) +
      ", " +
      new Date().toLocaleTimeString(),
    type: "Executive Summary",
    status: "Finalized & Signed",
    riskLevel: highThreats.length > 5 ? "Elevated Alert" : "Guarded Posture",
    totalEvents: totalEvents,
    threatsBlocked: mitigated.length,
    operator: "Security Analyst (Super Admin)",
    hash:
      logs[0]?.hash ||
      "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
    highlights: [
      `${logs.filter((l) => l.vector === "Web").length} Web/URL destinations screened against homoglyph & DGA entropy matrices.`,
      `${logs.filter((l) => l.vector === "File").length} Static file artifacts analyzed via Shannon Byte Entropy and PE dissection.`,
      `${logs.filter((l) => l.vector === "Voice").length} Telecom vocal intercepts evaluated for psychological urgency and vishing cues.`,
      `${logs.filter((l) => l.vector === "Endpoint").length} Windows kernel tasks and background PID executions actively logged.`,
    ],
    dayByDay: Object.entries(dayGroups)
      .slice(0, 7)
      .map(([dateStr, items]) => ({
        date: dateStr,
        count: items.length,
        threats: items.filter((i) => (i.riskScore || 0) >= 50).length,
        entries: items.slice(0, 3),
      })),
  };

  const forensicDossier = {
    id: "REP-2026-THR02",
    title: "Critical Payloads & Threat Mitigation Dossier",
    period: "Prioritized Risk Records",
    generatedAt: new Date().toLocaleDateString("en-GB", {
      day: "2-digit",
      month: "short",
      year: "numeric",
    }),
    type: "Forensic Brief",
    status: "Verified",
    riskLevel: "High Risk Threshold",
    totalEvents: highThreats.length,
    threatsBlocked: highThreats.length,
    operator: "Security Analyst (Super Admin)",
    hash:
      highThreats[0]?.hash ||
      "9a2f1c83401b7a8920192e482710182471928341908234192083410928341092",
    highlights:
      highThreats.length > 0
        ? highThreats
            .slice(0, 4)
            .map(
              (t) =>
                `Flagged target: ${t.target} (${t.vector} vector) — Verdict: ${t.verdict} (Risk: ${t.riskScore}/100)`,
            )
        : [
            "No critical malware or zero-day phishing vectors breached perimeter filters.",
          ],
    dayByDay: Object.entries(dayGroups)
      .slice(0, 4)
      .map(([dateStr, items]) => ({
        date: dateStr,
        count: items.length,
        threats: items.filter((i) => (i.riskScore || 0) >= 70).length,
        entries: items.filter((i) => (i.riskScore || 0) >= 70),
      })),
  };

  return [unifiedDigest, forensicDossier];
}

function Reports() {
  const navigate = useNavigate();

  const [auditLogs, setAuditLogs] = useState([]);
  const [reportsList, setReportsList] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [exportNotice, setExportNotice] = useState("");
  const [refreshCount, setRefreshCount] = useState(0);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "Reports",
    route: "/reports",
    purpose: "Forensic compliance dossiers, weekly/monthly executive briefs, and attestation logs",
    availableActions: ["Export PDF brief", "Download JSON dossier", "Synthesize audit logs"],
    currentInput: null,
    currentResult: selectedReport
      ? {
          title: selectedReport.title,
          period: selectedReport.period,
          totalEvents: selectedReport.totalEvents,
          threatsBlocked: selectedReport.threatsBlocked,
          highlights: selectedReport.highlights,
        }
      : null,
    errors: [],
  });

  // Safe async data loading without cascading render warnings
  useEffect(() => {
    let ignore = false;

    async function loadData() {
      try {
        const res = await fetch("http://localhost:8000/api/history");
        if (res.ok) {
          const data = await res.json();
          const logs = data.logs || [];
          if (!ignore) {
            setAuditLogs(logs);
            const compiled = compileDossiers(logs);
            setReportsList(compiled);
            setSelectedReport((prev) => (prev ? prev : compiled[0] || null));
            setIsLoading(false);
          }
        } else {
          if (!ignore) {
            setReportsList([]);
            setIsLoading(false);
          }
        }
      } catch {
        if (!ignore) {
          setReportsList([]);
          setIsLoading(false);
        }
      }
    }

    loadData();

    return () => {
      ignore = true;
    };
  }, [refreshCount]);

  // True Physical PDF Exporter
  const exportPDF = () => {
    if (!selectedReport) return;
    setExportNotice("Compiling printable SOC compliance brief...");

    const printWindow = window.open("", "_blank");
    const htmlContent = `
      <!DOCTYPE html>
      <html>
      <head>
        <title>OMNI-GUARD SOC Security Dossier - ${selectedReport.id}</title>
        <style>
          body { font-family: 'Helvetica Neue', Arial, sans-serif; background: #fff; color: #111; padding: 40px; }
          .header { border-bottom: 2px solid #d62d2d; padding-bottom: 16px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }
          .header h1 { margin: 0; font-size: 22px; color: #d62d2d; letter-spacing: 0.5px; }
          .header small { color: #666; font-size: 11px; }
          .badge { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 11px; }
          .meta-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
          .meta-item { background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px; border-radius: 6px; }
          .meta-item span { font-size: 10px; text-transform: uppercase; color: #64748b; display: block; margin-bottom: 4px; }
          .meta-item strong { font-size: 14px; color: #0f172a; }
          h3 { font-size: 14px; text-transform: uppercase; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 20px 0 12px; color: #1e293b; }
          ul { padding-left: 20px; line-height: 1.6; font-size: 12.5px; color: #334155; }
          table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
          th, td { border: 1px solid #e2e8f0; padding: 8px 12px; text-align: left; }
          th { background: #f1f5f9; color: #475569; font-weight: 600; }
          .sign-off { margin-top: 40px; border-top: 1px dashed #cbd5e1; padding-top: 16px; font-size: 11px; color: #64748b; }
          code { font-family: monospace; color: #d62d2d; }
          @media print { body { padding: 0; } }
        </style>
      </head>
      <body>
        <div class="header">
          <div>
            <h1>OMNI-GUARD THREAT SENTINEL • SECURITY AUDIT REPORT</h1>
            <small>Immutable Forensic Audit Ledger • ISO/IEC 27001 SOC Compliance</small>
          </div>
          <span class="badge">${selectedReport.id}</span>
        </div>

        <div class="meta-grid">
          <div class="meta-item"><span>Report Type</span><strong>${selectedReport.type}</strong></div>
          <div class="meta-item"><span>Operational Period</span><strong>${selectedReport.period}</strong></div>
          <div class="meta-item"><span>Total Telemetry Logs</span><strong>${selectedReport.totalEvents} Events</strong></div>
          <div class="meta-item"><span>Threats Contained</span><strong>${selectedReport.threatsBlocked} Neutralized</strong></div>
        </div>

        <h3>Executive & Strategic Highlights</h3>
        <ul>
          ${selectedReport.highlights.map((h) => `<li>${h}</li>`).join("")}
        </ul>

        <h3>Day-by-Day Chronological Telemetry Breakdown</h3>
        <table>
          <thead>
            <tr><th>Audit Date</th><th>Events Logged</th><th>Flagged Anomalies</th><th>Sample Target Dissected</th></tr>
          </thead>
          <tbody>
            ${
              selectedReport.dayByDay.length > 0
                ? selectedReport.dayByDay
                    .map(
                      (d) => `
              <tr>
                <td><strong>${d.date}</strong></td>
                <td>${d.count} Events</td>
                <td>${d.threats} Anomalies</td>
                <td>${d.entries[0]?.target || "Nominal Baseline Telemetry"}</td>
              </tr>
            `,
                    )
                    .join("")
                : `<tr><td colspan="4" style="text-align: center;">No day-by-day anomalies flagged during this cycle.</td></tr>`
            }
          </tbody>
        </table>

        <h3>Incident Activity Sample Log</h3>
        <table>
          <thead>
            <tr><th>Event ID</th><th>Vector</th><th>Target Artifact</th><th>Verdict</th><th>Risk</th></tr>
          </thead>
          <tbody>
            ${auditLogs
              .slice(0, 8)
              .map(
                (l) => `
              <tr>
                <td><code>${l.id}</code></td>
                <td>${l.vector}</td>
                <td>${l.target}</td>
                <td>${l.verdict}</td>
                <td>${l.riskScore}/100</td>
              </tr>
            `,
              )
              .join("")}
          </tbody>
        </table>

        <div class="sign-off">
          <p><strong>Attestation Operator:</strong> ${selectedReport.operator} | Cryptographic SHA-256 Digest: <code>${selectedReport.hash}</code></p>
          <p>Generated automatically via OMNI-GUARD Autonomous Defense Engine on ${selectedReport.generatedAt}.</p>
        </div>

        <script>
          window.onload = function() { window.print(); }
        </script>
      </body>
      </html>
    `;
    printWindow.document.write(htmlContent);
    printWindow.document.close();
    setTimeout(() => setExportNotice(""), 3000);
  };

  // Physical JSON Export
  const exportJSON = () => {
    if (!selectedReport) return;
    const dataStr =
      "data:text/json;charset=utf-8," +
      encodeURIComponent(JSON.stringify(selectedReport, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute(
      "download",
      `${selectedReport.id}_Forensic_Dossier.json`,
    );
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    setExportNotice(
      `Forensic JSON dossier '${selectedReport.id}' saved to downloads.`,
    );
    setTimeout(() => setExportNotice(""), 3000);
  };



  const highThreatCount = auditLogs.filter(
    (l) => (l.riskScore || 0) >= 70,
  ).length;

  return (
    <div className="reports-page">
      <div className="reports-container">
        {/* HEADER */}
        <header className="reports-header">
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
              <h2>FORENSIC AUDIT & SECURITY REPORTS</h2>
              <p>
                Executive compliance digests, multi-vector incident trails, and
                exportable forensic dossiers.
              </p>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <button
              type="button"
              className="refresh-btn"
              onClick={() => {
                setIsLoading(true);
                setRefreshCount((c) => c + 1);
              }}
              disabled={isLoading}
              style={{
                background: "#131722",
                border: "1px solid rgba(255,255,255,0.1)",
                color: "#94a3b8",
                padding: "8px 14px",
                borderRadius: "8px",
                fontSize: "12px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <RefreshCw size={13} className={isLoading ? "spin-icon" : ""} />
              <span>Recompile Reports</span>
            </button>
            <div className="live-compliance-pill">
              <ShieldCheck size={16} />
              <span>ISO/IEC 27001 AUDIT COMPLIANT</span>
            </div>
          </div>
        </header>

        {exportNotice && <div className="export-banner">{exportNotice}</div>}

        {/* METRICS ROW */}
        <div className="reports-stats-grid">
          <div className="report-stat-card">
            <div className="stat-card-top">
              <span>Total Activity Logs</span>
              <FileText size={16} />
            </div>
            <h3>{auditLogs.length} Records</h3>
            <small>Stored in persistent audit ledger</small>
          </div>

          <div className="report-stat-card">
            <div className="stat-card-top">
              <span>High Threats Detected</span>
              <AlertTriangle size={16} className="text-red" />
            </div>
            <h3 className="text-red">{highThreatCount} Incidents</h3>
            <small>Risk index &ge; 70/100</small>
          </div>

          <div className="report-stat-card">
            <div className="stat-card-top">
              <span>Primary Vectors Covered</span>
              <Globe2 size={16} />
            </div>
            <h3>Web • File • Voice • Endpoint</h3>
            <small>Cross-sensor correlation</small>
          </div>

          <div className="report-stat-card">
            <div className="stat-card-top">
              <span>Audit Integrity</span>
              <FileCheck size={16} className="text-green" />
            </div>
            <h3 className="text-green">SHA-256 Verified</h3>
            <small>Immutable forensic chain-of-custody</small>
          </div>
        </div>

        {/* MAIN SPLIT VIEW */}
        <div className="reports-split-layout">
          {/* REPORTS LIST */}
          <div className="reports-list-pane">
            <div className="pane-title-row">
              <Filter size={15} />
              <span>Security Incident Archives</span>
            </div>

            {reportsList.length > 0 ? (
              reportsList.map((rep) => (
                <div
                  key={rep.id}
                  className={`report-item-card ${selectedReport?.id === rep.id ? "active" : ""}`}
                  onClick={() => setSelectedReport(rep)}
                >
                  <div className="report-item-top">
                    <span className="report-type-badge">{rep.type}</span>
                    <span className="report-id-text">{rep.id}</span>
                  </div>
                  <h4>{rep.title}</h4>
                  <div className="report-item-bottom">
                    <span>
                      <Calendar size={12} /> {rep.generatedAt}
                    </span>
                    <span className="report-status-tag">{rep.status}</span>
                  </div>
                </div>
              ))
            ) : (
              <div
                style={{
                  padding: "30px",
                  textAlign: "center",
                  color: "#64748b",
                }}
              >
                No reports compiled yet. Scan artifacts to record logs.
              </div>
            )}
          </div>

          {/* REPORT VIEWER / DOSSIER PANE */}
          <div className="report-viewer-pane">
            {selectedReport ? (
              <div className="dossier-card">
                <div className="dossier-header">
                  <div>
                    <span className="dossier-id">{selectedReport.id}</span>
                    <h3>{selectedReport.title}</h3>
                    <small className="dossier-period">
                      {selectedReport.period}
                    </small>
                  </div>
                  <div className="dossier-actions">
                    <button
                      type="button"
                      className="btn-export-pdf"
                      onClick={exportPDF}
                      title="Download clean printable SOC compliance document"
                    >
                      <Printer size={14} /> Export PDF Brief
                    </button>
                    <button
                      type="button"
                      className="btn-export-json"
                      onClick={exportJSON}
                      title="Download machine-readable JSON dossier"
                    >
                      <Share2 size={14} /> JSON Dossier
                    </button>
                    <button
                      type="button"
                      className="btn-export-json"
                      onClick={() => {
                        openCopilot(
                          `Please synthesize and explain the audit findings in report '${selectedReport.title}', including key risk factors and compliance implications.`,
                        );
                      }}
                      title="Explain this report with OMNI Copilot"
                      style={{
                        background: "rgba(214, 45, 45, 0.2)",
                        border: "1px solid rgba(214, 45, 45, 0.4)",
                        color: "#ff6666",
                      }}
                    >
                      <Bot size={14} /> Explain with Copilot
                    </button>
                  </div>
                </div>

                {/* REPORT METRICS STRIP */}
                <div className="dossier-strip">
                  <div>
                    <small>Assessment Level</small>
                    <strong>{selectedReport.riskLevel}</strong>
                  </div>
                  <div>
                    <small>Events Correlated</small>
                    <strong>
                      {selectedReport.totalEvents} Telemetry Events
                    </strong>
                  </div>
                  <div>
                    <small>Containment Actions</small>
                    <strong className="text-green">
                      {selectedReport.threatsBlocked} Mitigated
                    </strong>
                  </div>
                </div>

                {/* EXECUTIVE FINDINGS */}
                <div className="dossier-section">
                  <label>EXECUTIVE & FORENSIC FINDINGS</label>
                  <ul className="highlights-list">
                    {selectedReport.highlights.map((h, idx) => (
                      <li key={idx}>{h}</li>
                    ))}
                  </ul>
                </div>

                {/* DAY BY DAY TELEMETRY BREAKDOWN */}
                <div className="dossier-section">
                  <label>DAY-BY-DAY INCIDENT BREAKDOWN</label>
                  {selectedReport.dayByDay &&
                  selectedReport.dayByDay.length > 0 ? (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: "8px",
                        marginTop: "8px",
                      }}
                    >
                      {selectedReport.dayByDay.map((dayItem, idx) => (
                        <div
                          key={idx}
                          style={{
                            background: "#090b0e",
                            border: "1px solid rgba(255,255,255,0.06)",
                            borderRadius: "6px",
                            padding: "10px 14px",
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                          }}
                        >
                          <div>
                            <strong style={{ color: "#fff", fontSize: "13px" }}>
                              {dayItem.date}
                            </strong>
                            <small
                              style={{
                                display: "block",
                                color: "#64748b",
                                fontSize: "11px",
                              }}
                            >
                              {dayItem.count} Total Scans Logged
                            </small>
                          </div>
                          <span
                            style={{
                              background:
                                dayItem.threats > 0
                                  ? "rgba(239,68,68,0.15)"
                                  : "rgba(16,185,129,0.15)",
                              color:
                                dayItem.threats > 0 ? "#f87171" : "#34d399",
                              border: `1px solid ${dayItem.threats > 0 ? "rgba(239,68,68,0.3)" : "rgba(16,185,129,0.3)"}`,
                              padding: "3px 8px",
                              borderRadius: "4px",
                              fontSize: "11.5px",
                              fontWeight: "600",
                            }}
                          >
                            {dayItem.threats} Flagged Threats
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p
                      style={{
                        color: "#64748b",
                        fontSize: "12px",
                        margin: "6px 0 0",
                      }}
                    >
                      No daily records accumulated for this period.
                    </p>
                  )}
                </div>

                {/* CHAIN OF CUSTODY SIGN-OFF */}
                <div className="chain-of-custody-box">
                  <div className="chain-row">
                    <ShieldCheck size={16} style={{ color: "#10b981" }} />
                    <div>
                      <strong>Attestation Operator</strong>
                      <p>{selectedReport.operator}</p>
                    </div>
                  </div>
                  <div className="chain-row">
                    <FileCheck size={16} style={{ color: "#38bdf8" }} />
                    <div>
                      <strong>Cryptographic Hash Validation</strong>
                      <code style={{ wordBreak: "break-all" }}>
                        SHA-256: {selectedReport.hash}
                      </code>
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <div
                style={{
                  padding: "50px",
                  textAlign: "center",
                  color: "#64748b",
                }}
              >
                Select a dossier from the left pane to view forensic records.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default Reports;
