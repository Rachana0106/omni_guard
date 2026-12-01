import { useState, useEffect } from "react";
import { useNavigate, useParams } from "react-router";
import {
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  FileText,
  Printer,
  Share2,
  Bot,
  CheckCircle,
  XCircle,
  Clock,
  Info,
  RefreshCw,
} from "lucide-react";
import "./Reports.css";
import { omniFetch } from "../services/api";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";

function IndividualScanReport() {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const { openCopilot } = useCopilot();

  const [report, setReport] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState(null);
  const [exportNotice, setExportNotice] = useState("");

  usePageCopilotContext({
    page: "Individual Scan Report",
    route: `/reports/scan/${scanId}`,
    purpose: "Detailed forensic security report for a single scan record",
    availableActions: ["Export PDF report", "Download JSON report", "Explain findings"],
    currentInput: scanId || null,
    currentResult: report
      ? {
          report_id: report.report_id,
          module: report.module_name,
          target: report.executive_summary?.target,
          verdict: report.executive_summary?.verdict,
          risk_score: report.executive_summary?.risk_score,
        }
      : null,
    errors: errorMsg ? [errorMsg] : [],
  });

  useEffect(() => {
    let ignore = false;

    async function loadReport() {
      setIsLoading(true);
      setErrorMsg(null);
      try {
        const res = await omniFetch(`/api/reports/scans/${encodeURIComponent(scanId)}`);
        if (!res.ok) {
          let detail = "Unable to load scan report.";
          try {
            const errData = await res.json();
            detail = errData.detail || detail;
          } catch {
            // keep default
          }
          if (res.status === 401) {
            detail = "Authentication required to view this security report. Please sign in again.";
          } else if (res.status === 403) {
            detail = "You do not have permission to view this scan report.";
          } else if (res.status === 404) {
            detail = `Scan report #${scanId} was not found or is not accessible.`;
          }
          throw new Error(detail);
        }
        const data = await res.json();
        if (!ignore) {
          setReport(data);
          setIsLoading(false);
        }
      } catch (err) {
        if (!ignore) {
          setErrorMsg(err.message || "Failed to load individual scan report.");
          setIsLoading(false);
        }
      }
    }

    if (scanId) {
      loadReport();
    } else {
      Promise.resolve().then(() => {
        if (!ignore) {
          setErrorMsg("Missing scan identifier.");
          setIsLoading(false);
        }
      });
    }

    return () => {
      ignore = true;
    };
  }, [scanId]);

  const handleExportPDF = async () => {
    if (!report) return;
    setExportNotice("Preparing printable PDF report...");
    try {
      const res = await omniFetch(`/api/reports/scans/${encodeURIComponent(scanId)}/export?format=html`);
      if (!res.ok) {
        throw new Error("Export authorization failed or report unavailable.");
      }
      const htmlText = await res.text();
      const moduleSafe = (report.module_type || "Scan").replace(/[^a-zA-Z0-9_-]/g, "");
      const docTitle = `OMNI-GUARD_${moduleSafe}Scan_${scanId}`;
      const titledHtml = htmlText.replace(/<title>.*?<\/title>/i, `<title>${docTitle}</title>`);

      const printWindow = window.open("", "_blank");
      if (printWindow) {
        printWindow.document.open();
        printWindow.document.write(titledHtml);
        printWindow.document.close();
        setExportNotice(`Printable report opened (${docTitle}.pdf).`);
      } else {
        setExportNotice("Popup blocked. Please allow popups to print or save as PDF.");
      }
    } catch (err) {
      setExportNotice(err.message || "Failed to export PDF report.");
    }
    setTimeout(() => setExportNotice(""), 4500);
  };

  const handleExportJSON = async () => {
    if (!report) return;
    setExportNotice("Downloading JSON report...");
    try {
      const res = await omniFetch(`/api/reports/scans/${encodeURIComponent(scanId)}/export?format=json`);
      if (!res.ok) {
        throw new Error("Failed to export JSON report.");
      }
      const data = await res.json();
      const moduleSafe = (report.module_type || "Scan").replace(/[^a-zA-Z0-9_-]/g, "");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `OMNI-GUARD_${moduleSafe}Scan_${scanId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setExportNotice(`Exported OMNI-GUARD_${moduleSafe}Scan_${scanId}.json`);
    } catch (err) {
      setExportNotice(err.message || "Failed to export JSON report.");
    }
    setTimeout(() => setExportNotice(""), 4000);
  };

  const handleBack = () => {
    if (window.history.length > 1) {
      navigate(-1);
    } else {
      navigate("/reports");
    }
  };

  const formatTimestamp = (iso) => {
    if (!iso) return "Unavailable";
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  };

  if (isLoading) {
    return (
      <div className="reports-page">
        <div className="reports-container">
          <div className="reports-loading">
            <RefreshCw size={22} className="spin-icon" style={{ marginRight: "10px" }} />
            <span>Loading Individual Scan Report #{scanId}...</span>
          </div>
        </div>
      </div>
    );
  }

  if (errorMsg || !report) {
    return (
      <div className="reports-page">
        <div className="reports-container">
          <header className="reports-header">
            <div className="header-left">
              <button className="back-btn" onClick={handleBack} type="button">
                <ArrowLeft size={16} />
                <span>Back</span>
              </button>
              <div>
                <h2>INDIVIDUAL SCAN REPORT</h2>
                <p>Scan #{scanId}</p>
              </div>
            </div>
          </header>
          <div className="dossier-view-card" style={{ textAlign: "center", padding: "48px 24px" }}>
            <AlertTriangle size={36} style={{ color: "#f59e0b", marginBottom: "12px" }} />
            <h3 style={{ margin: "0 0 8px", color: "var(--text-primary)" }}>Report Unavailable</h3>
            <p style={{ color: "var(--text-secondary)", margin: "0 0 20px" }}>{errorMsg}</p>
            <button type="button" className="back-btn" onClick={() => navigate("/reports")} style={{ margin: "0 auto" }}>
              Go to Reports Center
            </button>
          </div>
        </div>
      </div>
    );
  }

  const header = report.header || {};
  const exec = report.executive_summary || {};
  const details = report.scan_details || {};
  const meta = details.target_metadata || {};
  const findings = report.findings_and_evidence || {};
  const checks = report.security_checks || [];
  const actions = report.recommended_actions || [];
  const limitations = report.limitations || [];
  const footer = report.footer || {};

  const scanStatus = (exec.scan_status || "completed").toLowerCase();
  const isIncomplete = ["failed", "pending", "incomplete", "error", "in_progress"].includes(scanStatus);
  const riskScore = exec.risk_score ?? 0;

  const posSignals = findings.positive_signals || [];
  const negSignals = findings.negative_signals || [];
  const reasons = findings.reasons || [];
  const evidenceItems = findings.evidence_items || [];
  const threatFactors = findings.threat_factors || [];
  const structuredIndicators = findings.structured_indicators || [];
  const transcriptExcerpt = findings.transcript_excerpt;
  const aiAnalysis = findings.ai_analysis;

  const hasFindingsSection =
    posSignals.length > 0 ||
    negSignals.length > 0 ||
    reasons.length > 0 ||
    evidenceItems.length > 0 ||
    threatFactors.length > 0 ||
    structuredIndicators.length > 0 ||
    Boolean(transcriptExcerpt) ||
    Boolean(aiAnalysis);

  const riskBadgeStyle = isIncomplete
    ? { background: "rgba(148,163,184,0.15)", color: "var(--text-secondary)", border: "1px solid rgba(148,163,184,0.35)" }
    : riskScore >= 70
      ? { background: "rgba(239,68,68,0.15)", color: "#f87171", border: "1px solid rgba(239,68,68,0.35)" }
      : riskScore >= 40
        ? { background: "rgba(245,158,11,0.15)", color: "#fbbf24", border: "1px solid rgba(245,158,11,0.35)" }
        : { background: "rgba(16,185,129,0.15)", color: "#34d399", border: "1px solid rgba(16,185,129,0.35)" };

  return (
    <div className="reports-page">
      <div className="reports-container">
        {/* TOP NAVIGATION & ACTIONS */}
        <header className="reports-header">
          <div className="header-left">
            <button className="back-btn" onClick={handleBack} type="button">
              <ArrowLeft size={16} />
              <span>Back</span>
            </button>
            <div>
              <h2>{header.title || `${report.module_name} Security Report`}</h2>
              <p>
                {header.brand} • Report ID: <code>{report.report_id}</code> • Scan ID: #{report.scan_id}
              </p>
            </div>
          </div>

          <div className="dossier-actions">
            <button type="button" className="btn-export-pdf" onClick={handleExportPDF}>
              <Printer size={14} /> Export PDF
            </button>
            <button type="button" className="btn-export-json" onClick={handleExportJSON}>
              <Share2 size={14} /> Export JSON
            </button>
            <button
              type="button"
              className="btn-export-json"
              onClick={() =>
                openCopilot(
                  `Explain this ${report.module_name} scan report (${report.report_id}) for target "${exec.target}" with verdict "${exec.verdict}" and risk score ${riskScore}/100.`
                )
              }
              style={{
                background: "rgba(214, 45, 45, 0.2)",
                border: "1px solid rgba(214, 45, 45, 0.4)",
                color: "#ff6666",
              }}
            >
              <Bot size={14} /> Explain with Copilot
            </button>
          </div>
        </header>

        {exportNotice && <div className="export-banner">{exportNotice}</div>}

        {isIncomplete && (
          <div
            className="export-banner"
            style={{
              background: "rgba(245, 158, 11, 0.14)",
              borderColor: "#f59e0b",
              color: "#fde68a",
              display: "flex",
              alignItems: "center",
              gap: "10px",
            }}
          >
            <Clock size={16} />
            <span>
              This scan has status <strong>{scanStatus.toUpperCase()}</strong>. Only partial data is shown below; do not treat this target as verified safe.
            </span>
          </div>
        )}

        {/* 1 & 2. REPORT HEADER + EXECUTIVE SUMMARY */}
        <div className="dossier-view-card" style={{ marginBottom: "20px" }}>
          <div className="dossier-header-bar">
            <div>
              <span className="dossier-type-badge">{report.module_name}</span>
              <h2 style={{ wordBreak: "break-all" }}>{exec.target}</h2>
              <small>
                Report Generated: {formatTimestamp(header.generated_at)} • Operator: {header.operator}
              </small>
            </div>
            <div style={{ textAlign: "right" }}>
              <div
                style={{
                  ...riskBadgeStyle,
                  padding: "8px 16px",
                  borderRadius: "8px",
                  display: "inline-block",
                  fontWeight: 800,
                  fontSize: "14px",
                }}
              >
                {isIncomplete ? exec.risk_level : `${riskScore}/100 • ${exec.risk_level}`}
              </div>
            </div>
          </div>

          <div className="dossier-strip">
            <div>
              <small>Final Status</small>
              <strong style={{ textTransform: "uppercase" }}>{exec.scan_status || "completed"}</strong>
            </div>
            <div>
              <small>Verdict</small>
              <strong>{exec.verdict || "UNKNOWN"}</strong>
            </div>
            <div>
              <small>Confidence</small>
              <strong>
                {exec.confidence_score ?? 0}% ({exec.confidence_level || "N/A"})
              </strong>
            </div>
          </div>

          <div className="dossier-section">
            <label>EXECUTIVE SUMMARY</label>
            <p style={{ margin: "6px 0 0", fontSize: "13.5px", lineHeight: "1.6", color: "var(--text-secondary)" }}>
              {exec.narrative}
            </p>
          </div>
        </div>

        {/* 3. SCAN DETAILS & METADATA */}
        <div className="dossier-view-card" style={{ marginBottom: "20px" }}>
          <div className="dossier-section" style={{ marginBottom: 0 }}>
            <label>SCAN DETAILS & TARGET METADATA</label>
            <div className="individual-meta-grid">
              <div className="individual-meta-item">
                <span>Scan ID</span>
                <strong>#{details.scan_id || report.scan_id}</strong>
              </div>
              <div className="individual-meta-item">
                <span>Scan Timestamp</span>
                <strong>{formatTimestamp(details.scanned_at)}</strong>
              </div>
              <div className="individual-meta-item">
                <span>Scanner Engine</span>
                <strong>{details.scanner_version || "omni-sentinel"}</strong>
              </div>
              <div className="individual-meta-item">
                <span>Cryptographic SHA-256</span>
                <code style={{ fontSize: "11px", wordBreak: "break-all" }}>
                  {details.cryptographic_hash || "None Calculated"}
                </code>
              </div>
              {Object.entries(meta).map(([key, val]) => (
                <div className="individual-meta-item" key={key}>
                  <span>{key}</span>
                  <strong style={{ wordBreak: "break-word" }}>{String(val)}</strong>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* 4. FINDINGS AND EVIDENCE */}
        {hasFindingsSection && (
          <div className="dossier-view-card" style={{ marginBottom: "20px" }}>
            <div className="dossier-section" style={{ marginBottom: 0 }}>
              <label>FINDINGS & SUPPORTING EVIDENCE</label>

              {(posSignals.length > 0 || negSignals.length > 0) && (
                <div className="findings-two-col">
                  {negSignals.length > 0 && (
                    <div className="findings-box findings-box-danger">
                      <h4>
                        <ShieldAlert size={14} /> Flagged Indicators
                      </h4>
                      <ul>
                        {negSignals.map((item, idx) => (
                          <li key={idx}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {posSignals.length > 0 && (
                    <div className="findings-box findings-box-safe">
                      <h4>
                        <ShieldCheck size={14} /> Clean / Verified Signals
                      </h4>
                      <ul>
                        {posSignals.map((item, idx) => (
                          <li key={idx}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {threatFactors.length > 0 && negSignals.length === 0 && (
                <ul className="highlights-list" style={{ marginTop: "10px" }}>
                  {threatFactors.map((tf, idx) => (
                    <li key={idx}>{typeof tf === "string" ? tf : JSON.stringify(tf)}</li>
                  ))}
                </ul>
              )}

              {reasons.length > 0 && (
                <div style={{ marginTop: "14px" }}>
                  <small style={{ color: "var(--text-secondary)", fontWeight: 700, fontSize: "11px" }}>ANALYSIS REASONS</small>
                  <ul className="highlights-list" style={{ marginTop: "6px" }}>
                    {reasons.map((r, idx) => (
                      <li key={idx}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              {evidenceItems.length > 0 && (
                <div style={{ marginTop: "14px" }}>
                  <small style={{ color: "var(--text-secondary)", fontWeight: 700, fontSize: "11px" }}>EVIDENCE ARTIFACTS</small>
                  <ul className="highlights-list" style={{ marginTop: "6px" }}>
                    {evidenceItems.map((ev, idx) => (
                      <li key={idx}>{typeof ev === "string" ? ev : JSON.stringify(ev)}</li>
                    ))}
                  </ul>
                </div>
              )}

              {structuredIndicators.length > 0 && (
                <div style={{ marginTop: "14px", overflowX: "auto" }}>
                  <small style={{ color: "var(--text-secondary)", fontWeight: 700, fontSize: "11px" }}>STRUCTURED INDICATORS</small>
                  <table className="individual-checks-table" style={{ marginTop: "6px" }}>
                    <thead>
                      <tr>
                        <th>Category</th>
                        <th>Severity</th>
                        <th>Evidence</th>
                        <th>Explanation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {structuredIndicators.map((ind, idx) => (
                        <tr key={idx}>
                          <td><strong>{ind.category || "Indicator"}</strong></td>
                          <td>{ind.severity || "MEDIUM"}</td>
                          <td>{ind.evidence_text || "—"}</td>
                          <td>{ind.explanation || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {transcriptExcerpt && (
                <div style={{ marginTop: "14px" }}>
                  <small style={{ color: "var(--text-secondary)", fontWeight: 700, fontSize: "11px" }}>TRANSCRIPT EXCERPT</small>
                  <pre className="transcript-excerpt-box">{transcriptExcerpt}</pre>
                </div>
              )}

              {aiAnalysis && (
                <div style={{ marginTop: "14px" }}>
                  <small style={{ color: "var(--text-secondary)", fontWeight: 700, fontSize: "11px" }}>AI FORENSIC EXPLANATION</small>
                  <p style={{ margin: "6px 0 0", fontSize: "13px", lineHeight: "1.6", color: "var(--text-secondary)" }}>
                    {aiAnalysis}
                  </p>
                </div>
              )}
            </div>
          </div>
        )}

        {/* 5. SECURITY CHECK RESULTS */}
        {checks.length > 0 && (
          <div className="dossier-view-card" style={{ marginBottom: "20px" }}>
            <div className="dossier-section" style={{ marginBottom: 0 }}>
              <label>SECURITY CHECK RESULTS</label>
              <div style={{ overflowX: "auto", marginTop: "8px" }}>
                <table className="individual-checks-table">
                  <thead>
                    <tr>
                      <th>Check Name</th>
                      <th>Result</th>
                      <th>Details & Notes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {checks.map((chk, idx) => {
                      const st = (chk.status || "").toUpperCase();
                      const isBad = ["FLAGGED", "ALERT", "FAILED"].includes(st);
                      const isWarn = ["WARNING", "PENDING", "INCOMPLETE", "SKIPPED"].includes(st);
                      return (
                        <tr key={idx}>
                          <td><strong>{chk.name}</strong></td>
                          <td>
                            <span
                              className={`check-status-pill ${
                                isBad ? "pill-danger" : isWarn ? "pill-warn" : "pill-safe"
                              }`}
                            >
                              {isBad ? <XCircle size={12} /> : isWarn ? <AlertTriangle size={12} /> : <CheckCircle size={12} />}
                              {st}
                            </span>
                          </td>
                          <td>{chk.detail}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* 6. RECOMMENDED ACTIONS */}
        {actions.length > 0 && (
          <div className="dossier-view-card" style={{ marginBottom: "20px" }}>
            <div className="dossier-section" style={{ marginBottom: 0 }}>
              <label>RECOMMENDED MITIGATION ACTIONS</label>
              <ul className="highlights-list" style={{ marginTop: "8px" }}>
                {actions.map((act, idx) => (
                  <li key={idx}>{act}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* 7 & 8. LIMITATIONS & FOOTER */}
        <div className="dossier-view-card">
          {limitations.length > 0 && (
            <div className="dossier-section">
              <label>
                <Info size={12} style={{ verticalAlign: "middle", marginRight: "5px" }} />
                LIMITATIONS & DISCLAIMER
              </label>
              <ul className="highlights-list" style={{ marginTop: "8px", color: "var(--text-secondary)" }}>
                {limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="chain-of-custody-box">
            <div className="chain-row">
              <FileText size={16} style={{ color: "#38bdf8" }} />
              <div>
                <strong>Report Identifier & Timestamp</strong>
                <p>
                  {footer.report_id || report.report_id} • Generated {formatTimestamp(footer.generated_timestamp)}
                </p>
              </div>
            </div>
            <div className="chain-row">
              <ShieldCheck size={16} style={{ color: "#10b981" }} />
              <div>
                <strong>Confidentiality Notice</strong>
                <p>{footer.confidentiality}</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default IndividualScanReport;
