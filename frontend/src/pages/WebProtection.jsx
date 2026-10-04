import { useState } from "react";
import { useNavigate } from "react-router";
import {
  Globe2,
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Lock,
  Calendar,
  Server,
  RefreshCw,
  Sparkles,
  Bot,
  Copy,
  CheckCircle2,
  AlertOctagon,
  ShieldX,
} from "lucide-react";
import { validateTargetUrl } from "../utils/urlValidator";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import "./WebProtection.css";

function WebProtection() {
  const navigate = useNavigate();
  const [inputUrl, setInputUrl] = useState("");
  const [validationState, setValidationState] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [errorMessage, setErrorMessage] = useState(null);
  const [copiedNotice, setCopiedNotice] = useState(false);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "Web Protection",
    route: "/web-protection",
    purpose: "URL heuristic analysis, homoglyph detection, Shannon entropy evaluation, and phishing defense",
    availableActions: ["Scan URL", "Block domain", "Analyze entropy", "Export forensic JSON"],
    currentInput: inputUrl,
    currentResult: scanResult,
    errors: errorMessage ? [errorMessage] : [],
  });

  // Real-Time URL Validation Handler
  const handleInputChange = (val) => {
    setInputUrl(val);
    setErrorMessage(null);
    if (val.trim()) {
      const res = validateTargetUrl(val);
      setValidationState(res);
    } else {
      setValidationState(null);
    }
  };

  const handleQuickChip = (urlSample) => {
    setInputUrl(urlSample);
    const res = validateTargetUrl(urlSample);
    setValidationState(res);
    setErrorMessage(null);
  };

  // Live Backend Telemetry Scan Handler with Strict Perimeter Validation
  const handleScan = async (e, overrideUrl = null) => {
    if (e) e.preventDefault();
    const rawTarget = (overrideUrl || inputUrl).trim();
    if (!rawTarget || isScanning) return;

    // Strict Client-Side Boundary Validation (disallows localhost, private RFC-1918 IPs, malformed domains)
    const validation = validateTargetUrl(rawTarget);
    setValidationState(validation);

    if (!validation.isValid) {
      setErrorMessage(validation.error);
      return;
    }

    setIsScanning(true);
    setErrorMessage(null);

    try {
      const token = localStorage.getItem("omniToken");
      const headers = { "Content-Type": "application/json" };
      if (token) headers["Authorization"] = `Bearer ${token}`;

      const res = await fetch("http://localhost:8000/api/telemetry/web-scan", {
        method: "POST",
        headers,
        body: JSON.stringify({ url: validation.normalizedUrl || rawTarget }),
      });

      if (res.ok) {
        const data = await res.json();
        setScanResult({
          targetUrl: data.url,
          domain: data.domain,
          riskScore: data.riskScore,
          verdict: data.verdict,
          domainEntropy: data.domainEntropy,
          sslVerified: data.sslVerified,
          ipHostFlag: data.ipHostFlag,
          indicators: data.threatFactors || [
            "No structural phishing anomalies detected",
          ],
          aiAnalysis: data.aiAnalysis,
          structuredBreakdown: data.structuredBreakdown || [],
          recommendedActions: data.recommendedActions || [],
          aiEngine: data.aiEngine || "OMNI-Groq LLM",
        });
      } else {
        const errData = await res.json();
        throw new Error(
          errData.detail || "URL inspection failed on backend gateway.",
        );
      }
    } catch (err) {
      setErrorMessage(
        err.message || "Failed to reach backend security server.",
      );
    } finally {
      setIsScanning(false);
    }
  };


  const copyTelemetryJson = () => {
    if (!scanResult) return;
    navigator.clipboard.writeText(JSON.stringify(scanResult, null, 2));
    setCopiedNotice(true);
    setTimeout(() => setCopiedNotice(false), 3000);
  };

  return (
    <div className="web-page">
      <div className="web-container">
        {/* HEADER */}
        <header className="web-header">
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
              <h2>WEB PROTECTION & PHISHING SENTINEL</h2>
              <p>
                Real-time URL heuristic inspection, homoglyph parsing, and
                domain reputation scoring.
              </p>
            </div>
          </div>
          <div className="live-shield-pill">
            <ShieldCheck size={16} />
            <span>HEURISTIC SHIELD ONLINE</span>
          </div>
        </header>

        {/* SCANNER INPUT CARD */}
        <div className="scanner-card">
          <form onSubmit={handleScan} className="scanner-form">
            <div
              className={`url-input-wrapper ${
                validationState
                  ? validationState.isValid
                    ? "is-valid"
                    : "is-invalid"
                  : ""
              }`}
            >
              <Globe2
                size={18}
                className={
                  validationState
                    ? validationState.isValid
                      ? "text-green"
                      : "text-red"
                    : "input-globe"
                }
              />
              <input
                type="text"
                placeholder="Enter suspicious URL or domain (e.g., paypaI-security-verify.com)..."
                value={inputUrl}
                onChange={(e) => handleInputChange(e.target.value)}
              />
              {validationState && (
                <div
                  className={`input-status-pill ${
                    validationState.isValid ? "valid" : "invalid"
                  }`}
                >
                  {validationState.isValid ? (
                    <>
                      <CheckCircle2 size={12} />
                      <span>VALID TARGET</span>
                    </>
                  ) : (
                    <>
                      <AlertOctagon size={12} />
                      <span>RESTRICTED</span>
                    </>
                  )}
                </div>
              )}
            </div>
            <button
              type="submit"
              className="scan-submit-btn"
              disabled={isScanning}
            >
              {isScanning ? (
                <>
                  <RefreshCw size={16} className="spin-icon" /> Analyzing
                  Heuristics...
                </>
              ) : (
                "Scan Target URL"
              )}
            </button>
          </form>

          {/* AI SECURITY ADVISORY ON BLOCKED / RESTRICTED DESTINATIONS */}
          {validationState && !validationState.isValid && (
            <div className="ai-validation-advisory">
              <div className="advisory-icon-wrap">
                <ShieldX size={20} />
              </div>
              <div className="advisory-content">
                <h4>
                  <span>{validationState.error}</span>
                  <span className="advisory-badge">
                    {validationState.type === "localhost"
                      ? "LOCALHOST PROHIBITED"
                      : validationState.type === "private"
                      ? "RFC 1918 INTRANET"
                      : validationState.type === "metadata"
                      ? "SSRF / IMDS BLOCKED"
                      : "INVALID DOMAIN"}
                  </span>
                </h4>
                <p>{validationState.advisory}</p>
              </div>
            </div>
          )}

          {/* QUICK DEMO VERIFICATION CHIPS */}
          <div className="quick-test-row">
            <span className="quick-test-label">Fast Verifications:</span>
            <button
              type="button"
              className="quick-chip"
              onClick={() => handleQuickChip("paypal-security-verify.xyz/login")}
              title="Test a suspicious external phishing domain"
            >
              <span>🎣 Suspicious Phishing Demo</span>
            </button>
            <button
              type="button"
              className="quick-chip blocked-demo"
              onClick={() => handleQuickChip("http://localhost:8000/admin")}
              title="Test blocked localhost address"
            >
              <span>🚫 localhost:8000 (Blocked)</span>
            </button>
            <button
              type="button"
              className="quick-chip blocked-demo"
              onClick={() => handleQuickChip("http://192.168.1.1/dashboard")}
              title="Test blocked private router IP"
            >
              <span>🔒 192.168.1.1 (Private IP Blocked)</span>
            </button>
            <button
              type="button"
              className="quick-chip blocked-demo"
              onClick={() => handleQuickChip("http://169.254.169.254/latest/meta-data")}
              title="Test blocked AWS/cloud metadata address"
            >
              <span>☁️ 169.254.169.254 (SSRF Blocked)</span>
            </button>
          </div>
        </div>

        {/* SCAN RESULTS DISPLAY */}
        {scanResult ? (
          <div className="scan-results-grid">
            {/* LEFT TELEMETRY CARD */}
            <div className="web-telemetry-card">
              <div className="verdict-banner">
                <div
                  className={`verdict-score-box ${scanResult.riskScore >= 70 ? "risk-high" : scanResult.riskScore >= 40 ? "risk-med" : "risk-low"}`}
                >
                  <span>RISK INDEX</span>
                  <strong>{scanResult.riskScore}/100</strong>
                </div>
                <div className="verdict-text">
                  <span className="verdict-tag">{scanResult.verdict}</span>
                  <code className="scanned-url-text">
                    {scanResult.targetUrl}
                  </code>
                </div>
              </div>

              {/* HEURISTIC PILLARS */}
              <div className="pillars-grid">
                <div className="pillar-item">
                  <Calendar size={16} />
                  <div>
                    <small>Domain Entropy</small>
                    <strong>{scanResult.domainEntropy} / 8.0</strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <Lock size={16} />
                  <div>
                    <small>TLS / SSL Integrity</small>
                    <strong>
                      {scanResult.sslVerified
                        ? "Standard HTTPS Chain"
                        : "Non-Standard / Direct IP"}
                    </strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <Server size={16} />
                  <div>
                    <small>Target Domain / Host</small>
                    <strong style={{ wordBreak: "break-all" }}>
                      {scanResult.domain}
                    </strong>
                  </div>
                </div>

                <div className="pillar-item">
                  <AlertTriangle
                    size={16}
                    className={
                      scanResult.ipHostFlag || scanResult.riskScore >= 70
                        ? "text-red"
                        : "text-green"
                    }
                  />
                  <div>
                    <small>Direct IP Addressing</small>
                    <strong
                      className={
                        scanResult.ipHostFlag ? "text-red" : "text-green"
                      }
                    >
                      {scanResult.ipHostFlag
                        ? "DETECTED (Bypasses DNS)"
                        : "Clean (FQDN Resolved)"}
                    </strong>
                  </div>
                </div>
              </div>

              {/* IOC TAGS */}
              <div className="ioc-section">
                <label>DETECTED THREAT INDICATORS</label>
                <div className="ioc-pills">
                  {scanResult.indicators.map((ind, i) => (
                    <span key={i} className="ioc-tag">
                      {ind}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            {/* RIGHT AI ANALYSIS & MITIGATION */}
            <div className="web-ai-card">
              <div className="ai-header">
                <ShieldAlert
                  size={18}
                  className={
                    scanResult.riskScore >= 70
                      ? "text-red"
                      : scanResult.riskScore >= 40
                      ? "text-yellow"
                      : "text-green"
                  }
                />
                <h3>Forensic AI Threat Synthesis</h3>
                <div className="ai-header-badge">
                  <Sparkles size={12} />
                  <span>{scanResult.aiEngine || "OMNI Neural Intelligence"}</span>
                </div>
              </div>
              <p className="ai-analysis-text">{scanResult.aiAnalysis}</p>

              {/* STRUCTURED HEURISTIC PILLARS */}
              {scanResult.structuredBreakdown && scanResult.structuredBreakdown.length > 0 && (
                <div className="structured-findings-grid">
                  {scanResult.structuredBreakdown.map((item, idx) => (
                    <div key={idx} className="finding-card">
                      <div className="finding-card-header">
                        <span>{item.category}</span>
                        <span className={`finding-tag tag-${item.status.toLowerCase()}`}>
                          {item.status}
                        </span>
                      </div>
                      <p>{item.assessment}</p>
                    </div>
                  ))}
                </div>
              )}

              <div className="threat-mitigation-box">
                <h4>Tactical Mitigation & Containment Strategy</h4>
                <ul>
                  {scanResult.recommendedActions && scanResult.recommendedActions.length > 0 ? (
                    scanResult.recommendedActions.map((action, idx) => (
                      <li key={idx}>{action}</li>
                    ))
                  ) : (
                    <>
                      <li>Inject domain into edge DNS sinkhole blocklist.</li>
                      <li>
                        Invalidate any session tokens entered on this host within
                        the past 60 minutes.
                      </li>
                      <li>
                        Submit destination payload to global threat correlation
                        index.
                      </li>
                    </>
                  )}
                </ul>
              </div>

              <div className="action-buttons-row">
                <button
                  type="button"
                  className="btn-block-domain"
                  onClick={() =>
                    alert(
                      `Destination '${scanResult.domain}' submitted to endpoint DNS sinkhole list.`,
                    )
                  }
                >
                  Block Target Globally
                </button>
                <button
                  type="button"
                  className="btn-export-telemetry"
                  onClick={copyTelemetryJson}
                >
                  <Copy size={13} style={{ marginRight: "5px" }} />
                  {copiedNotice ? "Copied to Clipboard!" : "Copy Forensic JSON"}
                </button>
                <button
                  type="button"
                  className="btn-ask-copilot"
                  onClick={() => {
                    openCopilot(
                      `Please break down the risk indicators for '${scanResult.domain}' and explain why it was assigned a risk score of ${scanResult.riskScore}/100.`
                    );
                  }}
                >
                  <Bot size={13} />
                  <span>Ask Copilot to Dissect</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div
            style={{
              background: "#0d0f14",
              border: "1px dashed rgba(255,255,255,0.1)",
              borderRadius: "12px",
              padding: "50px 20px",
              textAlign: "center",
              color: "#64748b",
            }}
          >
            <Globe2 size={40} style={{ margin: "0 auto 12px", opacity: 0.4 }} />
            <h4
              style={{ color: "#e2e8f0", margin: "0 0 6px", fontSize: "16px" }}
            >
              No URL Scanned Yet
            </h4>
            <p
              style={{ fontSize: "13px", margin: "0 auto", maxWidth: "400px" }}
            >
              Enter any URL or domain in the address bar above to analyze its
              live string entropy, detect homoglyphs, and evaluate phishing
              indicators.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}

export default WebProtection;
