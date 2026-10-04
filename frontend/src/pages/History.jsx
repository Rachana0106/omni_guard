import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import {
  ArrowLeft,
  Search,
  RefreshCw,
  Globe2,
  FileSearch,
  Mic2,
  Monitor,
  ShieldCheck,
  ShieldAlert,
  Calendar,
  Clock,
  Copy,
  CheckCircle,
  Sparkles,
  Filter,
} from "lucide-react";
import "./History.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";

function History() {
  const navigate = useNavigate();

  const [logs, setLogs] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [selectedVector, setSelectedVector] = useState("All");
  const [timeFilter, setTimeFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [copiedHash, setCopiedHash] = useState(null);
  const [refreshCount, setRefreshCount] = useState(0);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "History",
    route: "/history",
    purpose: "Immutable chronological audit log of all scans, quarantine operations, and threat mitigations",
    availableActions: ["Filter by vector", "Filter by timeframe", "Search audit trail", "Verify hash"],
    currentInput: searchQuery || null,
    currentResult: {
      totalLogs: logs.length,
      activeVector: selectedVector,
      timeFilter: timeFilter,
    },
    errors: [],
  });

  // Safe async fetch without triggering cascading render warnings
  useEffect(() => {
    let ignore = false;

    async function loadLogs() {
      try {
        const token = localStorage.getItem("omniToken");
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const res = await fetch("http://localhost:8000/api/history", { headers });
        if (res.ok) {
          const data = await res.json();
          if (!ignore) {
            setLogs(data.logs || []);
            setIsLoading(false);
          }
        } else {
          if (!ignore) {
            setLogs([]);
            setIsLoading(false);
          }
        }
      } catch {
        if (!ignore) {
          setLogs([]);
          setIsLoading(false);
        }
      }
    }

    loadLogs();

    return () => {
      ignore = true;
    };
  }, [refreshCount]);

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(text);
    setTimeout(() => setCopiedHash(null), 2500);
  };

  // Filter evaluation logic (Vector, Timeframe, and Search)
  const filteredLogs = logs.filter((log) => {
    const matchesVector =
      selectedVector === "All" ||
      log.vector?.toLowerCase() === selectedVector.toLowerCase();

    let matchesTime = true;
    if (timeFilter !== "all" && log.iso_timestamp) {
      const logDate = new Date(log.iso_timestamp);
      const now = new Date();
      const diffDays = (now - logDate) / (1000 * 60 * 60 * 24);

      if (timeFilter === "today") {
        matchesTime = diffDays <= 1 && logDate.getDate() === now.getDate();
      } else if (timeFilter === "week") {
        matchesTime = diffDays <= 7;
      } else if (timeFilter === "month") {
        matchesTime = diffDays <= 30;
      }
    }

    const q = searchQuery.toLowerCase().trim();
    const matchesSearch =
      !q ||
      log.id?.toLowerCase().includes(q) ||
      log.target?.toLowerCase().includes(q) ||
      log.verdict?.toLowerCase().includes(q) ||
      log.hash?.toLowerCase().includes(q) ||
      log.timestamp?.toLowerCase().includes(q);

    return matchesVector && matchesTime && matchesSearch;
  });

  const getVectorIcon = (vector) => {
    switch (vector?.toLowerCase()) {
      case "web":
        return <Globe2 size={14} style={{ color: "#38bdf8" }} />;
      case "file":
        return <FileSearch size={14} style={{ color: "#f59e0b" }} />;
      case "voice":
        return <Mic2 size={14} style={{ color: "#ec4899" }} />;
      case "endpoint":
        return <Monitor size={14} style={{ color: "#10b981" }} />;
      default:
        return <ShieldCheck size={14} />;
    }
  };



  return (
    <div className="history-page">
      <div className="history-container">
        {/* HEADER */}
        <header className="history-header">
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
              <h2>SECURITY ACTIVITY & SCAN AUDIT TRAIL</h2>
              <p>
                Unified immutable historical log across Web, Static File, Voice,
                and Endpoint sensors.
              </p>
            </div>
          </div>
          <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
            <button
              type="button"
              className="refresh-btn"
              onClick={() => openCopilot("Analyze recent security events and identify attack patterns or anomalies in the audit trail.")}
              style={{
                background: "rgba(214, 45, 45, 0.15)",
                borderColor: "rgba(214, 45, 45, 0.4)",
                color: "#f87171",
              }}
            >
              <Sparkles size={14} />
              <span>Ask Copilot to Correlate</span>
            </button>
            <button
              type="button"
              className="refresh-btn"
              onClick={() => {
                setIsLoading(true);
                setRefreshCount((prev) => prev + 1);
              }}
              disabled={isLoading}
            >
              <RefreshCw size={14} className={isLoading ? "spin-icon" : ""} />
              <span>Refresh Audit Logs</span>
            </button>
          </div>
        </header>

        {/* CONTROLS & FILTER BAR */}
        <div className="history-controls-card">
          <div className="controls-row-top">
            <div className="vector-pills">
              {["All", "File", "Web", "Voice", "Endpoint"].map((v) => (
                <button
                  key={v}
                  type="button"
                  className={`pill-btn ${selectedVector === v ? "active" : ""}`}
                  onClick={() => setSelectedVector(v)}
                >
                  {v === "All" ? "All Vectors" : v}
                </button>
              ))}
            </div>

            <div className="search-input-wrapper">
              <Search size={15} style={{ color: "#94a3b8" }} />
              <input
                type="text"
                placeholder="Search artifact, hash, verdict, or date (e.g. 2026, 01:51 PM)..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>
          </div>

          <div className="controls-row-bottom">
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Filter size={13} style={{ color: "#64748b" }} />
              <span
                style={{
                  fontSize: "11px",
                  fontWeight: "700",
                  color: "#64748b",
                  textTransform: "uppercase",
                }}
              >
                Interval:
              </span>
            </div>

            <div className="timeframe-buttons">
              <button
                type="button"
                className={`time-chip ${timeFilter === "all" ? "active" : ""}`}
                onClick={() => setTimeFilter("all")}
              >
                All Time ({logs.length})
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "today" ? "active" : ""}`}
                onClick={() => setTimeFilter("today")}
              >
                Today (Daily)
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "week" ? "active" : ""}`}
                onClick={() => setTimeFilter("week")}
              >
                Past 7 Days (Weekly)
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "month" ? "active" : ""}`}
                onClick={() => setTimeFilter("month")}
              >
                Past 30 Days (Monthly)
              </button>
            </div>
          </div>
        </div>

        {/* AUDIT LOG TABLE */}
        <div className="history-table-card">
          <table className="history-table">
            <thead>
              <tr>
                <th>AUDIT ID</th>
                <th>VECTOR</th>
                <th>TARGET RESOURCE</th>
                <th>CRYPTOGRAPHIC FINGERPRINT</th>
                <th>VERDICT & RISK</th>
                <th>TIMESTAMP</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.length > 0 ? (
                filteredLogs.map((log, index) => {
                  const isHigh = log.riskScore >= 70;
                  const isMed = log.riskScore >= 40 && log.riskScore < 70;
                  return (
                    <tr key={log.id || index}>
                      <td>
                        <code className="audit-id-tag">
                          {log.id || `ACT-${1000 + index}`}
                        </code>
                      </td>
                      <td>
                        <div className="vector-cell">
                          {getVectorIcon(log.vector)}
                          <span>{log.vector}</span>
                        </div>
                      </td>
                      <td>
                        <strong className="target-text" title={log.target}>
                          {log.target}
                        </strong>
                      </td>
                      <td>
                        <div className="hash-cell">
                          <code>
                            {log.hash
                              ? `${log.hash.substring(0, 16)}...`
                              : "SHA-256 Calculated"}
                          </code>
                          {log.hash && (
                            <button
                              type="button"
                              className="copy-btn"
                              onClick={() => copyToClipboard(log.hash)}
                              title="Copy full SHA-256 hash"
                            >
                              {copiedHash === log.hash ? (
                                <CheckCircle
                                  size={12}
                                  style={{ color: "#10b981" }}
                                />
                              ) : (
                                <Copy size={12} />
                              )}
                            </button>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="verdict-cell">
                          {isHigh ? (
                            <ShieldAlert
                              size={14}
                              style={{ color: "#ef4444" }}
                            />
                          ) : (
                            <ShieldCheck
                              size={14}
                              style={{ color: "#10b981" }}
                            />
                          )}
                          <span
                            className={`verdict-pill ${
                              isHigh
                                ? "verdict-high"
                                : isMed
                                  ? "verdict-med"
                                  : "verdict-clean"
                            }`}
                          >
                            {log.verdict}
                          </span>
                          <span className="risk-num">
                            {log.riskScore || 0}/100
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="time-cell">
                          <Clock size={12} style={{ color: "#64748b" }} />
                          <span>{log.timestamp || "Recent"}</span>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td
                    colSpan={6}
                    style={{
                      textAlign: "center",
                      padding: "50px 20px",
                      color: "#64748b",
                    }}
                  >
                    <Calendar
                      size={36}
                      style={{ margin: "0 auto 10px", opacity: 0.4 }}
                    />
                    <h4
                      style={{
                        color: "#e2e8f0",
                        margin: "0 0 6px",
                        fontSize: "15px",
                      }}
                    >
                      No Audit Records Found
                    </h4>
                    <p style={{ margin: 0, fontSize: "12.5px" }}>
                      {searchQuery
                        ? "No events match the search query or active filter."
                        : "Perform a File, Web, Voice, or Endpoint scan to record new forensic telemetry."}
                    </p>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default History;
