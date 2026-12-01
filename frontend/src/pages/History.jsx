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
  Download,
  Activity,
  ShieldCheck,
  ShieldAlert,
  Calendar,
  Clock,
  Copy,
  CheckCircle,
  Sparkles,
  Filter,
  FileText,
  X,
  AlertCircle,
} from "lucide-react";
import "./History.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import Pagination from "../components/Pagination";
import { API_BASE } from "../services/api";

const MODULE_OPTIONS = [
  { key: "all", label: "All Activities" },
  { key: "endpoint", label: "Endpoint" },
  { key: "downloads", label: "Downloads" },
  { key: "web_protection", label: "Web Protection" },
  { key: "file_protection", label: "File Protection" },
  { key: "voice_protection", label: "Voice Protection" },
  { key: "other", label: "Other Activities" },
];

function History() {
  const navigate = useNavigate();

  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [totalPages, setTotalPages] = useState(1);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [selectedModule, setSelectedModule] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [sortOrder, setSortOrder] = useState("newest");
  const [timeFilter, setTimeFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [copiedHash, setCopiedHash] = useState(null);
  const [refreshCount, setRefreshCount] = useState(0);
  const [selectedActivity, setSelectedActivity] = useState(null);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "History",
    route: "/history",
    purpose: "Immutable chronological audit log of all scans, quarantine operations, and threat mitigations",
    availableActions: ["Filter by module", "Filter by timeframe", "Search audit trail", "Verify hash"],
    currentInput: searchQuery || null,
    currentResult: {
      totalLogs: total,
      activeModule: selectedModule,
      timeFilter: timeFilter,
    },
    errors: errorMsg ? [errorMsg] : [],
  });

  useEffect(() => {
    let ignore = false;

    async function loadLogs() {
      setIsLoading(true);
      setErrorMsg("");
      try {
        const token = localStorage.getItem("omniToken");
        if (!token) {
          if (!ignore) {
            setLogs([]);
            setTotal(0);
            setErrorMsg("Authentication required. Please log in to view your activity history.");
            setIsLoading(false);
          }
          return;
        }

        const params = new URLSearchParams({
          module: selectedModule,
          status: statusFilter,
          severity: severityFilter,
          timeframe: timeFilter,
          sort: sortOrder,
          page: String(page),
          page_size: String(pageSize),
          limit: String(pageSize),
        });
        if (searchQuery.trim()) {
          params.set("search", searchQuery.trim());
        }

        const res = await fetch(`${API_BASE}/api/history?${params.toString()}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.ok) {
          const data = await res.json();
          if (!ignore) {
            setLogs(data.logs || []);
            setTotal(data.total ?? (data.logs || []).length);
            setTotalPages(data.total_pages || 1);
            setIsLoading(false);
          }
        } else {
          const errData = await res.json().catch(() => ({}));
          if (!ignore) {
            setLogs([]);
            setErrorMsg(errData.detail || `Failed to load history (HTTP ${res.status}).`);
            setIsLoading(false);
          }
        }
      } catch {
        if (!ignore) {
          setLogs([]);
          setErrorMsg("Unable to connect to OMNI-GUARD backend service.");
          setIsLoading(false);
        }
      }
    }

    loadLogs();
    return () => {
      ignore = true;
    };
  }, [selectedModule, statusFilter, severityFilter, timeFilter, sortOrder, searchQuery, page, pageSize, refreshCount]);

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(text);
    setTimeout(() => setCopiedHash(null), 2500);
  };

  const openActivityDetail = async (log) => {
    setSelectedActivity(log);
    if (!log.activity_id) return;
    try {
      const token = localStorage.getItem("omniToken");
      const res = await fetch(`${API_BASE}/api/history/${log.activity_id}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (res.ok) {
        const detail = await res.json();
        setSelectedActivity(detail);
      }
    } catch {
      // Keep list-level detail if fetch fails
    }
  };

  const getVectorIcon = (moduleOrVector) => {
    const val = (moduleOrVector || "").toLowerCase();
    if (val.includes("web")) return <Globe2 size={14} style={{ color: "#38bdf8" }} />;
    if (val.includes("file")) return <FileSearch size={14} style={{ color: "#f59e0b" }} />;
    if (val.includes("voice")) return <Mic2 size={14} style={{ color: "#ec4899" }} />;
    if (val.includes("download")) return <Download size={14} style={{ color: "#a855f7" }} />;
    if (val.includes("endpoint")) return <Monitor size={14} style={{ color: "#10b981" }} />;
    return <Activity size={14} style={{ color: "var(--text-secondary)" }} />;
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
            <div className="vector-pills" style={{ flexWrap: "wrap" }}>
              {MODULE_OPTIONS.map((m) => (
                <button
                  key={m.key}
                  type="button"
                  className={`pill-btn ${selectedModule === m.key ? "active" : ""}`}
                  onClick={() => {
                    setSelectedModule(m.key);
                    setPage(1);
                  }}
                >
                  {m.label}
                </button>
              ))}
            </div>

            <div className="search-input-wrapper">
              <Search size={15} style={{ color: "var(--text-secondary)" }} />
              <input
                type="text"
                placeholder="Search target, URL, filename, or description..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(1);
                }}
              />
            </div>
          </div>

          <div className="controls-row-bottom" style={{ flexWrap: "wrap", gap: "10px" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Filter size={13} style={{ color: "var(--text-secondary)" }} />
              <span
                style={{
                  fontSize: "11px",
                  fontWeight: "700",
                  color: "var(--text-secondary)",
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
                onClick={() => {
                  setTimeFilter("all");
                  setPage(1);
                }}
              >
                All Time ({total})
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "today" ? "active" : ""}`}
                onClick={() => {
                  setTimeFilter("today");
                  setPage(1);
                }}
              >
                Today
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "week" ? "active" : ""}`}
                onClick={() => {
                  setTimeFilter("week");
                  setPage(1);
                }}
              >
                Past 7 Days
              </button>
              <button
                type="button"
                className={`time-chip ${timeFilter === "month" ? "active" : ""}`}
                onClick={() => {
                  setTimeFilter("month");
                  setPage(1);
                }}
              >
                Past 30 Days
              </button>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "8px", marginLeft: "auto", flexWrap: "wrap" }}>
              <select
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by status"
                style={{
                  background: "var(--bg-surface-deep)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-secondary)",
                  borderRadius: "6px",
                  padding: "5px 8px",
                  fontSize: "12px",
                }}
              >
                <option value="all">Status: All</option>
                <option value="safe">Safe</option>
                <option value="suspicious">Suspicious</option>
                <option value="malicious">Malicious</option>
                <option value="blocked">Blocked</option>
                <option value="quarantined">Quarantined</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
                <option value="info">Info</option>
              </select>

              <select
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by severity"
                style={{
                  background: "var(--bg-surface-deep)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-secondary)",
                  borderRadius: "6px",
                  padding: "5px 8px",
                  fontSize: "12px",
                }}
              >
                <option value="all">Severity: All</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
                <option value="INFO">Info</option>
              </select>

              <select
                value={sortOrder}
                onChange={(e) => {
                  setSortOrder(e.target.value);
                  setPage(1);
                }}
                aria-label="Sort order"
                style={{
                  background: "var(--bg-surface-deep)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-secondary)",
                  borderRadius: "6px",
                  padding: "5px 8px",
                  fontSize: "12px",
                }}
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
              </select>
            </div>
          </div>
        </div>

        {errorMsg && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              padding: "12px 16px",
              marginBottom: "14px",
              borderRadius: "8px",
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              fontSize: "13px",
            }}
          >
            <AlertCircle size={16} />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* AUDIT LOG TABLE */}
        <div className="history-table-card">
          <table className="history-table">
            <thead>
              <tr>
                <th>ACTIVITY</th>
                <th>MODULE</th>
                <th>TARGET / DESCRIPTION</th>
                <th>STATUS & SEVERITY</th>
                <th>RISK</th>
                <th>TIMESTAMP</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {isLoading ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", padding: "40px 20px", color: "var(--text-secondary)" }}>
                    Loading activity history...
                  </td>
                </tr>
              ) : logs.length > 0 ? (
                logs.map((log, index) => {
                  const isHigh = (log.riskScore || 0) >= 70 || log.severity === "CRITICAL" || log.severity === "HIGH";
                  const isMed = ((log.riskScore || 0) >= 40 && (log.riskScore || 0) < 70) || log.severity === "MEDIUM";
                  return (
                    <tr
                      key={log.id || index}
                      onClick={() => openActivityDetail(log)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <code className="audit-id-tag">{log.id}</code>
                        <div style={{ fontSize: "12px", fontWeight: 600, marginTop: "4px" }}>
                          {log.title || log.action}
                        </div>
                      </td>
                      <td>
                        <div className="vector-cell">
                          {getVectorIcon(log.module || log.vector)}
                          <span>{log.module_label || log.vector}</span>
                        </div>
                      </td>
                      <td>
                        <strong className="target-text" title={log.target}>
                          {log.target}
                        </strong>
                        {log.description && (
                          <div style={{ fontSize: "11px", color: "var(--text-secondary)", marginTop: "2px" }}>
                            {log.description.slice(0, 80)}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="verdict-cell">
                          {isHigh ? (
                            <ShieldAlert size={14} style={{ color: "#ef4444" }} />
                          ) : (
                            <ShieldCheck size={14} style={{ color: "#10b981" }} />
                          )}
                          <span
                            className={`verdict-pill ${
                              isHigh ? "verdict-high" : isMed ? "verdict-med" : "verdict-clean"
                            }`}
                          >
                            {(log.status || "completed").toUpperCase()} · {log.severity || "INFO"}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span className="risk-num">{log.riskScore ?? 0}/100</span>
                      </td>
                      <td>
                        <div className="time-cell">
                          <Clock size={12} style={{ color: "var(--text-secondary)" }} />
                          <span>{log.timestamp || "Recent"}</span>
                        </div>
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                          {log.scan_id && (
                            <button
                              type="button"
                              onClick={() => navigate(`/reports/scan/${log.scan_id}`)}
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "4px",
                                background: "rgba(56, 189, 248, 0.14)",
                                border: "1px solid rgba(56, 189, 248, 0.4)",
                                color: "#38bdf8",
                                borderRadius: "6px",
                                padding: "5px 9px",
                                fontSize: "11px",
                                fontWeight: 600,
                                cursor: "pointer",
                              }}
                            >
                              <FileText size={12} />
                              <span>Report</span>
                            </button>
                          )}
                          {log.hash && (
                            <button
                              type="button"
                              className="copy-btn"
                              onClick={() => copyToClipboard(log.hash)}
                              title="Copy identifier/hash"
                            >
                              {copiedHash === log.hash ? (
                                <CheckCircle size={12} style={{ color: "#10b981" }} />
                              ) : (
                                <Copy size={12} />
                              )}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td
                    colSpan={7}
                    style={{
                      textAlign: "center",
                      padding: "50px 20px",
                      color: "var(--text-secondary)",
                    }}
                  >
                    <Calendar
                      size={36}
                      style={{ margin: "0 auto 10px", opacity: 0.4 }}
                    />
                    <h4
                      style={{
                        color: "var(--text-primary)",
                        margin: "0 0 6px",
                        fontSize: "15px",
                      }}
                    >
                      No Activity Records Found
                    </h4>
                    <p style={{ margin: 0, fontSize: "12.5px" }}>
                      {searchQuery || selectedModule !== "all" || statusFilter !== "all" || severityFilter !== "all"
                        ? "No activities match the current filters."
                        : "Perform a Web, File, Endpoint, Download, or Voice operation to see your activity history."}
                    </p>
                  </td>
                </tr>
              )}
            </tbody>
          </table>

          <div style={{ padding: "0 16px 14px" }}>
            <Pagination
              page={page}
              pageSize={pageSize}
              total={total}
              totalPages={totalPages}
              loading={isLoading}
              onPageChange={(nextPage) => setPage(nextPage)}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize);
                setPage(1);
              }}
            />
          </div>
        </div>

        {selectedActivity && (
          <div
            onClick={() => setSelectedActivity(null)}
            style={{
              position: "fixed",
              inset: 0,
              background: "rgba(0,0,0,0.65)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 1200,
              padding: "20px",
            }}
          >
            <div
              onClick={(e) => e.stopPropagation()}
              style={{
                width: "100%",
                maxWidth: "560px",
                background: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "12px",
                padding: "20px",
                color: "var(--text-primary)",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
                <h3 style={{ margin: 0, fontSize: "16px" }}>{selectedActivity.title || selectedActivity.action}</h3>
                <button
                  type="button"
                  onClick={() => setSelectedActivity(null)}
                  style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}
                >
                  <X size={18} />
                </button>
              </div>
              <div style={{ fontSize: "13px", display: "grid", gap: "8px" }}>
                <div><strong>ID:</strong> {selectedActivity.id}</div>
                <div><strong>Module:</strong> {selectedActivity.module_label || selectedActivity.vector}</div>
                <div><strong>Activity Type:</strong> {selectedActivity.activity_type}</div>
                <div><strong>Status / Severity:</strong> {selectedActivity.status} / {selectedActivity.severity}</div>
                <div><strong>Risk Score:</strong> {selectedActivity.riskScore ?? 0}/100</div>
                <div><strong>Target:</strong> {selectedActivity.target}</div>
                {selectedActivity.hash && (
                  <div style={{ wordBreak: "break-all" }}><strong>Identifier / Hash:</strong> <code>{selectedActivity.hash}</code></div>
                )}
                {selectedActivity.description && (
                  <div><strong>Description:</strong> {selectedActivity.description}</div>
                )}
                <div><strong>Timestamp:</strong> {selectedActivity.timestamp}</div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default History;
