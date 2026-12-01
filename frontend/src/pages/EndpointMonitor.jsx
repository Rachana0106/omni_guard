import { useState, useEffect, useMemo } from "react";
import { useNavigate } from "react-router";
import {
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  Cpu,
  HardDrive,
  Activity,
  AlertTriangle,
  RefreshCw,
  Terminal,
  X,
  CheckCircle,
  XCircle,
  Search,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
} from "lucide-react";
import "./EndpointMonitor.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { API_BASE } from "../services/api";

function EndpointMonitor() {
  const navigate = useNavigate();

  const [processes, setProcesses] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [isLiveConnected, setIsLiveConnected] = useState(false);
  const [actionMessage, setActionMessage] = useState(null);
  const [hostMetrics, setHostMetrics] = useState({
    hostname: "Querying Host...",
    os: "Detecting OS Kernel...",
    cpuUsage: "0%",
    ramUsage: "0 GB / 0 GB",
  });

  // Pagination, Filtering & Sorting State
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [sortBy, setSortBy] = useState("status");
  const [sortDirection, setSortDirection] = useState("asc");

  // Central OMNI Copilot Integration
  useCopilot();

  usePageCopilotContext({
    page: "Endpoint Monitor",
    route: "/endpoint",
    purpose: "Live psutil endpoint telemetry, CPU/RAM utilization, process tree forensics, and anomaly detection",
    availableActions: ["Filter processes", "Sort telemetry", "Export metrics", "Terminate rogue PID"],
    currentInput: searchQuery || null,
    currentResult: {
      host: hostMetrics?.hostname,
      cpuUsage: hostMetrics?.cpuUsage,
      ramUsage: hostMetrics?.ramUsage,
      totalProcesses: processes.length,
      highRiskProcesses: processes.filter((p) => p.status === "suspicious" || p.status === "critical").length,
    },
    errors: [],
  });

  // Safe Asynchronous Telemetry Hook with Zero Cascading Renders
  useEffect(() => {
    let isMounted = true;

    const pullTelemetry = async () => {
      try {
        const response = await fetch(
          `${API_BASE}/api/telemetry/endpoint`,
        );
        if (response.ok && isMounted) {
          const data = await response.json();
          setHostMetrics({
            hostname: data.hostname || "Local Node",
            os: data.os || "Windows 11",
            cpuUsage: data.cpuUsage || "0%",
            ramUsage: data.ramUsage || "0 GB",
          });
          if (data.processes) {
            setProcesses(data.processes);
          }
          setIsLiveConnected(true);
        } else if (isMounted) {
          setIsLiveConnected(false);
        }
      } catch {
        if (isMounted) setIsLiveConnected(false);
      }
    };

    pullTelemetry();
    const interval = setInterval(pullTelemetry, 4000);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  const handleManualRescan = async () => {
    setIsScanning(true);
    try {
      const response = await fetch(
        `${API_BASE}/api/telemetry/endpoint`,
      );
      if (response.ok) {
        const data = await response.json();
        setHostMetrics({
          hostname: data.hostname || "Local Node",
          os: data.os || "Windows 11",
          cpuUsage: data.cpuUsage || "0%",
          ramUsage: data.ramUsage || "0 GB",
        });
        if (data.processes) setProcesses(data.processes);
        setIsLiveConnected(true);
      }
    } catch {
      setIsLiveConnected(false);
    } finally {
      setIsScanning(false);
    }
  };

  // Physical OS Process Termination
  const handleProcessTerminate = async (pid, procName) => {
    try {
      const res = await fetch(
        `${API_BASE}/api/telemetry/process/action`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pid, action: "kill" }),
        },
      );

      const data = await res.json();
      if (res.ok) {
        setActionMessage({
          type: "success",
          text: data.message || `PID ${pid} (${procName}) terminated.`,
        });
        setProcesses((prev) => prev.filter((p) => p.pid !== pid));
      } else {
        throw new Error(data.detail || "Protected Windows Process.");
      }
    } catch (err) {
      setActionMessage({
        type: "error",
        text: err.message || "Failed to terminate process.",
      });
    }
    setTimeout(() => setActionMessage(null), 4000);
  };

  // AI Copilot Dispatcher


  const suspiciousCount = processes.filter(
    (p) => p.status === "Suspicious",
  ).length;

  // Filtered & Sorted Processes
  const filteredProcesses = useMemo(() => {
    let result = [...processes];

    // Status filter
    if (statusFilter !== "all") {
      result = result.filter((p) => p.status === statusFilter);
    }

    // Search query (PID, Name, Path, Threat)
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase().trim();
      result = result.filter(
        (p) =>
          String(p.pid).includes(q) ||
          (p.name && p.name.toLowerCase().includes(q)) ||
          (p.path && p.path.toLowerCase().includes(q)) ||
          (p.threat && p.threat.toLowerCase().includes(q)),
      );
    }

    // Sorting
    result.sort((a, b) => {
      if (sortBy === "pid") {
        return sortDirection === "asc" ? a.pid - b.pid : b.pid - a.pid;
      }
      if (sortBy === "cpu") {
        const cpuA = parseFloat(a.cpu) || 0;
        const cpuB = parseFloat(b.cpu) || 0;
        return sortDirection === "asc" ? cpuA - cpuB : cpuB - cpuA;
      }
      if (sortBy === "ram") {
        const ramA = parseFloat(a.ram) || 0;
        const ramB = parseFloat(b.ram) || 0;
        return sortDirection === "asc" ? ramA - ramB : ramB - ramA;
      }
      if (sortBy === "status") {
        const valA = a.status === "Suspicious" ? 0 : 1;
        const valB = b.status === "Suspicious" ? 0 : 1;
        return sortDirection === "asc" ? valA - valB : valB - valA;
      }
      const nameA = (a.name || "").toLowerCase();
      const nameB = (b.name || "").toLowerCase();
      return sortDirection === "asc"
        ? nameA.localeCompare(nameB)
        : nameB.localeCompare(nameA);
    });

    return result;
  }, [processes, statusFilter, searchQuery, sortBy, sortDirection]);

  // Pagination Calculations
  const totalItems = filteredProcesses.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));

  // Reset to page 1 when query, filter, or page size changes
  useEffect(() => {
    Promise.resolve().then(() => setCurrentPage(1));
  }, [searchQuery, statusFilter, pageSize]);

  // Adjust if currentPage exceeds totalPages
  useEffect(() => {
    if (currentPage > totalPages) {
      Promise.resolve().then(() => setCurrentPage(totalPages));
    }
  }, [currentPage, totalPages]);

  const startIndex = (currentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, totalItems);
  const paginatedProcesses = filteredProcesses.slice(startIndex, endIndex);

  const handleSort = (field) => {
    if (sortBy === field) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(field);
      setSortDirection("asc");
    }
  };

  const getPageNumbers = () => {
    const pages = [];
    if (totalPages <= 7) {
      for (let i = 1; i <= totalPages; i++) pages.push(i);
    } else {
      if (currentPage <= 3) {
        pages.push(1, 2, 3, 4, "...", totalPages);
      } else if (currentPage >= totalPages - 2) {
        pages.push(1, "...", totalPages - 3, totalPages - 2, totalPages - 1, totalPages);
      } else {
        pages.push(1, "...", currentPage - 1, currentPage, currentPage + 1, "...", totalPages);
      }
    }
    return pages;
  };

  return (
    <div className="endpoint-page">
      <div className="endpoint-container">
        {/* HEADER */}
        <header className="endpoint-header">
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
              <h2>ENDPOINT PROTECTION & HOST TELEMETRY</h2>
              <p>
                Active background process scanner, startup persistence sentinel,
                and system telemetry.
              </p>
            </div>
          </div>
          <div className="live-endpoint-pill">
            <ShieldCheck
              size={16}
              style={{ color: isLiveConnected ? "#34d399" : "#facc15" }}
            />
            <span>
              {isLiveConnected
                ? "LIVE PSUTIL SENSOR CONNECTED"
                : "RECONNECTING KERNEL BRIDGE..."}
            </span>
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
            {actionMessage.type === "success" ? (
              <CheckCircle size={16} style={{ color: "#10b981" }} />
            ) : (
              <XCircle size={16} style={{ color: "#ef4444" }} />
            )}
            <span>{actionMessage.text}</span>
          </div>
        )}

        {/* METRICS ROW */}
        <div className="endpoint-stats-grid">
          <div className="endpoint-stat-card">
            <div className="stat-card-top">
              <span>Host Machine</span>
              <Terminal size={16} />
            </div>
            <h3>{hostMetrics.hostname}</h3>
            <small>{hostMetrics.os}</small>
          </div>

          <div className="endpoint-stat-card">
            <div className="stat-card-top">
              <span>Processor Load</span>
              <Cpu size={16} />
            </div>
            <h3 className="text-blue">{hostMetrics.cpuUsage}</h3>
            <small>Kernel Integrity Enforced</small>
          </div>

          <div className="endpoint-stat-card">
            <div className="stat-card-top">
              <span>Memory Utilization</span>
              <HardDrive size={16} />
            </div>
            <h3>{hostMetrics.ramUsage}</h3>
            <small>Active Paging Monitored</small>
          </div>

          <div className="endpoint-stat-card">
            <div className="stat-card-top">
              <span>Host Security Posture</span>
              <ShieldAlert
                size={16}
                className={suspiciousCount > 0 ? "text-red" : "text-green"}
              />
            </div>
            <h3 className={suspiciousCount > 0 ? "text-red" : "text-green"}>
              {suspiciousCount}{" "}
              {suspiciousCount === 1 ? "Anomaly" : "Anomalies"}
            </h3>
            <small>
              {suspiciousCount > 0
                ? "Flagged tasks executing from AppData/Temp"
                : "All running processes verified clean"}
            </small>
          </div>
        </div>

        {/* PROCESS TABLE CARD */}
        <div className="endpoint-card">
          <div className="endpoint-card-header">
            <div>
              <div className="card-title-row">
                <Activity size={18} />
                <h3>Live Process Integrity Sentinel</h3>
              </div>
              <p>
                Real-time telemetry of running tasks, memory spaces, and parent
                execution trees.
              </p>
            </div>

            <button
              className="rescan-btn"
              onClick={handleManualRescan}
              disabled={isScanning}
              type="button"
            >
              <RefreshCw size={14} className={isScanning ? "spin-icon" : ""} />
              <span>
                {isScanning ? "Refreshing Telemetry..." : "Scan Active Tasks"}
              </span>
            </button>
          </div>

          {/* SEARCH, FILTER & PAGE SIZE TOOLBAR */}
          <div className="endpoint-toolbar">
            <div className="toolbar-search-box">
              <Search size={14} className="search-icon" />
              <input
                type="text"
                placeholder="Search PID, binary name, executable path..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <button
                  type="button"
                  className="search-clear-btn"
                  onClick={() => setSearchQuery("")}
                  title="Clear search"
                >
                  <X size={13} />
                </button>
              )}
            </div>

            <div className="toolbar-actions">
              <div className="status-filter-pills">
                <button
                  type="button"
                  className={`filter-pill ${statusFilter === "all" ? "active" : ""}`}
                  onClick={() => setStatusFilter("all")}
                >
                  All ({processes.length})
                </button>
                <button
                  type="button"
                  className={`filter-pill suspicious ${statusFilter === "Suspicious" ? "active" : ""}`}
                  onClick={() => setStatusFilter("Suspicious")}
                >
                  <AlertTriangle size={12} />
                  Suspicious ({suspiciousCount})
                </button>
                <button
                  type="button"
                  className={`filter-pill ${statusFilter === "Normal" ? "active" : ""}`}
                  onClick={() => setStatusFilter("Normal")}
                >
                  Clean ({processes.length - suspiciousCount})
                </button>
              </div>

              <div className="page-size-selector">
                <label>Rows:</label>
                <select
                  value={pageSize}
                  onChange={(e) => setPageSize(Number(e.target.value))}
                >
                  <option value={10}>10</option>
                  <option value={15}>15</option>
                  <option value={25}>25</option>
                  <option value={50}>50</option>
                </select>
              </div>
            </div>
          </div>

          <div className="process-table-wrapper">
            <table className="process-table">
              <thead>
                <tr>
                  <th
                    className="sortable-th"
                    onClick={() => handleSort("pid")}
                    title="Sort by Process ID"
                  >
                    <div className="th-content">
                      <span>PID</span>
                      {sortBy === "pid" ? (
                        sortDirection === "asc" ? (
                          <ArrowUp size={12} className="sort-active" />
                        ) : (
                          <ArrowDown size={12} className="sort-active" />
                        )
                      ) : (
                        <ArrowUpDown size={11} className="sort-idle" />
                      )}
                    </div>
                  </th>
                  <th
                    className="sortable-th"
                    onClick={() => handleSort("name")}
                    title="Sort by Process Name"
                  >
                    <div className="th-content">
                      <span>Process Name & Executable Path</span>
                      {sortBy === "name" ? (
                        sortDirection === "asc" ? (
                          <ArrowUp size={12} className="sort-active" />
                        ) : (
                          <ArrowDown size={12} className="sort-active" />
                        )
                      ) : (
                        <ArrowUpDown size={11} className="sort-idle" />
                      )}
                    </div>
                  </th>
                  <th
                    className="sortable-th"
                    onClick={() => handleSort("cpu")}
                    title="Sort by CPU load"
                  >
                    <div className="th-content">
                      <span>CPU</span>
                      {sortBy === "cpu" ? (
                        sortDirection === "asc" ? (
                          <ArrowUp size={12} className="sort-active" />
                        ) : (
                          <ArrowDown size={12} className="sort-active" />
                        )
                      ) : (
                        <ArrowUpDown size={11} className="sort-idle" />
                      )}
                    </div>
                  </th>
                  <th
                    className="sortable-th"
                    onClick={() => handleSort("ram")}
                    title="Sort by Memory"
                  >
                    <div className="th-content">
                      <span>Memory</span>
                      {sortBy === "ram" ? (
                        sortDirection === "asc" ? (
                          <ArrowUp size={12} className="sort-active" />
                        ) : (
                          <ArrowDown size={12} className="sort-active" />
                        )
                      ) : (
                        <ArrowUpDown size={11} className="sort-idle" />
                      )}
                    </div>
                  </th>
                  <th
                    className="sortable-th"
                    onClick={() => handleSort("status")}
                    title="Sort by Integrity Status"
                  >
                    <div className="th-content">
                      <span>Integrity Verdict</span>
                      {sortBy === "status" ? (
                        sortDirection === "asc" ? (
                          <ArrowUp size={12} className="sort-active" />
                        ) : (
                          <ArrowDown size={12} className="sort-active" />
                        )
                      ) : (
                        <ArrowUpDown size={11} className="sort-idle" />
                      )}
                    </div>
                  </th>
                  <th>Forensic Anomaly</th>
                  <th>Containment</th>
                </tr>
              </thead>
              <tbody>
                {paginatedProcesses.length > 0 ? (
                  paginatedProcesses.map((proc) => (
                    <tr
                      key={proc.pid}
                      className={
                        proc.status === "Suspicious"
                          ? "suspicious-proc-row"
                          : ""
                      }
                    >
                      <td>
                        <code>{proc.pid}</code>
                      </td>
                      <td>
                        <strong>{proc.name}</strong>
                        <small className="proc-path-text" title={proc.path}>
                          {proc.path}
                        </small>
                      </td>
                      <td>{proc.cpu}</td>
                      <td>{proc.ram}</td>
                      <td>
                        <span
                          className={`proc-status-pill ${proc.status.toLowerCase()}`}
                        >
                          {proc.status}
                        </span>
                      </td>
                      <td>
                        {proc.status === "Suspicious" ? (
                          <div className="anomaly-flag">
                            <AlertTriangle size={13} className="text-red" />
                            <span>{proc.threat}</span>
                          </div>
                        ) : (
                          <span className="text-muted">Clean</span>
                        )}
                      </td>
                      <td>
                        {proc.status === "Suspicious" ? (
                          <button
                            type="button"
                            className="btn-kill-proc"
                            onClick={() =>
                              handleProcessTerminate(proc.pid, proc.name)
                            }
                          >
                            Kill Process
                          </button>
                        ) : (
                          <button
                            type="button"
                            style={{
                              background: "transparent",
                              border: "1px solid rgba(255,255,255,0.08)",
                              color: "var(--text-secondary)",
                              padding: "4px 8px",
                              borderRadius: "4px",
                              fontSize: "11px",
                              cursor: "pointer",
                            }}
                            onClick={() =>
                              handleProcessTerminate(proc.pid, proc.name)
                            }
                            title="Force termination of this background PID"
                          >
                            End Task
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td
                      colSpan={7}
                      style={{
                        textAlign: "center",
                        padding: "36px 20px",
                        color: "var(--text-secondary)",
                      }}
                    >
                      {processes.length === 0 ? (
                        "Querying local Windows processes via psutil..."
                      ) : (
                        <div style={{ display: "inline-flex", flexDirection: "column", alignItems: "center", gap: "8px" }}>
                          <Search size={22} style={{ color: "var(--text-secondary)" }} />
                          <span>No processes match the query &ldquo;{searchQuery}&rdquo; or filter.</span>
                          {(searchQuery || statusFilter !== "all") && (
                            <button
                              type="button"
                              onClick={() => {
                                setSearchQuery("");
                                setStatusFilter("all");
                              }}
                              style={{
                                background: "rgba(255,255,255,0.06)",
                                border: "1px solid rgba(255,255,255,0.12)",
                                color: "#38bdf8",
                                padding: "4px 12px",
                                borderRadius: "4px",
                                fontSize: "11px",
                                cursor: "pointer",
                                marginTop: "4px",
                              }}
                            >
                              Reset Filters
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* PAGINATION FOOTER */}
          <div className="endpoint-pagination">
            <div className="pagination-info">
              <span>
                Showing <strong>{totalItems > 0 ? startIndex + 1 : 0}</strong>–
                <strong>{endIndex}</strong> of <strong>{totalItems}</strong>{" "}
                {totalItems === 1 ? "process" : "processes"}
                {(searchQuery || statusFilter !== "all") && (
                  <span className="filtered-hint">
                    {" "}(filtered from {processes.length} total)
                  </span>
                )}
              </span>
            </div>

            <div className="pagination-controls">
              <button
                type="button"
                className="page-nav-btn"
                onClick={() => setCurrentPage(1)}
                disabled={currentPage === 1}
                title="First Page"
              >
                <ChevronsLeft size={15} />
              </button>
              <button
                type="button"
                className="page-nav-btn"
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                disabled={currentPage === 1}
                title="Previous Page"
              >
                <ChevronLeft size={15} />
              </button>

              <div className="page-numbers-group">
                {getPageNumbers().map((page, idx) =>
                  page === "..." ? (
                    <span key={`dots-${idx}`} className="page-ellipsis">
                      …
                    </span>
                  ) : (
                    <button
                      key={`page-${page}`}
                      type="button"
                      className={`page-num-btn ${currentPage === page ? "active" : ""}`}
                      onClick={() => setCurrentPage(page)}
                    >
                      {page}
                    </button>
                  ),
                )}
              </div>

              <button
                type="button"
                className="page-nav-btn"
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                disabled={currentPage === totalPages || totalItems === 0}
                title="Next Page"
              >
                <ChevronRight size={15} />
              </button>
              <button
                type="button"
                className="page-nav-btn"
                onClick={() => setCurrentPage(totalPages)}
                disabled={currentPage === totalPages || totalItems === 0}
                title="Last Page"
              >
                <ChevronsRight size={15} />
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default EndpointMonitor;
