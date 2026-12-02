import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import {
  ShieldAlert,
  ArrowLeft,
  Search,
  Globe2,
  FileSearch,
  Mic2,
  Monitor,
  Clock,
  CheckCircle,
  AlertTriangle,
  Lock,
  Archive,
  RefreshCw,
  Bot,
  X,
  ExternalLink,
  FileText,
} from "lucide-react";
import { omniFetch, API_BASE, getAuthToken } from "../services/api";
import Pagination from "../components/Pagination";
import "./ThreatCenter.css";

function ThreatCenter() {
  const navigate = useNavigate();

  const [threats, setThreats] = useState([]);
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [agentStatus, setAgentStatus] = useState(null);
  const [streamConnected, setStreamConnected] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [selectedVector, setSelectedVector] = useState("All");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [totalEvents, setTotalEvents] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [serverVectorCounts, setServerVectorCounts] = useState(null);
  const autoLaunchAttemptedRef = useRef(false);
  const [isLoading, setIsLoading] = useState(true);
  const [actionMessage, setActionMessage] = useState(null);
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [activeTab, setActiveTab] = useState("feed");
  const [overview, setOverview] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [incPage, setIncPage] = useState(1);
  const [incPageSize, setIncPageSize] = useState(10);
  const [incTotal, setIncTotal] = useState(0);
  const [incTotalPages, setIncTotalPages] = useState(1);
  const [agentBusy, setAgentBusy] = useState(false);
  const [showLogsModal, setShowLogsModal] = useState(false);
  const [agentLogs, setAgentLogs] = useState([]);
  const [showFoldersModal, setShowFoldersModal] = useState(false);
  const [foldersInput, setFoldersInput] = useState("");
  const [showAgentDetails, setShowAgentDetails] = useState(false);
  const [devices, setDevices] = useState({ endpoint_agents: [], browser_extensions: [] });
  const [notifPrefs, setNotifPrefs] = useState(null);
  const [pairTokenInfo, setPairTokenInfo] = useState(null);
  const [pushSupported] = useState(typeof window !== "undefined" && "Notification" in window && "serviceWorker" in navigator);
  const [quarantineRecords, setQuarantineRecords] = useState([]);
  const [actionHistory, setActionHistory] = useState([]);
  const [activeStatDetail, setActiveStatDetail] = useState(null);
  const [quarantineConfirmThreat, setQuarantineConfirmThreat] = useState(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "Threat Center",
    route: "/threats",
    purpose: "Live IOC correlation, active vector telemetry, CVE prioritization, and containment",
    availableActions: ["Filter by vector", "Search IOCs", "Contain threat", "Analyze risk"],
    currentInput: searchQuery || null,
    currentResult: {
      selectedThreat: selectedThreat ? { title: selectedThreat.title, vector: selectedThreat.vector, severity: selectedThreat.severity } : null,
      activeVector: selectedVector,
      totalThreats: threats.length,
      criticalCount: threats.filter((t) => t.severity === "Critical" || t.severity === "High").length,
    },
    errors: [],
  });

  // Load persisted Threat Center events & Windows Agent status
  useEffect(() => {
    let ignore = false;

    async function loadTelemetry() {
      try {
        const evParams = new URLSearchParams({
          page: String(page),
          page_size: String(pageSize),
          vector: selectedVector,
        });
        if (searchQuery.trim()) {
          evParams.set("search", searchQuery.trim());
        }
        const [evRes, agRes, ovRes, incRes, devRes, prefRes, qRes, actRes] = await Promise.all([
          omniFetch(`/api/threats/events?${evParams.toString()}`),
          omniFetch("/api/agent/status"),
          omniFetch("/api/threat-center/overview"),
          omniFetch(`/api/incidents?page=${incPage}&page_size=${incPageSize}`),
          omniFetch("/api/devices"),
          omniFetch("/api/notifications/preferences"),
          omniFetch("/api/quarantine/list"),
          omniFetch("/api/threats/action-history?limit=15"),
        ]);

        if (!ignore) {
          if (evRes.ok) {
            const evData = await evRes.json();
            const list = evData.threats || evData.events || [];
            setThreats(list);
            setTotalEvents(evData.total ?? list.length);
            setTotalPages(evData.total_pages || 1);
            if (evData.vector_counts) {
              setServerVectorCounts(evData.vector_counts);
            }
            setSelectedThreat((current) =>
              current ? list.find((t) => t.id === current.id) || list[0] || null : list[0] || null
            );
            setLastUpdated(new Date().toLocaleTimeString());
          } else {
            setThreats([]);
            setTotalEvents(0);
            setTotalPages(1);
          }

          if (agRes.ok) {
            const agData = await agRes.json();
            setAgentStatus(agData);
            if (
              agData?.installed &&
              !agData?.is_online &&
              agData?.connection_state === "DISCONNECTED" &&
              !autoLaunchAttemptedRef.current
            ) {
              autoLaunchAttemptedRef.current = true;
              omniFetch("/api/agent/launch", { method: "POST" })
                .then(() => {
                  setTimeout(() => setRefreshTrigger((p) => p + 1), 1800);
                })
                .catch(() => {});
            }
          }
          if (ovRes.ok) setOverview(await ovRes.json());
          if (incRes.ok) {
            const iData = await incRes.json();
            setIncidents(iData.incidents || []);
            setIncTotal(iData.total ?? (iData.incidents || []).length);
            setIncTotalPages(iData.total_pages || 1);
          }
          if (devRes.ok) setDevices(await devRes.json());
          if (prefRes.ok) setNotifPrefs(await prefRes.json());
          if (qRes.ok) {
            const qData = await qRes.json();
            setQuarantineRecords(qData.items || qData.quarantined || []);
          }
          if (actRes.ok) {
            const aData = await actRes.json();
            setActionHistory(aData.actions || []);
          }
          setIsLoading(false);
        }
      } catch {
        if (!ignore) {
          setThreats([]);
          setIsLoading(false);
        }
      }
    }

    loadTelemetry();
    const pollTimer = setInterval(async () => {
      try {
        const res = await omniFetch("/api/agent/status");
        if (res.ok && !ignore) {
          setAgentStatus(await res.json());
        }
      } catch {
        // ignore transient poll errors
      }
    }, 10000);

    return () => {
      ignore = true;
      clearInterval(pollTimer);
    };
  }, [refreshTrigger, page, pageSize, selectedVector, searchQuery, incPage, incPageSize]);

  // Live SSE Event Stream with Reconnection Backoff & Deduplication
  useEffect(() => {
    const token = getAuthToken();
    if (!token) return;

    let es = null;
    let retryTimer = null;
    let closed = false;
    let backoffMs = 2000;

    const connect = () => {
      if (closed) return;
      es = new EventSource(`${API_BASE}/api/threats/stream?token=${encodeURIComponent(token)}`);

      es.addEventListener("connected", () => {
        setStreamConnected(true);
        backoffMs = 2000;
        setLastUpdated(new Date().toLocaleTimeString());
      });

      es.addEventListener("heartbeat", (evt) => {
        try {
          const hb = JSON.parse(evt.data);
          setAgentStatus((prev) => ({ ...(prev || {}), ...hb, is_online: true, status: "Online" }));
          setLastUpdated(new Date().toLocaleTimeString());
        } catch {
          // ignore malformed heartbeat
        }
      });

      es.addEventListener("threat_detected", (evt) => {
        try {
          const item = JSON.parse(evt.data);
          setLastUpdated(new Date().toLocaleTimeString());
          const itemId = item.id || item.event_id;
          setThreats((prev) => {
            const exists = prev.some((t) => t.id === itemId || t.event_id === itemId);
            if (exists) {
              return prev.map((t) =>
                t.id === itemId || t.event_id === itemId ? { ...t, ...item } : t
              );
            }
            return [item, ...prev];
          });
          setSelectedThreat((prev) =>
            prev && (prev.id === itemId || prev.event_id === itemId) ? { ...prev, ...item } : prev
          );
        } catch {
          // ignore
        }
      });

      es.addEventListener("notification_created", (evt) => {
        try {
          const n = JSON.parse(evt.data);
          setActionMessage({
            type: n.type === "danger" ? "error" : "success",
            text: `${n.title}${n.message ? ` — ${n.message}` : ""}`,
          });
          setTimeout(() => setActionMessage(null), 6000);
          if (typeof window !== "undefined" && "Notification" in window && window.Notification.permission === "granted") {
            new window.Notification(n.title, { body: n.message || "" });
          }
        } catch {
          // ignore
        }
      });

      es.onerror = () => {
        setStreamConnected(false);
        if (es) es.close();
        if (!closed) {
          retryTimer = setTimeout(() => {
            backoffMs = Math.min(backoffMs * 2, 30000);
            connect();
          }, backoffMs);
        }
      };
    };

    connect();

    return () => {
      closed = true;
      setStreamConnected(false);
      if (retryTimer) clearTimeout(retryTimer);
      if (es) es.close();
    };
  }, []);

  const handleToggleAgentPause = async () => {
    if (!agentStatus?.installed || agentBusy) return;
    setAgentBusy(true);
    try {
      const state = agentStatus.connection_state || (agentStatus.is_online ? "CONNECTED" : "DISCONNECTED");
      if (state === "DISCONNECTED" || state === "ERROR") {
        const res = await omniFetch("/api/agent/restart", { method: "POST" });
        const data = await res.json();
        setActionMessage(data.message || "Restarted Windows endpoint agent.");
      } else {
        const nextPaused = state === "CONNECTED";
        const res = await omniFetch("/api/agent/config", {
          method: "POST",
          body: JSON.stringify({ paused: nextPaused }),
        });
        if (res.ok) {
          setActionMessage(nextPaused ? "Folder monitoring paused (STANDBY)." : "Folder monitoring resumed.");
        }
      }
      setRefreshTrigger((p) => p + 1);
    } catch {
      setActionMessage("Unable to update agent state.");
    } finally {
      setAgentBusy(false);
    }
  };

  const handleEnrollLocalAgent = async (isReenroll = false) => {
    if (agentBusy) return;
    setAgentBusy(true);
    try {
      const res = await omniFetch("/api/agent/enroll-local", {
        method: "POST",
        body: JSON.stringify({ agent_version: "v2.3" }),
      });
      const data = await res.json();
      if (res.ok) {
        if (data.status === "cloud_enrollment_required") {
          try {
            const dlRes = await omniFetch("/api/agent/download-installer");
            if (dlRes.ok) {
              const blob = await dlRes.blob();
              const dlUrl = window.URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = dlUrl;
              a.download = "omni-guard-windows-agent.zip";
              document.body.appendChild(a);
              a.click();
              a.remove();
              window.URL.revokeObjectURL(dlUrl);
              setActionMessage(
                "Downloaded omni-guard-windows-agent.zip (authorized for your account). Extract it and double-click install_windows.bat — your device will appear Online within ~15s."
              );
            } else {
              setActionMessage(
                `${data.message} Run on Windows: ${data.enroll_command || ""}`
              );
            }
          } catch {
            setActionMessage(
              `${data.message} Run on Windows: ${data.enroll_command || ""}`
            );
          }
        } else {
          setActionMessage(
            isReenroll
              ? `Re-enrolled device ${data.agent_id} and started agent.`
              : `Enrolled device ${data.agent_id} and started agent.`
          );
          setRefreshTrigger((p) => p + 1);
        }
      } else {
        setActionMessage(data.detail || "Failed to enroll Windows device.");
      }
    } catch {
      setActionMessage("Backend unreachable during device enrollment.");
    } finally {
      setAgentBusy(false);
    }
  };

  const handleRestartAgent = async () => {
    if (agentBusy) return;
    setAgentBusy(true);
    try {
      const res = await omniFetch("/api/agent/restart", { method: "POST" });
      const data = await res.json();
      setActionMessage(data.message || "Agent restart triggered.");
      setTimeout(() => setRefreshTrigger((p) => p + 1), 1500);
    } catch {
      setActionMessage("Failed to restart agent.");
    } finally {
      setAgentBusy(false);
    }
  };

  const handleRemoveAgent = async () => {
    if (agentBusy) return;
    setAgentBusy(true);
    try {
      await omniFetch("/api/agent/stop", { method: "POST" });
      const res = await omniFetch("/api/agent/revoke", { method: "POST" });
      if (res.ok) {
        setActionMessage("Windows endpoint agent removed and credentials revoked.");
        setRefreshTrigger((p) => p + 1);
      }
    } catch {
      setActionMessage("Failed to remove endpoint agent.");
    } finally {
      setAgentBusy(false);
    }
  };

  const handleOpenLogs = async () => {
    setShowLogsModal(true);
    try {
      const res = await omniFetch("/api/agent/logs?lines=80");
      if (res.ok) {
        const data = await res.json();
        setAgentLogs(data.lines || []);
      }
    } catch {
      setAgentLogs(["Unable to load agent logs."]);
    }
  };

  const handleOpenFoldersModal = () => {
    setFoldersInput((agentStatus?.monitored_folders || []).join("\n"));
    setShowFoldersModal(true);
  };

  const handleSaveFolders = async () => {
    const parsed = foldersInput
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length === 0) return;
    setAgentBusy(true);
    try {
      const res = await omniFetch("/api/agent/config", {
        method: "POST",
        body: JSON.stringify({ monitored_folders: parsed }),
      });
      if (res.ok) {
        setShowFoldersModal(false);
        setActionMessage(`Updated ${parsed.length} monitored folder(s). Agent syncs on next heartbeat.`);
        setRefreshTrigger((p) => p + 1);
      }
    } catch {
      setActionMessage("Failed to update monitored folders.");
    } finally {
      setAgentBusy(false);
    }
  };

  const handleAcknowledge = async (threat) => {
    try {
      const res = await omniFetch("/api/threats/acknowledge", {
        method: "POST",
        body: JSON.stringify({ event_id: threat.event_id || threat.id }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Acknowledge failed.");
      setActionMessage({ type: "success", text: data.message });
      setRefreshTrigger((p) => p + 1);
    } catch (err) {
      setActionMessage({ type: "error", text: err.message });
    }
    setTimeout(() => setActionMessage(null), 4000);
  };

  // Containment Execution (Physical quarantine with explicit user confirmation modal)
  const executeContainment = async (threat, actionType) => {
    setActionBusy(true);
    try {
      const res = await omniFetch("/api/quarantine/action", {
        method: "POST",
        body: JSON.stringify({
          file_name: threat.target,
          file_path: threat.sourcePath || undefined,
          action: actionType,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `Action '${actionType}' failed.`);
      }
      setActionMessage({
        type: "success",
        text:
          data.message ||
          `Action '${actionType.toUpperCase()}' enforced on ${threat.target}.`,
      });
      setRefreshTrigger((p) => p + 1);
    } catch (err) {
      setActionMessage({
        type: "error",
        text: err.message || `Failed to ${actionType} '${threat.target}'.`,
      });
    } finally {
      setActionBusy(false);
      setQuarantineConfirmThreat(null);
    }
    setTimeout(() => setActionMessage(null), 4500);
  };

  const handleContainment = (threat, actionType) => {
    if (actionType === "quarantine") {
      setQuarantineConfirmThreat(threat);
      return;
    }
    executeContainment(threat, actionType);
  };

  const handleRestoreQuarantined = async (rec) => {
    setActionBusy(true);
    try {
      const res = await omniFetch("/api/quarantine/restore", {
        method: "POST",
        body: JSON.stringify({
          file_name: rec.file_name,
          record_id: rec.id,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Restore failed.");
      setActionMessage({ type: "success", text: data.message || `Restored ${rec.file_name}.` });
      setRefreshTrigger((p) => p + 1);
    } catch (err) {
      setActionMessage({ type: "error", text: err.message || "Restore failed." });
    } finally {
      setActionBusy(false);
    }
    setTimeout(() => setActionMessage(null), 4500);
  };

  const handleIncidentStatus = async (incidentId, newStatus) => {
    try {
      const res = await omniFetch(`/api/incidents/${incidentId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: newStatus }),
      });
      if (res.ok) {
        setActionMessage({ type: "success", text: `Incident updated to ${newStatus}.` });
        setRefreshTrigger((p) => p + 1);
      }
    } catch {
      setActionMessage({ type: "error", text: "Failed to update incident status." });
    }
  };

  const handlePairExtension = async () => {
    try {
      const res = await omniFetch("/api/extension/pair", {
        method: "POST",
        body: JSON.stringify({ device_name: "Chrome Browser", extension_version: "1.0.0" }),
      });
      if (res.ok) {
        setPairTokenInfo(await res.json());
        setRefreshTrigger((p) => p + 1);
      }
    } catch {
      setActionMessage({ type: "error", text: "Failed to generate extension pairing token." });
    }
  };

  const handleEnableBrowserPush = async () => {
    if (!pushSupported) return;
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      setActionMessage({ type: "error", text: "Browser notification permission denied." });
      return;
    }
    try {
      await navigator.serviceWorker.register("/sw.js");
      setActionMessage({ type: "success", text: "Browser Service Worker registered for push alerts." });
    } catch {
      setActionMessage({ type: "error", text: "Service Worker registration failed." });
    }
  };

  const handleSaveNotifPrefs = async (updated) => {
    setNotifPrefs(updated);
    await omniFetch("/api/notifications/preferences", {
      method: "PUT",
      body: JSON.stringify(updated),
    }).catch(() => { });
  };



  const filteredThreats = threats.filter((t) => {
    const matchesVector =
      selectedVector === "All" ||
      t.vector?.toLowerCase() === selectedVector.toLowerCase();
    const q = searchQuery.toLowerCase();
    const matchesSearch =
      !q ||
      (t.title || "").toLowerCase().includes(q) ||
      (t.target || "").toLowerCase().includes(q) ||
      (t.id || "").toLowerCase().includes(q) ||
      (t.sha256 || "").toLowerCase().includes(q) ||
      (t.sourcePath || "").toLowerCase().includes(q);
    return matchesVector && matchesSearch;
  });

  const displayedThreats = filteredThreats.slice(0, pageSize);

  const vectorCounts = serverVectorCounts || {
    All: threats.length,
    Web: threats.filter((t) => t.vector?.toLowerCase() === "web").length,
    File: threats.filter((t) => t.vector?.toLowerCase() === "file").length,
    Voice: threats.filter((t) => t.vector?.toLowerCase() === "voice").length,
    Endpoint: threats.filter((t) => t.vector?.toLowerCase() === "endpoint").length,
  };

  const criticalCount = threats.filter(
    (t) => (t.riskScore ?? 0) >= 85 || t.severity === "Critical",
  ).length;
  const filesDetectedCount =
    agentStatus?.files_detected ??
    threats.filter((t) => t.vector?.toLowerCase() === "file").length;
  const filesScannedCount =
    agentStatus?.files_scanned ??
    threats.filter(
      (t) =>
        t.vector?.toLowerCase() === "file" &&
        !["Pending", "Scanning"].includes(t.scan_status || t.status),
    ).length;
  const activeInvestigationsCount = threats.filter(
    (t) => !t.quarantined && (t.acknowledged || t.status === "Investigating"),
  ).length;
  const quarantinedCount = threats.filter(
    (t) => Boolean(t.quarantined) || t.status === "Quarantined" || t.status === "Eradicated",
  ).length;

  const getVectorIcon = (vector) => {
    switch (vector?.toLowerCase()) {
      case "web":
        return <Globe2 size={15} />;
      case "file":
        return <FileSearch size={15} />;
      case "voice":
        return <Mic2 size={15} />;
      case "endpoint":
        return <Monitor size={15} />;
      default:
        return <ShieldAlert size={15} />;
    }
  };

  return (
    <div className="threat-page">
      <div className="threat-container">
        {/* HEADER */}
        <header className="threat-header">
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
              <h2>THREAT INTELLIGENCE CENTER</h2>
              <p>
                Correlated multi-vector telemetry across web, static files,
                voice, and endpoints.
              </p>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <button
              onClick={() => {
                setIsLoading(true);
                setRefreshTrigger((prev) => prev + 1);
              }}
              type="button"
              style={{
                background: "#131722",
                border: "1px solid rgba(255,255,255,0.1)",
                color: "#94a3b8",
                padding: "6px 12px",
                borderRadius: "6px",
                fontSize: "12px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
                cursor: "pointer",
              }}
            >
              <RefreshCw size={13} className={isLoading ? "spin-icon" : ""} />
              <span>Refresh</span>
            </button>
            <div className="threat-header-badges">
              <span className="live-pulse" style={{ background: streamConnected ? "#10b981" : "#f59e0b" }}></span>
              <span>{streamConnected ? "LIVE SENSOR STREAM" : "STREAM RECONNECTING"}</span>
              {lastUpdated && <small style={{ marginLeft: "6px", opacity: 0.7 }}>({lastUpdated})</small>}
            </div>
          </div>
        </header>

        {/* WINDOWS AGENT STATUS & URL RADAR BAR */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
            gap: "14px",
            marginBottom: "18px",
          }}
        >
          <div
            style={{
              background: "var(--bg-card)",
              border: "1px solid var(--border)",
              borderRadius: "10px",
              padding: "14px 16px",
              display: "flex",
              flexDirection: "column",
              gap: "10px",
            }}
          >
            {(() => {
              const displayStatus =
                agentStatus?.display_status ||
                (agentStatus?.is_online ? "Connected" : agentStatus?.installed ? "Disconnected" : "Not Installed");
              const monStatus =
                agentStatus?.monitoring_status ||
                (displayStatus === "Connected" ? "Active" : displayStatus === "Not Installed" ? "Not Installed" : "Stopped");
              const stateColor =
                displayStatus === "Connected"
                  ? "#10b981"
                  : displayStatus === "Standby" || displayStatus === "Connecting"
                    ? "#f59e0b"
                    : displayStatus === "Not Installed"
                      ? "var(--text-secondary)"
                      : "#ef4444";
              const folders = agentStatus?.monitored_folders || [];
              const folderDetails = agentStatus?.folder_details || [];
              const activeCount = agentStatus?.active_folder_count ?? (displayStatus === "Connected" ? folders.length : 0);
              const totalCount = agentStatus?.monitored_folder_count ?? folders.length;
              const formattedHeartbeat = agentStatus?.last_heartbeat_iso
                ? new Date(agentStatus.last_heartbeat_iso).toLocaleString()
                : (agentStatus?.last_heartbeat || "Never");
              const recentEvs = agentStatus?.recent_events || [];

              return (
                <>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "12px", flexWrap: "wrap" }}>
                    <div>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                        <Monitor size={15} style={{ color: stateColor }} />
                        <strong style={{ fontSize: "13.5px", color: "var(--text-primary)" }}>
                          Windows Endpoint Protection:{" "}
                          <span style={{ color: stateColor }}>{displayStatus}</span>
                        </strong>
                      </div>
                      <small style={{ color: "var(--text-secondary)", fontSize: "12px", display: "block" }}>
                        {agentStatus?.installed
                          ? `Device: ${agentStatus.hostname || "Windows PC"} • Monitoring: ${monStatus} (${activeCount}/${totalCount} folders) • Last Heartbeat: ${formattedHeartbeat}`
                          : "No Windows endpoint agent is installed for this account. Install and authorize once to enable continuous folder monitoring."}
                      </small>
                      {agentStatus?.diagnostic_message && (displayStatus !== "Connected" || monStatus !== "Active") && (
                        <small style={{ color: stateColor, fontSize: "11.5px", display: "block", marginTop: "4px" }}>
                          {agentStatus.diagnostic_message}
                        </small>
                      )}
                    </div>

                    <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                      {!agentStatus?.installed ? (
                        <button
                          type="button"
                          onClick={() => handleEnrollLocalAgent(false)}
                          disabled={agentBusy}
                          className="action-btn-secondary"
                          style={{ padding: "6px 12px", fontSize: "12px", fontWeight: 600 }}
                        >
                          {agentBusy ? "Installing..." : "Install Agent"}
                        </button>
                      ) : (
                        <>
                          {(displayStatus === "Disconnected" || displayStatus === "Error") && (
                            <button
                              type="button"
                              className="action-btn-secondary"
                              onClick={handleRestartAgent}
                              disabled={agentBusy}
                              style={{ padding: "6px 12px", fontSize: "12px", fontWeight: 600 }}
                            >
                              {agentBusy ? "Connecting..." : "Retry Connection"}
                            </button>
                          )}
                          <button
                            type="button"
                            className="action-btn-secondary"
                            onClick={handleOpenFoldersModal}
                            style={{ padding: "6px 12px", fontSize: "12px" }}
                          >
                            Manage Monitored Folders
                          </button>
                          <button
                            type="button"
                            className="action-btn-secondary"
                            onClick={() => setShowAgentDetails((prev) => !prev)}
                            style={{ padding: "6px 12px", fontSize: "12px" }}
                          >
                            {showAgentDetails ? "Hide Agent Details" : "View Agent Details"}
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {showAgentDetails && agentStatus?.installed && (
                    <div
                      style={{
                        borderTop: "1px solid var(--border-subtle)",
                        paddingTop: "10px",
                        display: "grid",
                        gap: "8px",
                        fontSize: "12px",
                        color: "var(--text-secondary)",
                      }}
                    >
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "8px" }}>
                        <span><strong>Device ID:</strong> <code>{agentStatus.agent_id}</code></span>
                        <span><strong>Device Name:</strong> {agentStatus.hostname || "Windows PC"}</span>
                        <span><strong>Connection State:</strong> {displayStatus}</span>
                        <span><strong>Monitoring State:</strong> {monStatus}</span>
                        <span><strong>Version:</strong> {agentStatus.version}</span>
                        <span><strong>OS:</strong> {agentStatus.os_info}</span>
                        <span><strong>Last Heartbeat:</strong> {formattedHeartbeat}</span>
                        <span><strong>Last Scan Time:</strong> {agentStatus.last_scan_at ? new Date(agentStatus.last_scan_at).toLocaleString() : "No scans yet"}</span>
                        <span><strong>Last Folder Sync:</strong> {agentStatus.last_sync_at ? new Date(agentStatus.last_sync_at).toLocaleString() : "Pending"}</span>
                      </div>
                      {agentStatus.last_error && (
                        <div style={{ color: "#ef4444", background: "rgba(239, 68, 68, 0.08)", border: "1px solid rgba(239, 68, 68, 0.25)", padding: "6px 10px", borderRadius: "6px" }}>
                          <strong>Agent Error:</strong> {agentStatus.last_error}
                        </div>
                      )}
                      {folderDetails.length > 0 && (
                        <div style={{ display: "grid", gap: "4px" }}>
                          <strong style={{ color: "var(--text-primary)" }}>Monitored Folder Health:</strong>
                          {folderDetails.map((fd) => (
                            <div key={fd.path} style={{ display: "flex", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" }}>
                              <code>{fd.path}</code>
                              <span style={{ color: fd.status === "monitored" ? "#10b981" : fd.status === "unavailable" ? "#ef4444" : "var(--text-secondary)" }}>
                                {fd.status === "monitored" ? "Active" : fd.reason || fd.status}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", paddingTop: "4px" }}>
                        <button type="button" className="action-btn-secondary" onClick={handleToggleAgentPause} disabled={agentBusy} style={{ padding: "5px 10px", fontSize: "11.5px" }}>
                          {displayStatus === "Connected" ? "Pause Monitoring" : "Resume Monitoring"}
                        </button>
                        <button type="button" className="action-btn-secondary" onClick={handleOpenLogs} style={{ padding: "5px 10px", fontSize: "11.5px" }}>
                          View Logs
                        </button>
                        <button type="button" className="action-btn-secondary" onClick={() => handleEnrollLocalAgent(true)} disabled={agentBusy} style={{ padding: "5px 10px", fontSize: "11.5px" }}>
                          Re-authorize Device
                        </button>
                        <button type="button" className="action-btn-secondary" onClick={handleRemoveAgent} disabled={agentBusy} style={{ padding: "5px 10px", fontSize: "11.5px", color: "#ef4444" }}>
                          Remove Agent
                        </button>
                      </div>
                    </div>
                  )}

                  {recentEvs.length > 0 && (
                    <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: "8px", fontSize: "11.5px", color: "var(--text-secondary)" }}>
                      <strong style={{ color: "var(--text-primary)" }}>Recent Endpoint Events ({recentEvs.length}):</strong>{" "}
                      {recentEvs.slice(0, 3).map((ev) => `${ev.file_name} [${ev.event_type}: ${ev.verdict}]`).join(" • ")}
                    </div>
                  )}
                </>
              );
            })()}
          </div>

          {showLogsModal && (
            <div className="modal-overlay" style={{ position: "fixed", inset: 0, zIndex: 1200, display: "flex", alignItems: "center", justifyContent: "center", background: "rgba(0,0,0,0.6)" }}>
              <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", width: "min(760px, 92vw)", maxHeight: "80vh", display: "flex", flexDirection: "column", padding: "18px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
                  <strong style={{ color: "var(--text-primary)" }}>Windows Endpoint Agent Logs</strong>
                  <button type="button" onClick={() => setShowLogsModal(false)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                    <X size={18} />
                  </button>
                </div>
                <pre style={{ flex: 1, overflowY: "auto", background: "var(--bg-main)", border: "1px solid var(--border)", borderRadius: "8px", padding: "12px", fontSize: "11.5px", color: "var(--text-primary)", whiteSpace: "pre-wrap", margin: 0 }}>
                  {agentLogs.length ? agentLogs.join("\n") : "No log entries recorded yet."}
                </pre>
              </div>
            </div>
          )}

          {showFoldersModal && (
            <div className="modal-overlay" style={{ position: "fixed", inset: 0, zIndex: 1200, display: "flex", alignItems: "center", justifyContent: "center", background: "rgba(0,0,0,0.6)" }}>
              <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", width: "min(560px, 92vw)", padding: "18px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
                  <strong style={{ color: "var(--text-primary)" }}>Configure Monitored Folders (One per line)</strong>
                  <button type="button" onClick={() => setShowFoldersModal(false)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                    <X size={18} />
                  </button>
                </div>
                <textarea
                  rows={5}
                  value={foldersInput}
                  onChange={(e) => setFoldersInput(e.target.value)}
                  style={{ width: "100%", background: "var(--bg-main)", border: "1px solid var(--border)", borderRadius: "8px", padding: "10px", color: "var(--text-primary)", fontSize: "12.5px", marginBottom: "12px" }}
                />
                <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px" }}>
                  <button type="button" className="action-btn-secondary" onClick={() => setShowFoldersModal(false)}>Cancel</button>
                  <button type="button" className="action-btn-secondary" onClick={handleSaveFolders} disabled={agentBusy}>Save Folders</button>
                </div>
              </div>
            </div>
          )}

          <div
            style={{
              background: "var(--bg-card)",
              border: "1px solid var(--border)",
              borderRadius: "10px",
              padding: "14px 16px",
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
              gap: "12px",
              alignItems: "center",
            }}
          >
            <div>
              <small style={{ color: "var(--text-secondary)", fontSize: "11px", display: "block" }}>Monitoring Status</small>
              <strong style={{ color: agentStatus?.is_online ? "#10b981" : "#f59e0b", fontSize: "13.5px" }}>
                {agentStatus?.monitoring_status || (agentStatus?.installed ? "Stopped" : "Not Installed")}
              </strong>
            </div>
            <div>
              <small style={{ color: "var(--text-secondary)", fontSize: "11px", display: "block" }}>Monitored Folders</small>
              <strong style={{ color: "var(--text-primary)", fontSize: "13.5px" }}>
                {agentStatus?.active_folder_count ?? 0} / {agentStatus?.monitored_folder_count ?? 0}
              </strong>
            </div>
            <div>
              <small style={{ color: "var(--text-secondary)", fontSize: "11px", display: "block" }}>Files Detected</small>
              <strong style={{ color: "var(--text-primary)", fontSize: "13.5px" }}>
                {filesDetectedCount}
              </strong>
            </div>
            <div>
              <small style={{ color: "var(--text-secondary)", fontSize: "11px", display: "block" }}>Files Scanned</small>
              <strong style={{ color: "var(--text-primary)", fontSize: "13.5px" }}>
                {filesScannedCount}
              </strong>
            </div>
            <div>
              <small style={{ color: "var(--text-secondary)", fontSize: "11px", display: "block" }}>Threats Detected</small>
              <strong style={{ color: (agentStatus?.threats_detected ?? 0) > 0 ? "#ef4444" : "#10b981", fontSize: "13.5px" }}>
                {agentStatus?.threats_detected ?? 0}
              </strong>
            </div>
          </div>
        </div>

        {/* SECURITY HEALTH SCORE & ECOSYSTEM TABS */}
        {overview && (
          <div
            style={{
              background: "#131722",
              border: "1px solid rgba(255,255,255,0.08)",
              borderRadius: "10px",
              padding: "12px 16px",
              marginBottom: "16px",
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
              <strong style={{ color: "#f8fafc", fontSize: "13px" }}>
                Security Health: {overview.security_health_score}/100
              </strong>
              <span style={{ fontSize: "11.5px", color: "#94a3b8" }}>
                Active Incidents: {overview.active_incidents} • Resolved: {overview.resolved_incidents} • Agents Online: {overview.online_agents_count} • Extensions: {overview.paired_extensions_count}
              </span>
            </div>
            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
              {[
                { key: "feed", label: "Live Feed" },
                { key: "incidents", label: `Incidents (${incidents.length})` },
                { key: "devices", label: "Devices & Chrome" },
                { key: "notifications", label: "Notifications & Push" },
              ].map((tab) => (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => setActiveTab(tab.key)}
                  style={{
                    background: activeTab === tab.key ? "#dc2626" : "#0b0f17",
                    color: activeTab === tab.key ? "#fff" : "#cbd5e1",
                    border: "1px solid rgba(255,255,255,0.12)",
                    borderRadius: "6px",
                    padding: "5px 10px",
                    fontSize: "12px",
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {activeTab === "incidents" && (
          <div style={{ background: "#131722", border: "1px solid rgba(255,255,255,0.08)", borderRadius: "10px", padding: "16px", marginBottom: "18px" }}>
            <h3 style={{ margin: "0 0 12px", fontSize: "15px", color: "#f1f5f9" }}>Security Incident Management</h3>
            {incidents.length === 0 ? (
              <p style={{ color: "#94a3b8", fontSize: "13px", margin: 0 }}>No active or historical incidents recorded yet.</p>
            ) : (
              <div style={{ display: "grid", gap: "10px" }}>
                {incidents.map((inc) => (
                  <div key={inc.id} style={{ background: "#0b0f17", border: "1px solid rgba(255,255,255,0.08)", borderRadius: "8px", padding: "12px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                      <div>
                        <strong style={{ color: "#f8fafc", fontSize: "13px" }}>{inc.incident_uid} — {inc.title}</strong>
                        <div style={{ fontSize: "11.5px", color: "#94a3b8", marginTop: "3px" }}>
                          {inc.source_module} • {inc.severity} (Risk {inc.risk_score}/100) • Status: <strong>{inc.status.toUpperCase()}</strong>
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                        {["investigating", "contained", "resolved", "false_positive"].map((st) => (
                          <button
                            key={st}
                            type="button"
                            onClick={() => handleIncidentStatus(inc.id, st)}
                            style={{
                              background: inc.status === st ? "#dc2626" : "var(--bg-slate-btn)",
                              color: "#e2e8f0",
                              border: "none",
                              borderRadius: "5px",
                              padding: "4px 8px",
                              fontSize: "11px",
                              cursor: "pointer",
                            }}
                          >
                            {st.replace("_", " ")}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
            <Pagination
              page={incPage}
              pageSize={incPageSize}
              total={incTotal}
              totalPages={incTotalPages}
              loading={isLoading}
              onPageChange={(nextPage) => setIncPage(nextPage)}
              onPageSizeChange={(nextSize) => {
                setIncPageSize(nextSize);
                setIncPage(1);
              }}
            />
          </div>
        )}

        {activeTab === "devices" && (
          <div style={{ background: "#131722", border: "1px solid rgba(255,255,255,0.08)", borderRadius: "10px", padding: "16px", marginBottom: "18px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
              <h3 style={{ margin: 0, fontSize: "15px", color: "#f1f5f9" }}>Registered Devices &amp; Chrome Extension</h3>
              <button type="button" onClick={handlePairExtension} className="action-btn-secondary" style={{ padding: "6px 12px", fontSize: "12px" }}>
                Pair Chrome Extension
              </button>
            </div>
            {pairTokenInfo && (
              <div style={{ background: "rgba(16,185,129,0.1)", border: "1px solid #10b981", borderRadius: "8px", padding: "10px 12px", marginBottom: "12px", fontSize: "12px", color: "#a7f3d0" }}>
                <strong>New Extension Pairing Token (copy once):</strong> <code>{pairTokenInfo.pairing_token}</code>
              </div>
            )}
            <div style={{ fontSize: "12.5px", color: "#cbd5e1", display: "grid", gap: "8px" }}>
              <div><strong>Endpoint Agents ({devices.endpoint_agents.length}):</strong> {devices.endpoint_agents.map((a) => `${a.hostname} (${a.status})`).join(", ") || "None"}</div>
              <div><strong>Chrome Extensions ({devices.browser_extensions.length}):</strong> {devices.browser_extensions.map((e) => `${e.device_name} [${e.status}]`).join(", ") || "None"}</div>
            </div>
          </div>
        )}

        {activeTab === "notifications" && notifPrefs && (
          <div style={{ background: "#131722", border: "1px solid rgba(255,255,255,0.08)", borderRadius: "10px", padding: "16px", marginBottom: "18px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
              <h3 style={{ margin: 0, fontSize: "15px", color: "#f1f5f9" }}>Multi-Channel Notification Preferences</h3>
              {pushSupported && (
                <button type="button" onClick={handleEnableBrowserPush} className="action-btn-secondary" style={{ padding: "6px 12px", fontSize: "12px" }}>
                  Enable Browser Push
                </button>
              )}
            </div>
            <div style={{ display: "flex", gap: "16px", flexWrap: "wrap", fontSize: "13px", color: "#cbd5e1" }}>
              {[
                { key: "in_app_enabled", label: "In-App Alerts" },
                { key: "browser_push_enabled", label: "Browser Push" },
                { key: "email_enabled", label: "Email Alerts" },
                { key: "desktop_enabled", label: "Windows Desktop Alerts" },
                { key: "notify_safe_files", label: "Notify on Safe / Clean File Scans" },
              ].map((ch) => (
                <label key={ch.key} style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={Boolean(notifPrefs[ch.key])}
                    onChange={(e) => handleSaveNotifPrefs({ ...notifPrefs, [ch.key]: e.target.checked })}
                  />
                  <span>{ch.label}</span>
                </label>
              ))}
            </div>
          </div>
        )}

        {/* COMPACT CLICKABLE METRICS ROW */}
        <div className="threat-stats-grid">
          {[
            { id: "critical", label: "Critical Threats", val: String(criticalCount).padStart(2, "0"), cls: "text-red", sub: "Score ≥ 85/100" },
            { id: "detected", label: "Files Detected", val: String(filesDetectedCount).padStart(2, "0"), color: "#38bdf8", sub: "Folder events" },
            { id: "scanned", label: "Files Scanned", val: String(filesScannedCount).padStart(2, "0"), cls: "text-green", sub: "Static & AV checks" },
            { id: "investigations", label: "Active Investigations", val: String(activeInvestigationsCount).padStart(2, "0"), cls: "text-yellow", sub: "Marked for review" },
            { id: "quarantined", label: "Mitigated / Quarantined", val: String(quarantineRecords.filter((q) => q.status === "quarantined").length || quarantinedCount).padStart(2, "0"), cls: "text-green", sub: "Vault isolation" },
            { id: "correlation", label: "Correlation Engine", val: streamConnected ? "Active" : "Reconnecting", color: streamConnected ? "#10b981" : "#f59e0b", sub: lastUpdated ? `Last: ${lastUpdated}` : "Live SSE" },
          ].map((card) => (
            <div
              key={card.id}
              className={`threat-stat-card clickable ${activeStatDetail === card.id ? "active" : ""}`}
              onClick={() => setActiveStatDetail((prev) => (prev === card.id ? null : card.id))}
              title="Click to inspect actual records"
            >
              <span>{card.label}</span>
              <h3 className={card.cls || ""} style={card.color ? { color: card.color } : undefined}>{card.val}</h3>
              <small>{card.sub}</small>
            </div>
          ))}
        </div>

        {/* EXPANDABLE STATISTIC DETAIL PANEL (ACTUAL DB RECORDS) */}
        {activeStatDetail && (
          <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "10px", padding: "12px 14px", marginBottom: "16px", fontSize: "12px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
              <strong style={{ color: "var(--text-primary)" }}>
                {activeStatDetail === "critical" && "Critical Threat Records"}
                {activeStatDetail === "detected" && "Detected Monitored Folder Files"}
                {activeStatDetail === "scanned" && "Recently Scanned Files"}
                {activeStatDetail === "investigations" && "Active Investigations"}
                {activeStatDetail === "quarantined" && "Quarantined Files in Vault"}
                {activeStatDetail === "correlation" && "Correlation Engine & Action History"}
              </strong>
              <button type="button" onClick={() => setActiveStatDetail(null)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                <X size={15} />
              </button>
            </div>
            {activeStatDetail === "critical" && (
              <div style={{ display: "grid", gap: "4px" }}>
                {threats.filter((t) => (t.riskScore ?? 0) >= 85 || t.severity === "Critical").slice(0, 8).map((t) => (
                  <div key={t.id} style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>{t.target}</span>
                    <span style={{ color: "#ef4444" }}>{t.riskScore}/100 • {t.detectedAt}</span>
                  </div>
                ))}
                {criticalCount === 0 && <span style={{ color: "var(--text-secondary)" }}>No critical threats recorded.</span>}
              </div>
            )}
            {activeStatDetail === "detected" && (
              <div style={{ display: "grid", gap: "4px" }}>
                {threats.filter((t) => t.vector?.toLowerCase() === "file").slice(0, 8).map((t) => (
                  <div key={t.id} style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{t.target}</span>
                    <span style={{ color: "var(--text-secondary)" }}>{t.sourcePath || "Monitored folder"} • {t.detectedAt}</span>
                  </div>
                ))}
              </div>
            )}
            {activeStatDetail === "scanned" && (
              <div style={{ display: "grid", gap: "4px" }}>
                {threats.filter((t) => t.vector?.toLowerCase() === "file" && !["Pending", "Scanning"].includes(t.scan_status || t.status)).slice(0, 8).map((t) => (
                  <div key={t.id} style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{t.target}</span>
                    <span style={{ color: "#10b981" }}>{t.verdict} ({t.riskScore}/100) • {t.detectedAt}</span>
                  </div>
                ))}
              </div>
            )}
            {activeStatDetail === "investigations" && (
              <div style={{ display: "grid", gap: "4px" }}>
                {incidents.slice(0, 8).map((inc) => (
                  <div key={inc.id} style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span><code>{inc.incident_uid}</code> — {inc.affected_target || inc.title}</span>
                    <span style={{ color: "#f59e0b" }}>{inc.status.toUpperCase()}</span>
                  </div>
                ))}
                {incidents.length === 0 && <span style={{ color: "var(--text-secondary)" }}>No active investigations.</span>}
              </div>
            )}
            {activeStatDetail === "quarantined" && (
              <div style={{ display: "grid", gap: "6px" }}>
                {quarantineRecords.filter((q) => q.status === "quarantined").slice(0, 8).map((q) => (
                  <div key={q.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                    <span><strong>{q.file_name}</strong> ({q.original_path}) • {q.quarantined_at ? new Date(q.quarantined_at).toLocaleString() : ""}</span>
                    <button type="button" disabled={actionBusy} onClick={() => handleRestoreQuarantined(q)} className="action-btn-secondary" style={{ padding: "3px 8px", fontSize: "11px" }}>
                      Restore
                    </button>
                  </div>
                ))}
                {quarantineRecords.filter((q) => q.status === "quarantined").length === 0 && <span style={{ color: "var(--text-secondary)" }}>No files currently in quarantine vault.</span>}
              </div>
            )}
            {activeStatDetail === "correlation" && (
              <div style={{ display: "grid", gap: "6px" }}>
                <div>Stream: <strong>{streamConnected ? "Connected" : "Reconnecting"}</strong> | Last Event: {agentStatus?.last_event_at ? new Date(agentStatus.last_event_at).toLocaleString() : (lastUpdated || "None")} | Error: {agentStatus?.last_error || "None"}</div>
                {actionHistory.slice(0, 5).map((a) => (
                  <div key={a.id} style={{ color: "var(--text-secondary)" }}>
                    • [{a.status}] {a.title} ({a.user}) — {a.timestamp ? new Date(a.timestamp).toLocaleString() : ""}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* QUARANTINE CONFIRMATION MODAL */}
        {quarantineConfirmThreat && (
          <div className="modal-overlay" style={{ position: "fixed", inset: 0, zIndex: 1300, display: "flex", alignItems: "center", justifyContent: "center", background: "rgba(0,0,0,0.65)" }}>
            <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: "12px", width: "min(480px, 92vw)", padding: "18px", display: "grid", gap: "10px" }}>
              <strong style={{ color: "#ef4444", fontSize: "15px" }}>Confirm Immediate Quarantine</strong>
              <div style={{ fontSize: "12.5px", color: "var(--text-secondary)", display: "grid", gap: "4px" }}>
                <div><strong>File Name:</strong> {quarantineConfirmThreat.target}</div>
                <div><strong>Original Path:</strong> <code>{quarantineConfirmThreat.sourcePath || "Monitored Folder"}</code></div>
                <div><strong>Classification:</strong> {quarantineConfirmThreat.verdict || quarantineConfirmThreat.severity} ({quarantineConfirmThreat.riskScore}/100)</div>
                <div><strong>Reason:</strong> {quarantineConfirmThreat.detection_reason || quarantineConfirmThreat.aiSummary}</div>
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "6px" }}>
                <button type="button" className="action-btn-secondary" onClick={() => setQuarantineConfirmThreat(null)} disabled={actionBusy}>Cancel</button>
                <button type="button" className="action-btn-danger" onClick={() => executeContainment(quarantineConfirmThreat, "quarantine")} disabled={actionBusy}>
                  {actionBusy ? "Quarantining..." : "Confirm Quarantine"}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ACTION STATUS BANNER */}
        {actionMessage && (
          <div
            style={{
              padding: "10px 16px",
              marginBottom: "16px",
              borderRadius: "6px",
              background:
                actionMessage.type === "success"
                  ? "rgba(16,185,129,0.15)"
                  : "rgba(56,189,248,0.15)",
              border: `1px solid ${actionMessage.type === "success" ? "#10b981" : "#38bdf8"}`,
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
                color: actionMessage.type === "success" ? "#10b981" : "#38bdf8",
              }}
            />
            <span>{actionMessage.text}</span>
          </div>
        )}

        {/* CONTROLS */}
        <div className="threat-controls">
          <div className="vector-filter-pills">
            {["All", "Web", "File", "Voice", "Endpoint"].map((v) => (
              <button
                key={v}
                type="button"
                className={`filter-pill ${selectedVector === v ? "active" : ""}`}
                onClick={() => {
                  setSelectedVector(v);
                  setPage(1);
                }}
              >
                {v === "All" ? `All Vectors (${vectorCounts.All})` : `${v} (${vectorCounts[v] ?? 0})`}
              </button>
            ))}
          </div>

          <div className="threat-search">
            <Search size={15} />
            <input
              type="text"
              placeholder="Search threat ID, URL, file, hash..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
            />
          </div>
        </div>

        {/* MAIN SPLIT VIEW */}
        <div className="threat-split-layout">
          {/* THREATS LIST */}
          <div className="threats-list-pane">
            {displayedThreats.length > 0 ? (
              displayedThreats.map((t) => (
                <div
                  key={t.id}
                  className={`threat-item-card ${selectedThreat?.id === t.id ? "active" : ""}`}
                  onClick={() => setSelectedThreat(t)}
                >
                  <div className="threat-card-top">
                    <span
                      className={`vector-tag tag-${t.vector.toLowerCase()}`}
                    >
                      {getVectorIcon(t.vector)} {t.vector}
                    </span>
                    <span
                      className={`severity-badge sev-${t.severity.toLowerCase()}`}
                    >
                      {t.severity}
                    </span>
                  </div>

                  <h4>{t.title}</h4>
                  <code className="target-snippet">{t.target}</code>

                  <div className="threat-card-bottom">
                    <span>{t.id}</span>
                    <span>•</span>
                    <span>
                      <Clock size={12} /> {t.detectedAt}
                    </span>
                    <span className="risk-tag">Risk: {t.riskScore}/100</span>
                  </div>
                </div>
              ))
            ) : (
              <div
                style={{
                  background: "#0d0f14",
                  border: "1px dashed rgba(255,255,255,0.12)",
                  borderRadius: "10px",
                  padding: "45px 20px",
                  textAlign: "center",
                  color: "#64748b",
                }}
              >
                <ShieldAlert
                  size={36}
                  style={{
                    margin: "0 auto 12px",
                    opacity: 0.5,
                    color: "#10b981",
                  }}
                />
                <h4
                  style={{
                    color: "var(--text-primary)",
                    margin: "0 0 6px",
                    fontSize: "15px",
                  }}
                >
                  {selectedVector === "All" || selectedVector === "File"
                    ? "No file activity detected yet"
                    : `No ${selectedVector} events recorded yet`}
                </h4>
                <p
                  style={{
                    fontSize: "12.5px",
                    margin: "0 0 16px",
                    maxWidth: "340px",
                    marginLeft: "auto",
                    marginRight: "auto",
                  }}
                >
                  {selectedVector === "All" || selectedVector === "File"
                    ? "Downloaded or modified files in monitored folders will appear here automatically."
                    : `No real ${selectedVector} protection events have been recorded for this account.`}
                </p>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "center",
                    gap: "10px",
                  }}
                >
                  {selectedVector !== "All" && (
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedVector("All");
                        setSelectedThreat(threats[0] || null);
                      }}
                      style={{
                        background: "#171b26",
                        border: "1px solid rgba(255,255,255,0.15)",
                        color: "#fff",
                        padding: "8px 14px",
                        borderRadius: "6px",
                        fontSize: "12px",
                        cursor: "pointer",
                      }}
                    >
                      Show All Vectors
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => navigate("/file-protection")}
                    style={{
                      background: "#d62d2d",
                      border: "none",
                      color: "#fff",
                      padding: "8px 16px",
                      borderRadius: "6px",
                      fontSize: "12px",
                      cursor: "pointer",
                      fontWeight: "600",
                    }}
                  >
                    Scan Inbound File
                  </button>
                </div>
              </div>
            )}
            <Pagination
              page={page}
              pageSize={pageSize}
              total={totalEvents}
              totalPages={totalPages}
              loading={isLoading}
              onPageChange={(nextPage) => setPage(nextPage)}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize);
                setPage(1);
              }}
            />
          </div>

          {/* DETAIL INSPECTION DRAWER */}
          <div className="threat-detail-pane">
            {selectedThreat ? (
              <div className="detail-card">
                <div className="detail-header">
                  <div>
                    <span className="detail-id">{selectedThreat.id}</span>
                    <h3>{selectedThreat.title}</h3>
                  </div>
                  <span
                    className={`status-pill status-${selectedThreat.status.toLowerCase()}`}
                  >
                    {selectedThreat.status}
                  </span>
                </div>

                <div className="detail-section">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                    }}
                  >
                    <label>TARGET ARTIFACT</label>
                    {selectedThreat.target.includes(".") && (
                      <a
                        href={
                          selectedThreat.target.startsWith("http")
                            ? selectedThreat.target
                            : `https://${selectedThreat.target}`
                        }
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: "4px",
                          color: "#60a5fa",
                          fontSize: "11px",
                          textDecoration: "none",
                        }}
                        title="External Investigation View"
                      >
                        <span>Investigate</span>
                        <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                  <pre
                    className="target-code-box"
                    style={{
                      fontSize: "14px",
                      fontWeight: "600",
                      color: "#f87171",
                    }}
                  >
                    {selectedThreat.target}
                  </pre>
                </div>

                <div className="detail-section">
                  <label>FILE &amp; ENDPOINT TELEMETRY</label>
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                      gap: "8px",
                      fontSize: "12px",
                      color: "var(--text-secondary)",
                      background: "var(--bg-main)",
                      border: "1px solid var(--border)",
                      borderRadius: "8px",
                      padding: "10px 12px",
                    }}
                  >
                    <span><strong>Event ID:</strong> <code>{selectedThreat.event_id || selectedThreat.id}</code></span>
                    <span><strong>File Name:</strong> {selectedThreat.file_name || selectedThreat.target}</span>
                    <span><strong>Device:</strong> {selectedThreat.device_name || "Local Host"}</span>
                    <span><strong>Scan Status:</strong> {selectedThreat.scan_status || selectedThreat.status}</span>
                    <span><strong>Classification:</strong> {selectedThreat.threat_classification || selectedThreat.verdict || "Pending"}</span>
                    <span><strong>Risk Score:</strong> {(selectedThreat.scan_status === "Scanning" || selectedThreat.scan_status === "Pending") ? "Pending" : `${selectedThreat.riskScore ?? 0}/100`}</span>
                    <span><strong>File Size:</strong> {selectedThreat.file_size ? `${selectedThreat.file_size} bytes` : "N/A"}</span>
                    <span><strong>File Type:</strong> {selectedThreat.file_type || "unknown"}</span>
                    <span style={{ gridColumn: "1 / -1", wordBreak: "break-all" }}><strong>Location:</strong> <code>{selectedThreat.sourcePath || selectedThreat.source_path || selectedThreat.target}</code></span>
                    <span style={{ gridColumn: "1 / -1", wordBreak: "break-all" }}><strong>SHA-256:</strong> <code>{selectedThreat.sha256 || "Pending"}</code></span>
                    <span style={{ gridColumn: "1 / -1" }}><strong>Detection Reason:</strong> {selectedThreat.detection_reason || selectedThreat.aiSummary}</span>
                    <span><strong>Timestamp:</strong> {selectedThreat.detectedAt}</span>
                  </div>
                </div>

                {(selectedThreat.aiSummary || selectedThreat.recommendation) && (
                  <div className="detail-section">
                    <label>SCAN SUMMARY &amp; RECOMMENDATION</label>
                    {selectedThreat.aiSummary && (
                      <p className="ai-explanation-box" style={{ marginBottom: selectedThreat.recommendation ? "8px" : 0 }}>
                        {selectedThreat.aiSummary}
                      </p>
                    )}
                    {selectedThreat.recommendation && (
                      <p className="ai-explanation-box">
                        {selectedThreat.recommendation}
                      </p>
                    )}
                  </div>
                )}

                <div className="detail-actions">
                  {selectedThreat.scan_id && (
                    <button
                      type="button"
                      className="action-btn-secondary"
                      style={{
                        borderColor: "rgba(56, 189, 248, 0.45)",
                        color: "#38bdf8",
                      }}
                      onClick={() => navigate(`/reports/scan/${selectedThreat.scan_id}`)}
                    >
                      <FileText size={14} style={{ marginRight: "6px" }} />
                      View Report
                    </button>
                  )}
                  <button
                    type="button"
                    className="action-btn-danger"
                    onClick={() =>
                      handleContainment(selectedThreat, "quarantine")
                    }
                  >
                    <Lock size={14} style={{ marginRight: "6px" }} />
                    Enforce Immediate Quarantine
                  </button>
                  <button
                    type="button"
                    className="action-btn-secondary"
                    onClick={() => handleAcknowledge(selectedThreat)}
                  >
                    <CheckCircle size={14} style={{ marginRight: "6px" }} />
                    {selectedThreat.acknowledged ? "Acknowledged" : "Mark Reviewed"}
                  </button>
                  <button
                    type="button"
                    className="action-btn-secondary"
                    onClick={() => handleContainment(selectedThreat, "archive")}
                  >
                    <Archive size={14} style={{ marginRight: "6px" }} />
                    Archive to Evidence Vault
                  </button>
                  <button
                    type="button"
                    style={{
                      background: "#171b26",
                      border: "1px solid rgba(255,255,255,0.12)",
                      color: "#cbd5e1",
                      padding: "9px 14px",
                      borderRadius: "6px",
                      fontSize: "12px",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                    }}
                    onClick={() => {
                      openCopilot(
                        `Explain the threat vector for: ${selectedThreat.title} (${selectedThreat.target}). What are the immediate response steps?`,
                      );
                    }}
                  >
                    <Bot size={14} style={{ color: "#ef4444" }} />
                    Ask Copilot About Threat
                  </button>
                </div>
              </div>
            ) : (
              <div className="empty-selection">
                <AlertTriangle
                  size={32}
                  style={{ opacity: 0.4, marginBottom: "8px" }}
                />
                <p style={{ margin: 0, fontSize: "13px" }}>
                  Select any threat from the list to inspect forensic telemetry.
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default ThreatCenter;
