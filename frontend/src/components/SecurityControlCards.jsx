import { useState, useEffect } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Server,
  RefreshCw,
  CheckCircle2,
  Power,
  Clock,
} from "lucide-react";
import PasswordVerificationModal from "./PasswordVerificationModal";
import { API_BASE } from "../services/api";

// Helper for status badge styling
function getStatusBadge(status) {
  switch (status) {
    case "ACTIVE":
      return {
        label: "ONLINE / ACTIVE",
        color: "#39d353",
        bg: "rgba(57, 211, 83, 0.15)",
        border: "rgba(57, 211, 83, 0.35)",
        dot: true,
      };
    case "INACTIVE":
      return {
        label: "STANDBY / INACTIVE",
        color: "#a7abb3",
        bg: "rgba(255, 255, 255, 0.06)",
        border: "rgba(255, 255, 255, 0.15)",
        dot: false,
      };
    case "STARTING":
    case "STOPPING":
      return {
        label: status,
        color: "#f5a524",
        bg: "rgba(245, 165, 36, 0.15)",
        border: "rgba(245, 165, 36, 0.35)",
        dot: false,
        spinner: true,
      };
    case "BLOCKED_BY_POLICY":
      return {
        label: "BLOCKED BY ADMIN POLICY",
        color: "#f5a524",
        bg: "rgba(245, 165, 36, 0.15)",
        border: "rgba(245, 165, 36, 0.35)",
        dot: false,
      };
    case "PERMISSION_DENIED":
      return {
        label: "PERMISSION RESTRICTED",
        color: "#ff4444",
        bg: "rgba(255, 68, 68, 0.15)",
        border: "rgba(255, 68, 68, 0.35)",
        dot: false,
      };
    case "SERVICE_UNAVAILABLE":
      return {
        label: "SERVICE UNAVAILABLE",
        color: "#ff4444",
        bg: "rgba(255, 68, 68, 0.15)",
        border: "rgba(255, 68, 68, 0.35)",
        dot: false,
      };
    case "UNSUPPORTED":
      return {
        label: "PLATFORM UNSUPPORTED",
        color: "#6f737c",
        bg: "rgba(255, 255, 255, 0.05)",
        border: "rgba(255, 255, 255, 0.1)",
        dot: false,
      };
    default:
      return {
        label: status || "UNKNOWN",
        color: "#a7abb3",
        bg: "rgba(255, 255, 255, 0.05)",
        border: "rgba(255, 255, 255, 0.1)",
        dot: false,
      };
  }
}

// =========================================================================
// SYSTEM PROTECTION CARD COMPONENT
// =========================================================================
export function SystemProtectionCard({ onStatusUpdate }) {
  const [data, setData] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isActionPending, setIsActionPending] = useState(false);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState("enable");
  const [modalError, setModalError] = useState(null);
  const [feedbackBanner, setFeedbackBanner] = useState(null);

  const currentUser = (() => {
    try {
      return JSON.parse(localStorage.getItem("omniUser")) || {};
    } catch {
      return {};
    }
  })();

  const fetchStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/protection/status`);
      if (res.ok) {
        const json = await res.json();
        setData(json.data);
        setPolicy(json.policy);
        if (onStatusUpdate) onStatusUpdate(json.data);
      }
    } catch (err) {
      console.warn("Failed to fetch system protection status:", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    Promise.resolve().then(fetchStatus);
    const interval = setInterval(fetchStatus, 8000);
    return () => clearInterval(interval);
  }, []);

  const handleToggleClick = () => {
    setModalError(null);
    const nextState = data?.enabled ? "disable" : "enable";
    setPendingAction(nextState);
    setIsModalOpen(true);
  };

  const handleConfirmReauth = async (password) => {
    setIsActionPending(true);
    setModalError(null);

    try {
      const res = await fetch(`${API_BASE}/api/protection/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: pendingAction,
          password: password,
          actor_email: currentUser.email || "operator@omni-guard.local",
          reason: `Operator requested ${pendingAction} via Dashboard`,
        }),
      });

      const respJson = await res.json();

      if (!res.ok) {
        throw new Error(respJson.detail || respJson.message || "Failed to execute protection action.");
      }

      // Success
      setData(respJson.data);
      if (respJson.policy) setPolicy(respJson.policy);
      setIsModalOpen(false);

      setFeedbackBanner({
        type: "success",
        message: respJson.message || `System Protection successfully ${pendingAction}d.`,
      });
      setTimeout(() => setFeedbackBanner(null), 5000);

      if (onStatusUpdate) onStatusUpdate(respJson.data);
    } catch (err) {
      setModalError(err.message || "Authentication failed.");
    } finally {
      setIsActionPending(false);
    }
  };

  const badge = getStatusBadge(data?.status || "INACTIVE");
  const isPolicyBlocked = policy?.user_toggle_allowed === false;

  return (
    <div
      style={{
        backgroundColor: "var(--bg-card)",
        border: "1px solid var(--border)",
        borderRadius: "12px",
        padding: "20px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        boxShadow: "0 4px 20px rgba(0,0,0,0.08)",
        position: "relative",
      }}
    >
      {/* Header */}
      <div>
        <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", marginBottom: "14px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <div
              style={{
                width: "40px",
                height: "40px",
                borderRadius: "10px",
                backgroundColor: data?.enabled ? "rgba(57, 211, 83, 0.12)" : "rgba(214, 45, 45, 0.12)",
                border: `1px solid ${data?.enabled ? "rgba(57, 211, 83, 0.3)" : "rgba(214, 45, 45, 0.3)"}`,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: data?.enabled ? "#39d353" : "#ff4444",
              }}
            >
              {data?.enabled ? <ShieldCheck size={22} /> : <ShieldAlert size={22} />}
            </div>
            <div>
              <h4 style={{ margin: 0, fontSize: "15px", fontWeight: "700", color: "#f5f5f5" }}>
                System Protection
              </h4>
              <small style={{ color: "#a7abb3", fontSize: "11px" }}>
                Windows Host Firewall & Scoped Filter
              </small>
            </div>
          </div>

          {/* Refresh Button */}
          <button
            type="button"
            onClick={fetchStatus}
            title="Poll fresh OS firewall state"
            style={{
              background: "transparent",
              border: "none",
              color: "#6f737c",
              cursor: "pointer",
              padding: "4px",
              display: "flex",
              alignItems: "center",
            }}
          >
            <RefreshCw size={14} className={isLoading ? "spin-icon" : ""} />
          </button>
        </div>

        {/* Status Badge & OS State */}
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "12px" }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "4px 10px",
              borderRadius: "20px",
              fontSize: "11px",
              fontWeight: "700",
              backgroundColor: badge.bg,
              border: `1px solid ${badge.border}`,
              color: badge.color,
              letterSpacing: "0.4px",
            }}
          >
            {badge.dot && (
              <span
                style={{
                  width: "7px",
                  height: "7px",
                  borderRadius: "50%",
                  backgroundColor: badge.color,
                  boxShadow: `0 0 8px ${badge.color}`,
                }}
              />
            )}
            {badge.spinner && <RefreshCw size={10} className="spin-icon" />}
            {badge.label}
          </span>

          <span style={{ fontSize: "11px", color: "#a7abb3" }}>
            {data?.service_state === "RUNNING" ? "MPS-SVC Running" : data?.service_state || "Inspecting..."}
          </span>
        </div>

        {/* Feature Specific Telemetry */}
        <div
          style={{
            backgroundColor: "var(--bg-surface-deep)",
            borderRadius: "8px",
            padding: "10px 12px",
            fontSize: "11.5px",
            color: "#a7abb3",
            display: "flex",
            flexDirection: "column",
            gap: "5px",
            marginBottom: "14px",
            border: "1px solid rgba(255,255,255,0.04)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Host Platform:</span>
            <strong style={{ color: "#f5f5f5" }}>{data?.os_platform || "Windows Host"}</strong>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Privilege Level:</span>
            <strong style={{ color: data?.elevation_present ? "#39d353" : "#f5a524" }}>
              {data?.elevation || "Standard User"}
            </strong>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Scoped Rule Namespace:</span>
            <span style={{ color: "#38bdf8", fontFamily: "monospace" }}>{data?.rule_name || "OMNI-GUARD-FILTER"}</span>
          </div>
        </div>

        {/* Short Security Explanation / Last Action Result */}
        <p style={{ margin: "0 0 14px 0", fontSize: "11.5px", color: "#a7abb3", lineHeight: "1.4" }}>
          {data?.last_action_result ||
            "Applies a strictly isolated inbound attack vector filter (SMB 445, NetBIOS) without flushing native rules."}
        </p>
      </div>

      {/* Feedback Banner */}
      {feedbackBanner && (
        <div
          style={{
            padding: "8px 10px",
            borderRadius: "6px",
            backgroundColor: "rgba(57, 211, 83, 0.15)",
            border: "1px solid rgba(57, 211, 83, 0.35)",
            color: "#39d353",
            fontSize: "11.5px",
            marginBottom: "12px",
            display: "flex",
            alignItems: "center",
            gap: "6px",
          }}
        >
          <CheckCircle2 size={14} />
          <span>{feedbackBanner.message}</span>
        </div>
      )}

      {/* Bottom Row: Last Change & Action Button */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          borderTop: "1px solid #292c33",
          paddingTop: "12px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "5px", color: "#6f737c", fontSize: "10.5px" }}>
          <Clock size={12} />
          <span>Updated: {data?.last_change ? data.last_change.split(" ")[1] || data.last_change : "Active"}</span>
        </div>

        <button
          type="button"
          onClick={handleToggleClick}
          disabled={isLoading || isPolicyBlocked}
          title={isPolicyBlocked ? "Restricted by Administrator Policy" : "Toggle System Protection"}
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            backgroundColor: data?.enabled
              ? "rgba(255, 68, 68, 0.12)"
              : "rgba(57, 211, 83, 0.12)",
            border: `1px solid ${
              data?.enabled ? "rgba(255, 68, 68, 0.4)" : "rgba(57, 211, 83, 0.4)"
            }`,
            color: data?.enabled ? "#ff4444" : "#39d353",
            padding: "6px 14px",
            borderRadius: "6px",
            fontSize: "12px",
            fontWeight: "700",
            cursor: isLoading || isPolicyBlocked ? "not-allowed" : "pointer",
            opacity: isPolicyBlocked ? 0.5 : 1,
            transition: "all 0.2s",
          }}
        >
          <Power size={13} />
          <span>{data?.enabled ? "Turn OFF" : "Turn ON"}</span>
        </button>
      </div>

      {/* Reauthentication Modal */}
      <PasswordVerificationModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        onConfirm={handleConfirmReauth}
        actionTitle={pendingAction === "enable" ? "Activate Scoped Firewall Rule" : "Decommission Scoped Firewall Rule"}
        featureName="System Protection"
        targetState={pendingAction}
        isLoading={isActionPending}
        error={modalError}
      />
    </div>
  );
}

// =========================================================================
// NETWORK PROXY CARD COMPONENT
// =========================================================================
export function NetworkProxyCard({ onStatusUpdate }) {
  const [data, setData] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isActionPending, setIsActionPending] = useState(false);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState("enable");
  const [modalError, setModalError] = useState(null);
  const [feedbackBanner, setFeedbackBanner] = useState(null);

  const currentUser = (() => {
    try {
      return JSON.parse(localStorage.getItem("omniUser")) || {};
    } catch {
      return {};
    }
  })();

  const fetchStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/proxy/status`);
      if (res.ok) {
        const json = await res.json();
        setData(json.data);
        setPolicy(json.policy);
        if (onStatusUpdate) onStatusUpdate(json.data);
      }
    } catch (err) {
      console.warn("Failed to fetch network proxy status:", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    Promise.resolve().then(fetchStatus);
    const interval = setInterval(fetchStatus, 8000);
    return () => clearInterval(interval);
  }, []);

  const handleToggleClick = () => {
    setModalError(null);
    const nextState = data?.enabled ? "disable" : "enable";
    setPendingAction(nextState);
    setIsModalOpen(true);
  };

  const handleConfirmReauth = async (password) => {
    setIsActionPending(true);
    setModalError(null);

    try {
      const res = await fetch(`${API_BASE}/api/proxy/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: pendingAction,
          password: password,
          actor_email: currentUser.email || "operator@omni-guard.local",
          reason: `Operator requested ${pendingAction} via Dashboard`,
        }),
      });

      const respJson = await res.json();

      if (!res.ok) {
        throw new Error(respJson.detail || respJson.message || "Failed to execute proxy action.");
      }

      setData(respJson.data);
      if (respJson.policy) setPolicy(respJson.policy);
      setIsModalOpen(false);

      setFeedbackBanner({
        type: "success",
        message: respJson.message || `Network Proxy successfully ${pendingAction}d.`,
      });
      setTimeout(() => setFeedbackBanner(null), 5000);

      if (onStatusUpdate) onStatusUpdate(respJson.data);
    } catch (err) {
      setModalError(err.message || "Authentication failed.");
    } finally {
      setIsActionPending(false);
    }
  };

  const badge = getStatusBadge(data?.status || "INACTIVE");
  const isPolicyBlocked = policy?.user_toggle_allowed === false;

  return (
    <div
      style={{
        backgroundColor: "var(--bg-card)",
        border: "1px solid var(--border)",
        borderRadius: "12px",
        padding: "20px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        boxShadow: "0 4px 20px rgba(0,0,0,0.08)",
        position: "relative",
      }}
    >
      {/* Header */}
      <div>
        <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", marginBottom: "14px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <div
              style={{
                width: "40px",
                height: "40px",
                borderRadius: "10px",
                backgroundColor: data?.enabled ? "rgba(57, 211, 83, 0.12)" : "rgba(56, 189, 248, 0.12)",
                border: `1px solid ${data?.enabled ? "rgba(57, 211, 83, 0.3)" : "rgba(56, 189, 248, 0.3)"}`,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: data?.enabled ? "#39d353" : "#38bdf8",
              }}
            >
              <Server size={22} />
            </div>
            <div>
              <h4 style={{ margin: 0, fontSize: "15px", fontWeight: "700", color: "#f5f5f5" }}>
                Network Proxy
              </h4>
              <small style={{ color: "#a7abb3", fontSize: "11px" }}>
                Anti-SSRF Forward & CONNECT Gateway
              </small>
            </div>
          </div>

          <button
            type="button"
            onClick={fetchStatus}
            title="Poll fresh proxy state"
            style={{
              background: "transparent",
              border: "none",
              color: "#6f737c",
              cursor: "pointer",
              padding: "4px",
              display: "flex",
              alignItems: "center",
            }}
          >
            <RefreshCw size={14} className={isLoading ? "spin-icon" : ""} />
          </button>
        </div>

        {/* Status Badge & Address */}
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "12px" }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "4px 10px",
              borderRadius: "20px",
              fontSize: "11px",
              fontWeight: "700",
              backgroundColor: badge.bg,
              border: `1px solid ${badge.border}`,
              color: badge.color,
              letterSpacing: "0.4px",
            }}
          >
            {badge.dot && (
              <span
                style={{
                  width: "7px",
                  height: "7px",
                  borderRadius: "50%",
                  backgroundColor: badge.color,
                  boxShadow: `0 0 8px ${badge.color}`,
                }}
              />
            )}
            {badge.spinner && <RefreshCw size={10} className="spin-icon" />}
            {badge.label}
          </span>

          <span style={{ fontSize: "11px", color: "#a7abb3", fontFamily: "monospace" }}>
            {data?.listen_address || "127.0.0.1:8899"}
          </span>
        </div>

        {/* Configuration Metrics */}
        <div
          style={{
            backgroundColor: "var(--bg-surface-deep)",
            borderRadius: "8px",
            padding: "10px 12px",
            fontSize: "11.5px",
            color: "#a7abb3",
            display: "flex",
            flexDirection: "column",
            gap: "5px",
            marginBottom: "14px",
            border: "1px solid rgba(255,255,255,0.04)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Binding Mode:</span>
            <strong style={{ color: "#39d353" }}>Loopback Restricted (127.0.0.1)</strong>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Anti-SSRF Filtering:</span>
            <strong style={{ color: "#38bdf8" }}>Enforced (RFC 1918 & Metadata Block)</strong>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Active Connections:</span>
            <strong style={{ color: "#f5f5f5" }}>
              {data?.active_connections || 0} active ({data?.total_requests || 0} total)
            </strong>
          </div>
        </div>

        <p style={{ margin: "0 0 14px 0", fontSize: "11.5px", color: "#a7abb3", lineHeight: "1.4" }}>
          {data?.last_action_result ||
            "Secures outbound endpoint queries. Prevents internal subnet pivoting and cloud metadata credential exposure."}
        </p>
      </div>

      {/* Feedback Banner */}
      {feedbackBanner && (
        <div
          style={{
            padding: "8px 10px",
            borderRadius: "6px",
            backgroundColor: "rgba(57, 211, 83, 0.15)",
            border: "1px solid rgba(57, 211, 83, 0.35)",
            color: "#39d353",
            fontSize: "11.5px",
            marginBottom: "12px",
            display: "flex",
            alignItems: "center",
            gap: "6px",
          }}
        >
          <CheckCircle2 size={14} />
          <span>{feedbackBanner.message}</span>
        </div>
      )}

      {/* Bottom Row: Last Change & Action Button */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          borderTop: "1px solid #292c33",
          paddingTop: "12px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "5px", color: "#6f737c", fontSize: "10.5px" }}>
          <Clock size={12} />
          <span>Updated: {data?.last_change ? data.last_change.split(" ")[1] || data.last_change : "Standby"}</span>
        </div>

        <button
          type="button"
          onClick={handleToggleClick}
          disabled={isLoading || isPolicyBlocked}
          title={isPolicyBlocked ? "Restricted by Administrator Policy" : "Toggle Network Proxy"}
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            backgroundColor: data?.enabled
              ? "rgba(255, 68, 68, 0.12)"
              : "rgba(56, 189, 248, 0.12)",
            border: `1px solid ${
              data?.enabled ? "rgba(255, 68, 68, 0.4)" : "rgba(56, 189, 248, 0.4)"
            }`,
            color: data?.enabled ? "#ff4444" : "#38bdf8",
            padding: "6px 14px",
            borderRadius: "6px",
            fontSize: "12px",
            fontWeight: "700",
            cursor: isLoading || isPolicyBlocked ? "not-allowed" : "pointer",
            opacity: isPolicyBlocked ? 0.5 : 1,
            transition: "all 0.2s",
          }}
        >
          <Power size={13} />
          <span>{data?.enabled ? "Turn OFF" : "Turn ON"}</span>
        </button>
      </div>

      {/* Reauthentication Modal */}
      <PasswordVerificationModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        onConfirm={handleConfirmReauth}
        actionTitle={pendingAction === "enable" ? "Start Network Proxy Service" : "Stop Network Proxy Service"}
        featureName="Network Proxy"
        targetState={pendingAction}
        isLoading={isActionPending}
        error={modalError}
      />
    </div>
  );
}
