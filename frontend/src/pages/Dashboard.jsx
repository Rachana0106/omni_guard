import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { useRealtime } from "../context/RealtimeContext";
import { useTheme } from "../context/ThemeContext";
import {
  Bell,
  FileSearch,
  Globe2,
  Menu,
  Mic2,
  Moon,
  ShieldCheck,
  ShieldAlert,
  Monitor,
  Sun,
  X,
  Info,
  Lock,
} from "lucide-react";
import { SystemProtectionCard, NetworkProxyCard } from "../components/SecurityControlCards";
import { API_BASE } from "../services/api";


function Dashboard() {
  const navigate = useNavigate();
  const user = (() => {
    try {
      return JSON.parse(localStorage.getItem("omniUser") || "{}") || {};
    } catch {
      return {};
    }
  })();
  const userRole = (user.role || user.role_title || "").toLowerCase();
  const isAdmin =
    user.is_admin === true ||
    userRole === "super admin" ||
    userRole.includes("admin") ||
    userRole.includes("ciso");

  const [agentStatus, setAgentStatus] = useState("Offline");
  const [activeModal, setActiveModal] = useState(null);
  const [lastUpdatedAt, setLastUpdatedAt] = useState(null);

  // Notification Panel State (populated dynamically from real telemetry)
  const [showNotifications, setShowNotifications] = useState(false);
  const [notifications, setNotifications] = useState([]);

  // Central OMNI Copilot, Theme & Realtime Notifications
  useCopilot();
  const { isDark, toggleTheme } = useTheme();
  const { notificationPermission, requestBrowserNotifications } = useRealtime();

  const [dashboardData, setDashboardData] = useState({
    totalScans: 0,
    threatsDetected: 0,
    activeDevices: 1,
    securityScore: "100%",
    systemInfo: {
      deviceType: "Host Workstation",
      hostname: "Querying...",
      os: "Detecting...",
      ramTotal: "—",
      ramUsed: "—",
      ramPercent: "0%",
      cpuPercent: "0%",
    },
    chartData: { Mon: 0, Tue: 0, Wed: 0, Thu: 0, Fri: 0, Sat: 0, Sun: 0 },
    recentAlerts: [],
  });

  usePageCopilotContext({
    page: "Dashboard",
    route: "/dashboard",
    purpose: "Real-time SOC threat posture monitoring, hardware gauges, and incident feeds",
    availableActions: ["Inspect vectors", "Review recent alerts", "Launch live defense"],
    currentInput: null,
    currentResult: {
      agentStatus,
      totalScans: dashboardData.totalScans,
      threatsDetected: dashboardData.threatsDetected,
      activeDevices: dashboardData.activeDevices,
      securityScore: dashboardData.securityScore,
      systemInfo: dashboardData.systemInfo,
      notificationsCount: notifications.length,
    },
    errors: [],
  });

  useEffect(() => {
    let isMounted = true;

    // Auto-launch Desktop Sentinel in background if enrolled
    const token = localStorage.getItem("omniToken");
    if (token) {
      fetch(`${API_BASE}/api/agent/launch`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ user_name: user.name || "Operator" }),
      }).catch(() => {});
    }

    const fetchDashboardData = async () => {
      try {
        const token = localStorage.getItem("omniToken");
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const [res, notifRes, agentRes] = await Promise.all([
          fetch(`${API_BASE}/api/dashboard/summary`, { headers }),
          fetch(`${API_BASE}/api/notifications`, { headers }),
          fetch(`${API_BASE}/api/agent/status`, { headers }),
        ]);

        if (res.ok && isMounted) {
          const data = await res.json();
          setDashboardData(data);
          setLastUpdatedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
        }

        if (notifRes.ok && isMounted) {
          const nData = await notifRes.json();
          const persisted = (nData.notifications || []).map((n) => ({
            id: n.id,
            title: n.title,
            message: n.message,
            time: n.created_at ? new Date(n.created_at).toLocaleString() : "Recent",
            type: n.notification_type || n.type || "info",
            is_read: Boolean(n.is_read),
          }));
          setNotifications(persisted.slice(0, 12));
        }

        if (agentRes.ok && isMounted) {
          const aData = await agentRes.json();
          setAgentStatus(
            aData.is_online ? "Online" : aData.installed ? "Standby" : "Offline"
          );
        } else if (isMounted) {
          setAgentStatus("Offline");
        }
      } catch {
        if (isMounted) setAgentStatus("Offline");
      }
    };

    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 6000);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [user.name]);



  const chartValues = Object.values(dashboardData.chartData || {});
  const maxChartValue = Math.max(...chartValues, 1);

  return (
    <div className="dashboard-page">
      {/* MAIN CONTENT */}
      <main className="dashboard-main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-button" type="button">
              <Menu size={20} />
            </button>
            <h1>Security Dashboard</h1>
          </div>

          <div className="topbar-actions" style={{ position: "relative" }}>
            {notificationPermission === "default" && (
              <button
                type="button"
                onClick={requestBrowserNotifications}
                title="Enable browser security alerts"
                style={{
                  background: "rgba(59, 130, 246, 0.14)",
                  border: "1px solid rgba(59, 130, 246, 0.35)",
                  color: "#93c5fd",
                  padding: "5px 10px",
                  borderRadius: "6px",
                  fontSize: "11px",
                  fontWeight: 600,
                  cursor: "pointer",
                  whiteSpace: "nowrap",
                }}
              >
                Enable Alerts
              </button>
            )}
            <button
              className="theme-toggle-button"
              type="button"
              onClick={toggleTheme}
              title={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
              aria-label={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
            >
              {isDark ? <Sun size={18} /> : <Moon size={18} />}
            </button>
            <button
              className="notification-button"
              type="button"
              onClick={() => setShowNotifications((prev) => !prev)}
              style={{ position: "relative" }}
              title="System Alerts"
            >
              <Bell size={18} />
              {notifications.length > 0 && (
                <span className="notification-dot"></span>
              )}
            </button>

            {showNotifications && (
              <div
                className="notifications-popover"
                style={{
                  position: "absolute",
                  top: "44px",
                  right: "0",
                  width: "320px",
                  background: "var(--bg-card)",
                  border: "1px solid var(--border)",
                  borderRadius: "10px",
                  boxShadow: "0 10px 30px rgba(0,0,0,0.22)",
                  zIndex: 1100,
                  padding: "14px",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: "10px",
                  }}
                >
                  <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>
                    Security Incident Stream
                  </strong>
                  <button
                    onClick={() => setNotifications([])}
                    type="button"
                    style={{
                      background: "transparent",
                      border: "none",
                      color: "var(--text-secondary)",
                      fontSize: "11px",
                      cursor: "pointer",
                    }}
                  >
                    Clear all
                  </button>
                </div>
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: "8px",
                    maxHeight: "240px",
                    overflowY: "auto",
                  }}
                >
                  {notifications.length > 0 ? (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        style={{
                          background: "var(--bg-main)",
                          borderLeft:
                            n.type === "danger"
                              ? "3px solid #ef4444"
                              : "3px solid #10b981",
                          padding: "8px 10px",
                          borderRadius: "4px",
                          fontSize: "12px",
                        }}
                      >
                        <p style={{ margin: 0, color: "var(--text-primary)" }}>{n.title}</p>
                        <small style={{ color: "var(--text-secondary)", fontSize: "10px" }}>
                          {n.time}
                        </small>
                      </div>
                    ))
                  ) : (
                    <p
                      style={{
                        color: "var(--text-secondary)",
                        fontSize: "12px",
                        textAlign: "center",
                        margin: "14px 0",
                      }}
                    >
                      No unread alerts
                    </p>
                  )}
                </div>
              </div>
            )}

            {isAdmin && (
              <button
                type="button"
                onClick={() => navigate("/admin")}
                title="Elevated Level 5 SOC Governance Console"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "5px",
                  background: "linear-gradient(135deg, rgba(245, 158, 11, 0.18), rgba(217, 119, 6, 0.1))",
                  border: "1px solid rgba(245, 158, 11, 0.45)",
                  color: "#fbbf24",
                  padding: "5px 10px",
                  borderRadius: "8px",
                  cursor: "pointer",
                  fontSize: "11px",
                  fontWeight: "700",
                  letterSpacing: "0.3px",
                  whiteSpace: "nowrap",
                  boxShadow: "0 0 10px rgba(245, 158, 11, 0.12)",
                  transition: "all 0.2s ease",
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = "rgba(245, 158, 11, 0.8)";
                  e.currentTarget.style.boxShadow = "0 0 16px rgba(245, 158, 11, 0.3)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = "rgba(245, 158, 11, 0.45)";
                  e.currentTarget.style.boxShadow = "0 0 10px rgba(245, 158, 11, 0.12)";
                }}
              >
                <ShieldAlert size={14} color="#f59e0b" />
                <span>Admin</span>
              </button>
            )}

            <div
              className="user-box"
              onClick={() => navigate("/profile")}
              style={{ cursor: "pointer" }}
              title="View Operator Profile"
            >
              <div className="avatar" style={{ overflow: "hidden", display: "flex", alignItems: "center", justifyContent: "center" }}>
                {user.avatar_url ? (
                  <img
                    src={user.avatar_url}
                    alt={user.name || "Operator"}
                    style={{ width: "100%", height: "100%", objectFit: "cover" }}
                  />
                ) : user.name ? (
                  user.name.charAt(0).toUpperCase()
                ) : (
                  "O"
                )}
              </div>
              <div>
                <strong>{user.name || "Operator"}</strong>
                <small style={{ color: "var(--text-secondary)" }}>
                  {user.email || "Secure Node"}
                </small>
              </div>
            </div>
          </div>
        </header>

        {/* CONTENT BODY */}
        <section className="dashboard-content">
          <div className="welcome-row">
            <div>
              <h2>
                Welcome back{user.name ? `, ${user.name.split(" ")[0]}` : ""}
              </h2>
              <p style={{ color: "var(--text-secondary)", marginTop: "4px", fontSize: "13px" }}>
                Host: <strong>{dashboardData.systemInfo?.hostname}</strong> • OS:{" "}
                <strong>{dashboardData.systemInfo?.os}</strong>
                {lastUpdatedAt ? ` • Last updated ${lastUpdatedAt}` : ""}
              </p>
            </div>
            <div
              className="system-secure"
              style={
                dashboardData.threatsDetected > 0
                  ? {
                      borderColor: "rgba(239, 68, 68, 0.45)",
                      color: "#ef4444",
                      background: "rgba(239, 68, 68, 0.1)",
                    }
                  : undefined
              }
            >
              {dashboardData.threatsDetected > 0 ? <ShieldAlert size={18} /> : <ShieldCheck size={18} />}
              {dashboardData.threatsDetected > 0
                ? `${dashboardData.threatsDetected} Active Threat${dashboardData.threatsDetected === 1 ? "" : "s"}`
                : "System Protected"}
            </div>
          </div>

          {/* STAT CARDS */}
          <div className="stats-grid">
            <div
              onClick={() =>
                setActiveModal({
                  title: "Total Security Scans",
                  description:
                    "Audited static binary dissection jobs, URL queries, and voice parses initiated in this session.",
                  value: `${dashboardData.totalScans} verified scans`,
                  status:
                    dashboardData.totalScans === 0
                      ? "No active scans executed yet."
                      : "Audit trail logged in Scan History.",
                  actionLabel: "View All History",
                  actionRoute: "/history",
                })
              }
              style={{ cursor: "pointer" }}
            >
              <StatCard
                title="Total Scans"
                value={String(dashboardData.totalScans)}
                text="Audited across vectors"
                icon={<FileSearch />}
              />
            </div>

            <div
              onClick={() =>
                setActiveModal({
                  title: "Flagged Active Threats",
                  description:
                    "Artifacts evaluated with a risk score >= 70 requiring containment.",
                  value: `${dashboardData.threatsDetected} active threats`,
                  status:
                    dashboardData.threatsDetected === 0
                      ? "Zero malicious threats detected on host machine."
                      : "Quarantine required for flagged payload.",
                  actionLabel: "Open Threat Center",
                  actionRoute: "/threats",
                })
              }
              style={{ cursor: "pointer" }}
            >
              <StatCard
                title="Active Threats"
                value={String(dashboardData.threatsDetected).padStart(2, "0")}
                text="Requiring containment"
                icon={<ShieldAlert />}
                danger={dashboardData.threatsDetected > 0}
              />
            </div>

            <div
              onClick={() =>
                setActiveModal({
                  title: "Host System Telemetry",
                  description:
                    "Live kernel metrics queried directly via the local psutil sensor bridge.",
                  value: `${dashboardData.systemInfo?.hostname} (${dashboardData.systemInfo?.deviceType})`,
                  status: `Memory: ${dashboardData.systemInfo?.ramUsed} of ${dashboardData.systemInfo?.ramTotal} used. OS: ${dashboardData.systemInfo?.os}.`,
                  actionLabel: "Open Endpoint Monitor",
                  actionRoute: "/endpoint",
                })
              }
              style={{ cursor: "pointer" }}
            >
              <StatCard
                title="Active Host"
                value="01"
                text="Local PC Connected"
                icon={<Monitor />}
              />
            </div>

            <div
              onClick={() =>
                setActiveModal({
                  title: "Real Security Posture Score",
                  description:
                    "Mathematical assessment based on active threats and kernel process integrity.",
                  value: dashboardData.securityScore,
                  status:
                    dashboardData.threatsDetected === 0
                      ? "Host is in pristine defensive posture."
                      : "Score penalized due to unmitigated artifacts.",
                  actionLabel: "View Security Audit",
                  actionRoute: "/reports",
                })
              }
              style={{ cursor: "pointer" }}
            >
              <StatCard
                title="Security Score"
                value={dashboardData.securityScore}
                text="Mathematical assessment"
                icon={<ShieldCheck />}
              />
            </div>
          </div>

          {/* AUTONOMOUS SYSTEM & NETWORK DEFENSE CONTROLS */}
          <section style={{ marginBottom: "26px" }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                marginBottom: "12px",
                flexWrap: "wrap",
                gap: "8px",
              }}
            >
              <div>
                <h3 style={{ margin: 0, fontSize: "16px", fontWeight: "700", color: "var(--text-primary)" }}>
                  Autonomous System & Network Defense
                </h3>
                <p style={{ margin: "2px 0 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>
                  Active host firewall filtering and loopback anti-SSRF forward gateway controls.
                </p>
              </div>
              <span
                style={{
                  fontSize: "11px",
                  color: "var(--text-secondary)",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  backgroundColor: "var(--bg-surface-deep)",
                  padding: "4px 10px",
                  borderRadius: "6px",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <Lock size={12} color="#f5a524" />
                <span>Password Reauthentication Required</span>
              </span>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
                gap: "18px",
              }}
            >
              <SystemProtectionCard />
              <NetworkProxyCard />
            </div>
          </section>

          {/* MAIN PANELS: GRAPH & ACTIVITY */}
          <div className="dashboard-grid">

            <section className="dashboard-card threat-overview">
              <div className="card-heading">
                <div>
                  <h3>Threat Activity Breakdown</h3>
                  <p>Real-time audit distribution across protection sensors</p>
                </div>
                <span>Current Session</span>
              </div>

              {dashboardData.totalScans === 0 ? (
                <div
                  style={{
                    padding: "40px 20px",
                    textAlign: "center",
                    color: "var(--text-secondary)",
                  }}
                >
                  <Info
                    size={28}
                    style={{ margin: "0 auto 8px", opacity: 0.6 }}
                  />
                  <p style={{ margin: 0, fontSize: "13px" }}>
                    No scan activity recorded yet.
                  </p>
                  <small>
                    Perform a file, URL, or voice scan to populate real
                    telemetry.
                  </small>
                </div>
              ) : (
                <div className="fake-chart">
                  <div className="chart-line">
                    {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map(
                      (day) => {
                        const count = dashboardData.chartData?.[day] || 0;
                        const heightPercent =
                          count === 0
                            ? 8
                            : Math.round((count / maxChartValue) * 90);
                        return (
                          <span
                            key={day}
                            style={{
                              height: `${heightPercent}%`,
                              background:
                                count > 0
                                  ? "#ef4444"
                                  : "var(--border-subtle)",
                            }}
                            title={`${day}: ${count} scan(s)`}
                          ></span>
                        );
                      },
                    )}
                  </div>
                  <div className="chart-days">
                    <span>Mon</span>
                    <span>Tue</span>
                    <span>Wed</span>
                    <span>Thu</span>
                    <span>Fri</span>
                    <span>Sat</span>
                    <span>Sun</span>
                  </div>
                </div>
              )}
            </section>

            <section className="dashboard-card">
              <div className="card-heading">
                <div>
                  <h3>Recent Security Activity</h3>
                  <p>Latest verified scans & telemetry</p>
                </div>
                <button onClick={() => navigate("/history")} type="button">
                  View History
                </button>
              </div>

              {dashboardData.recentAlerts &&
              dashboardData.recentAlerts.length > 0 ? (
                dashboardData.recentAlerts.map((alt) => (
                  <Alert
                    key={alt.id}
                    level={alt.riskScore >= 70 ? "Critical" : "Low"}
                    title={alt.target}
                    time={alt.timestamp}
                  />
                ))
              ) : (
                <div
                  style={{
                    padding: "40px 20px",
                    textAlign: "center",
                    color: "var(--text-secondary)",
                  }}
                >
                  <p style={{ margin: 0, fontSize: "13px" }}>
                    No activity logs recorded yet.
                  </p>
                  <small>
                    Scanned files or domains will register here instantly.
                  </small>
                </div>
              )}
            </section>
          </div>

          {/* EMAIL SECURITY ACTIVITY */}
          <section className="dashboard-card" style={{ marginBottom: "20px" }}>
            <div className="card-heading">
              <div>
                <h3>Email Security Activity</h3>
                <p>Phishing, spoofing, and BEC telemetry from analyzed emails</p>
              </div>
              <button onClick={() => navigate("/email-intelligence")} type="button">
                Open Email Intelligence
              </button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: "12px", marginBottom: "14px" }}>
              <div style={{ padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Total Emails Analyzed</div>
                <div style={{ fontSize: "18px", fontWeight: 700 }}>{dashboardData.emailSecurity?.totalAnalyzed ?? 0}</div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Safe Emails</div>
                <div style={{ fontSize: "18px", fontWeight: 700, color: "#10b981" }}>{dashboardData.emailSecurity?.safeEmails ?? 0}</div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Suspicious</div>
                <div style={{ fontSize: "18px", fontWeight: 700, color: "#f59e0b" }}>{dashboardData.emailSecurity?.suspiciousEmails ?? 0}</div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Dangerous</div>
                <div style={{ fontSize: "18px", fontWeight: 700, color: "#f97316" }}>{dashboardData.emailSecurity?.dangerousEmails ?? 0}</div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Critical Threats</div>
                <div style={{ fontSize: "18px", fontWeight: 700, color: "#ef4444" }}>{dashboardData.emailSecurity?.criticalThreats ?? 0}</div>
              </div>
            </div>
            {dashboardData.emailSecurity?.recentThreats?.length > 0 ? (
              dashboardData.emailSecurity.recentThreats.map((et) => (
                <Alert
                  key={et.scan_uid}
                  level={et.risk_classification === "Critical" || et.risk_classification === "High" ? "Critical" : "Low"}
                  title={`${et.subject} (${et.sender || "Unknown"}) — ${et.risk_score}/100`}
                  time={et.created_at ? new Date(et.created_at).toLocaleString() : ""}
                />
              ))
            ) : (
              <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                No suspicious or malicious email threats recorded yet.
              </div>
            )}
          </section>

          {/* UNIFIED MODULES LINKS */}
          <section className="dashboard-card modules-section">
            <div className="card-heading">
              <div>
                <h3>Unified Protection Modules</h3>
                <p>Click any core module to start a live inspection</p>
              </div>
            </div>

            <div className="module-grid">
              <div
                onClick={() => navigate("/web-protection")}
                style={{ cursor: "pointer" }}
              >
                <Module
                  icon={<Globe2 />}
                  name="Web Protection"
                  description="Phishing & domain analysis"
                />
              </div>
              <div
                onClick={() => navigate("/file-protection")}
                style={{ cursor: "pointer" }}
              >
                <Module
                  icon={<FileSearch />}
                  name="File Protection"
                  description="Static byte & entropy scanner"
                />
              </div>
              <div
                onClick={() => navigate("/voice-protection")}
                style={{ cursor: "pointer" }}
              >
                <Module
                  icon={<Mic2 />}
                  name="Voice Protection"
                  description="Whisper vishing detector"
                />
              </div>
              <div
                onClick={() => navigate("/endpoint")}
                style={{ cursor: "pointer" }}
              >
                <Module
                  icon={<Monitor />}
                  name="Endpoint Monitor"
                  description="Real-time process telemetry"
                />
              </div>
            </div>
          </section>
        </section>
      </main>

      {/* METRIC INSPECTION MODAL */}
      {activeModal && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.75)",
            backdropFilter: "blur(4px)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 1000,
          }}
          onClick={() => setActiveModal(null)}
        >
          <div
            style={{
              background: "var(--bg-surface)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "12px",
              padding: "24px",
              maxWidth: "480px",
              width: "90%",
              color: "#fff",
              position: "relative",
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <button
              onClick={() => setActiveModal(null)}
              type="button"
              style={{
                position: "absolute",
                top: "16px",
                right: "16px",
                background: "transparent",
                border: "none",
                color: "var(--text-secondary)",
                cursor: "pointer",
              }}
            >
              <X size={18} />
            </button>

            <h3 style={{ margin: "0 0 8px", fontSize: "17px" }}>
              {activeModal.title}
            </h3>
            <p
              style={{
                color: "var(--text-secondary)",
                fontSize: "13px",
                lineHeight: "1.5",
                margin: "0 0 16px",
              }}
            >
              {activeModal.description}
            </p>

            <div
              style={{
                background: "var(--bg-surface-deep)",
                border: "1px solid rgba(255,255,255,0.06)",
                padding: "12px 14px",
                borderRadius: "8px",
                marginBottom: "16px",
              }}
            >
              <span
                style={{
                  fontSize: "11px",
                  color: "var(--text-secondary)",
                  textTransform: "uppercase",
                }}
              >
                Current State
              </span>
              <h4
                style={{
                  margin: "4px 0 2px",
                  fontSize: "18px",
                  color: "#ef4444",
                }}
              >
                {activeModal.value}
              </h4>
              <small style={{ color: "var(--text-secondary)", fontSize: "12px" }}>
                {activeModal.status}
              </small>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
              }}
            >
              <button
                onClick={() => setActiveModal(null)}
                type="button"
                style={{
                  background: "transparent",
                  border: "1px solid rgba(255,255,255,0.15)",
                  color: "var(--text-secondary)",
                  padding: "8px 14px",
                  borderRadius: "6px",
                  fontSize: "12px",
                  cursor: "pointer",
                }}
              >
                Close
              </button>
              <button
                onClick={() => {
                  navigate(activeModal.actionRoute);
                  setActiveModal(null);
                }}
                type="button"
                style={{
                  background: "#d62d2d",
                  border: "none",
                  color: "#fff",
                  padding: "8px 14px",
                  borderRadius: "6px",
                  fontSize: "12px",
                  fontWeight: "600",
                  cursor: "pointer",
                }}
              >
                {activeModal.actionLabel}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function StatCard({ title, value, text, icon, danger = false }) {
  return (
    <div className="stat-card">
      <div className={danger ? "stat-icon danger-stat" : "stat-icon"}>
        {icon}
      </div>
      <div>
        <p>{title}</p>
        <h3>{value}</h3>
        <small>{text}</small>
      </div>
    </div>
  );
}

function Alert({ level, title, time }) {
  return (
    <div className="alert-row">
      <div className={`alert-indicator ${level.toLowerCase()}`}></div>
      <div className="alert-content">
        <strong>{title}</strong>
        <span>
          {level} • {time}
        </span>
      </div>
    </div>
  );
}

function Module({ icon, name, description }) {
  return (
    <div className="module-card">
      <div className="module-icon">{icon}</div>
      <div>
        <strong>{name}</strong>
        <p>{description}</p>
      </div>
      <span className="module-status">ACTIVE</span>
    </div>
  );
}

export default Dashboard;
