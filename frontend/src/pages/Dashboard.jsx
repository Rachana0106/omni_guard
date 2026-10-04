import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import {
  Activity,
  Bell,
  FileSearch,
  Globe2,
  LogOut,
  Menu,
  Mic2,
  ShieldCheck,
  ShieldAlert,
  Monitor,
  Settings as SettingsIcon,
  FileText,
  History as HistoryIcon,
  Bot,
  Laptop,
  Cpu,
  HardDrive,
  X,
  Info,
  MessageSquareCode,
  Send,
  Sparkles,
  Lock,
} from "lucide-react";
import { SystemProtectionCard, NetworkProxyCard } from "../components/SecurityControlCards";


function Dashboard() {
  const navigate = useNavigate();
  const user = JSON.parse(localStorage.getItem("omniUser")) || {};
  const userEmail = (user.email || "").toLowerCase();
  const userRole = (user.role || user.role_title || "").toLowerCase();
  const isAdmin =
    user.is_admin === true ||
    userRole === "super admin" ||
    userRole.includes("admin") ||
    userRole.includes("ciso") ||
    userEmail.includes("admin") ||
    user.id === 1 ||
    userEmail === "rachanamakwana204@gmail.com";

  const [agentStatus, setAgentStatus] = useState("Offline");
  const [isLaunchingAgent, setIsLaunchingAgent] = useState(false);
  const [activeModal, setActiveModal] = useState(null);

  // Notification Panel State
  const [showNotifications, setShowNotifications] = useState(false);
  const [notifications, setNotifications] = useState([
    {
      id: 1,
      title: "Host Protection Sentinel Online",
      time: "Just now",
      type: "info",
    },
    {
      id: 2,
      title: "Hardware Telemetry Linked via psutil",
      time: "2 mins ago",
      type: "success",
    },
  ]);

  // Central OMNI Copilot Integration
  const { openCopilot } = useCopilot();

  const [dashboardData, setDashboardData] = useState({
    totalScans: 0,
    threatsDetected: 0,
    activeDevices: 1,
    securityScore: "100%",
    systemInfo: {
      deviceType: "Windows PC / Laptop",
      hostname: "DESKTOP-HOST",
      os: "Windows 11",
      ramTotal: "16.0 GB",
      ramUsed: "0 GB",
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

    // Auto-launch Desktop Sentinel in background
    fetch("http://localhost:8000/api/agent/launch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_name: user.name || "Operator" }),
    }).catch(() => {});

    const fetchDashboardData = async () => {
      try {
        const token = localStorage.getItem("omniToken");
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const res = await fetch("http://localhost:8000/api/dashboard/summary", { headers });
        if (res.ok && isMounted) {
          const data = await res.json();
          setDashboardData(data);

          if (data.recentAlerts && data.recentAlerts.length > 0) {
            const threatNotifs = data.recentAlerts.map((a) => ({
              id: a.id,
              title: `${a.vector} Alert: ${a.target}`,
              time: a.timestamp,
              type: a.riskScore >= 70 ? "danger" : "info",
            }));
            setNotifications((prev) => {
              const existingIds = new Set(prev.map((n) => n.id));
              const fresh = threatNotifs.filter((n) => !existingIds.has(n.id));
              return [...fresh, ...prev].slice(0, 8);
            });
          }
        }
      } catch {
        // Fallback gracefully
      }

      try {
        const agentRes = await fetch("http://localhost:8000/api/status");
        if (agentRes.ok && isMounted) {
          const aData = await agentRes.json();
          setAgentStatus(aData.status === "active" ? "Online" : "Standby");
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



  // Manual Trigger for Desktop Agent (.py)
  const launchDesktopSentinel = async () => {
    setIsLaunchingAgent(true);
    try {
      const res = await fetch("http://localhost:8000/api/agent/launch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_name: user.name || "Operator" }),
      });
      if (res.ok) {
        setAgentStatus("Online");
        setNotifications((prev) => [
          {
            id: Date.now(),
            title: "OMNI Desktop Floating Sentinel spawned on Windows.",
            time: "Just now",
            type: "success",
          },
          ...prev,
        ]);
      }
    } catch {
      // Handled silently
    } finally {
      setIsLaunchingAgent(false);
    }
  };



  const logout = () => {
    localStorage.removeItem("omniLoggedIn");
    localStorage.removeItem("omniUser");
    localStorage.removeItem("omniDemoActive");
    localStorage.removeItem("omniDemoExpiresAt");
    navigate("/");
  };

  const chartValues = Object.values(dashboardData.chartData || {});
  const maxChartValue = Math.max(...chartValues, 1);

  return (
    <div className="dashboard-page">
      {/* SIDEBAR */}
      <aside className="sidebar">
        <div className="sidebar-logo">
          <img src="/omni-logo.png" alt="OMNI-GUARD" />
        </div>

        <nav className="sidebar-nav">
          <button
            className="nav-item active"
            onClick={() => navigate("/dashboard")}
            type="button"
          >
            <Activity size={18} />
            Dashboard
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/threats")}
            type="button"
          >
            <ShieldAlert size={18} />
            Threat Center
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/web-protection")}
            type="button"
          >
            <Globe2 size={18} />
            Web Protection
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/file-protection")}
            type="button"
          >
            <FileSearch size={18} />
            File Protection
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/voice-protection")}
            type="button"
          >
            <Mic2 size={18} />
            Voice Protection
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/endpoint")}
            type="button"
          >
            <Monitor size={18} />
            Endpoint Monitor
          </button>
          <button
            className="nav-item"
            onClick={() => openCopilot()}
            type="button"
          >
            <MessageSquareCode size={18} />
            OMNI Copilot
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/history")}
            type="button"
          >
            <HistoryIcon size={18} />
            Scan History
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/reports")}
            type="button"
          >
            <FileText size={18} />
            Reports
          </button>
          <button
            className="nav-item"
            onClick={() => navigate("/settings")}
            type="button"
          >
            <SettingsIcon size={18} />
            Settings
          </button>
        </nav>

        <button className="logout-button" onClick={logout} type="button">
          <LogOut size={17} />
          Logout
        </button>
      </aside>

      {/* MAIN CONTENT */}
      <main className="dashboard-main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-button" type="button">
              <Menu size={20} />
            </button>
            <div>
              <p className="dashboard-label">OMNI-GUARD SECURITY CENTER</p>
              <h1>Security Dashboard</h1>
            </div>
          </div>

          {/* HARDWARE TELEMETRY BADGE */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
              background: "#131722",
              border: "1px solid rgba(255, 255, 255, 0.08)",
              padding: "7px 14px",
              borderRadius: "8px",
              fontSize: "12px",
              color: "#94a3b8",
            }}
          >
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                color: "#e2e8f0",
              }}
            >
              <Laptop size={14} style={{ color: "#d62d2d" }} />
              <strong>
                {dashboardData.systemInfo?.hostname || "Local Node"}
              </strong>
            </span>
            <span style={{ color: "rgba(255, 255, 255, 0.15)" }}>|</span>
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
            >
              <HardDrive size={13} style={{ color: "#60a5fa" }} />
              <span>
                RAM:{" "}
                <strong>
                  {dashboardData.systemInfo?.ramUsed} /{" "}
                  {dashboardData.systemInfo?.ramTotal}
                </strong>
              </span>
            </span>
            <span style={{ color: "rgba(255, 255, 255, 0.15)" }}>|</span>
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
            >
              <Cpu size={13} style={{ color: "#34d399" }} />
              <span>
                CPU: <strong>{dashboardData.systemInfo?.cpuPercent}</strong>
              </span>
            </span>
          </div>

          <div className="topbar-actions" style={{ position: "relative" }}>
            <button
              className="agent-status-pill"
              onClick={launchDesktopSentinel}
              disabled={isLaunchingAgent}
              title="Activate floating desktop agent on Windows"
              type="button"
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                background:
                  agentStatus === "Online"
                    ? "rgba(16, 185, 129, 0.15)"
                    : "rgba(214, 45, 45, 0.15)",
                border:
                  agentStatus === "Online"
                    ? "1px solid #10b981"
                    : "1px solid #d62d2d",
                color: agentStatus === "Online" ? "#34d399" : "#f87171",
                padding: "6px 14px",
                borderRadius: "20px",
                cursor: "pointer",
                fontSize: "11px",
                fontWeight: "700",
                transition: "all 0.2s",
              }}
            >
              <Bot size={15} />
              <span>
                AGENT:{" "}
                {isLaunchingAgent ? "SPAWNING..." : agentStatus.toUpperCase()}
              </span>
            </button>

            <div className="protection-status">
              <span></span>
              Protection Active
            </div>

            <button
              className="notification-button"
              type="button"
              onClick={() => setShowNotifications((prev) => !prev)}
              style={{ position: "relative" }}
              title="System Alerts"
            >
              <Bell size={19} />
              {notifications.length > 0 && (
                <span className="notification-dot"></span>
              )}
            </button>

            {showNotifications && (
              <div
                style={{
                  position: "absolute",
                  top: "48px",
                  right: "170px",
                  width: "320px",
                  background: "#131722",
                  border: "1px solid rgba(255,255,255,0.12)",
                  borderRadius: "10px",
                  boxShadow: "0 10px 30px rgba(0,0,0,0.5)",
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
                  <strong style={{ fontSize: "13px", color: "#fff" }}>
                    Security Incident Stream
                  </strong>
                  <button
                    onClick={() => setNotifications([])}
                    type="button"
                    style={{
                      background: "transparent",
                      border: "none",
                      color: "#64748b",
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
                          background: "#0d0f14",
                          borderLeft:
                            n.type === "danger"
                              ? "3px solid #ef4444"
                              : "3px solid #10b981",
                          padding: "8px 10px",
                          borderRadius: "4px",
                          fontSize: "12px",
                        }}
                      >
                        <p style={{ margin: 0, color: "#e2e8f0" }}>{n.title}</p>
                        <small style={{ color: "#64748b", fontSize: "10px" }}>
                          {n.time}
                        </small>
                      </div>
                    ))
                  ) : (
                    <p
                      style={{
                        color: "#64748b",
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
                  display: "flex",
                  alignItems: "center",
                  gap: "7px",
                  background: "linear-gradient(135deg, rgba(245, 158, 11, 0.18), rgba(217, 119, 6, 0.1))",
                  border: "1px solid rgba(245, 158, 11, 0.45)",
                  color: "#fbbf24",
                  padding: "6px 13px",
                  borderRadius: "8px",
                  cursor: "pointer",
                  fontSize: "11px",
                  fontWeight: "700",
                  letterSpacing: "0.5px",
                  boxShadow: "0 0 12px rgba(245, 158, 11, 0.15)",
                  transition: "all 0.2s ease",
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = "rgba(245, 158, 11, 0.8)";
                  e.currentTarget.style.boxShadow = "0 0 18px rgba(245, 158, 11, 0.35)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = "rgba(245, 158, 11, 0.45)";
                  e.currentTarget.style.boxShadow = "0 0 12px rgba(245, 158, 11, 0.15)";
                }}
              >
                <ShieldAlert size={15} color="#f59e0b" />
                <span>ROOT ADMIN CONSOLE</span>
                <span
                  style={{
                    background: "rgba(245, 158, 11, 0.25)",
                    color: "#fff",
                    padding: "1px 5px",
                    borderRadius: "4px",
                    fontSize: "9px",
                  }}
                >
                  L5
                </span>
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
                <small style={{ color: "#94a3b8" }}>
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
              <p style={{ color: "#94a3b8", marginTop: "4px" }}>
                Host Machine:{" "}
                <strong>{dashboardData.systemInfo?.hostname}</strong> • System
                Architecture: <strong>{dashboardData.systemInfo?.os}</strong>
              </p>
            </div>
            <div className="system-secure">
              <ShieldCheck size={18} />
              System Shield Online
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
                <h3 style={{ margin: 0, fontSize: "16px", fontWeight: "700", color: "#f5f5f5" }}>
                  Autonomous System & Network Defense
                </h3>
                <p style={{ margin: "2px 0 0 0", fontSize: "12px", color: "#94a3b8" }}>
                  Active host firewall filtering and loopback anti-SSRF forward gateway controls.
                </p>
              </div>
              <span
                style={{
                  fontSize: "11px",
                  color: "#a7abb3",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  backgroundColor: "rgba(255, 255, 255, 0.04)",
                  padding: "4px 10px",
                  borderRadius: "6px",
                  border: "1px solid rgba(255, 255, 255, 0.08)",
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
                    color: "#64748b",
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
                                  : "rgba(255,255,255,0.06)",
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
                    color: "#64748b",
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
              background: "#131722",
              border: "1px solid rgba(255,255,255,0.12)",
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
                color: "#64748b",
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
                color: "#94a3b8",
                fontSize: "13px",
                lineHeight: "1.5",
                margin: "0 0 16px",
              }}
            >
              {activeModal.description}
            </p>

            <div
              style={{
                background: "#0d0f14",
                border: "1px solid rgba(255,255,255,0.06)",
                padding: "12px 14px",
                borderRadius: "8px",
                marginBottom: "16px",
              }}
            >
              <span
                style={{
                  fontSize: "11px",
                  color: "#64748b",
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
              <small style={{ color: "#cbd5e1", fontSize: "12px" }}>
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
                  color: "#cbd5e1",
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
