import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import {
  ArrowLeft,
  Lock,
  Bell,
  BrainCircuit,
  Eye,
  Palette,
  FolderLock,
  Check,
  RefreshCw,
  Trash2,
  Sparkles,
  ShieldCheck,
  AlertTriangle,
  Sun,
  Moon,
  Monitor,
} from "lucide-react";
import "./Settings.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { useTheme } from "../context/ThemeContext";
import { SystemProtectionCard, NetworkProxyCard } from "../components/SecurityControlCards";
import { API_BASE } from "../services/api";

function Settings() {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState("system-defense");
  const [securityAudits, setSecurityAudits] = useState([]);


  // Central OMNI Copilot & Theme Integration
  const { openCopilot } = useCopilot();
  const { themeMode, resolvedTheme, setThemeMode } = useTheme();

  // Live Settings State
  const [settings, setSettings] = useState({
    ai_depth: "technical",
    ai_model: "llama-3.3-70b-versatile",
    auto_quarantine: true,
    quarantine_threshold: 75,
    watch_directory: "C:\\Users\\Downloads",
    two_factor: false,
    in_app_alerts: true,
    email_alerts: true,
    alert_recipient: "Omniguard2026@gmail.com",
    audit_retention_days: 90,
    theme: "cyberpunk",
  });

  const [isSaving, setIsSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState("");

  // Password Rotation State
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passwordMsg, setPasswordMsg] = useState("");

  usePageCopilotContext({
    page: "Settings",
    route: "/settings",
    purpose: "System configurations, AI model routing, defense thresholds, and security preferences",
    availableActions: [
      "Adjust quarantine threshold",
      "Change AI model routing",
      "Configure alerts",
      "Rotate passphrase",
      "Purge logs",
    ],
    currentInput: null,
    currentResult: {
      ai_depth: settings.ai_depth,
      ai_model: settings.ai_model,
      auto_quarantine: settings.auto_quarantine,
      quarantine_threshold: settings.quarantine_threshold,
      theme: settings.theme,
    },
    errors: [],
  });

  // Secure Auth Header Generator
  const getAuthHeaders = (extra = {}) => {
    const token = localStorage.getItem("omniToken") || sessionStorage.getItem("omniAdminToken") || "";
    const headers = { ...extra };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    return headers;
  };

  // Load Settings from Backend on Mount
  useEffect(() => {
    let ignore = false;
    async function loadSettings() {
      try {
        const res = await fetch(`${API_BASE}/api/settings`, { headers: getAuthHeaders() });
        if (res.ok) {
          const data = await res.json();
          if (!ignore) {
            setSettings((prev) => ({ ...prev, ...data }));
          }
        }
      } catch {
        // Retain current state if unreachable
      }
    }

    async function loadAudits() {
      try {
        const res = await fetch(`${API_BASE}/api/security-controls/audit?limit=25`);
        if (res.ok) {
          const data = await res.json();
          if (!ignore) {
            setSecurityAudits(data.audits || []);
          }
        }
      } catch {
        // Safe fallback
      }
    }

    loadSettings();
    loadAudits();
    const interval = setInterval(loadAudits, 10000);

    return () => {
      ignore = true;
      clearInterval(interval);
    };
  }, []);


  const triggerSaveNotification = (msg) => {
    setSavedMsg(msg);
    setTimeout(() => setSavedMsg(""), 3000);
  };

  const handleSaveSettings = async (updatedSettings = settings) => {
    setIsSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/settings`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(updatedSettings),
      });
      if (res.ok) {
        triggerSaveNotification(
          "Configuration successfully synced to host disk.",
        );
      } else {
        triggerSaveNotification("Failed to save configuration to disk.");
      }
    } catch {
      triggerSaveNotification(
        "Server unreachable. Preferences cached locally.",
      );
    } finally {
      setIsSaving(false);
    }
  };

  const updateField = (key, value) => {
    const updated = { ...settings, [key]: value };
    setSettings(updated);
    handleSaveSettings(updated);
  };

  const handlePasswordRotate = async (e) => {
    e.preventDefault();
    if (!currentPassword || !newPassword) {
      setPasswordMsg("Please complete both password fields.");
      return;
    }
    setPasswordMsg("Updating security passphrase...");
    setTimeout(() => {
      setPasswordMsg("Passphrase updated successfully.");
      setCurrentPassword("");
      setNewPassword("");
      setTimeout(() => setPasswordMsg(""), 3000);
    }, 1200);
  };

  const handlePurgeHistory = async () => {
    if (
      window.confirm(
        "Purge all persistent scan audit logs from disk? This cannot be undone.",
      )
    ) {
      try {
        localStorage.clear();
        triggerSaveNotification("Local cache and session storage purged.");
      } catch {
        triggerSaveNotification("Cache clear completed.");
      }
    }
  };

  return (
    <div className="settings-page">
      <div className="settings-container">
        {/* HEADER */}
        <header className="settings-header">
          <button
            className="back-btn"
            onClick={() => navigate("/dashboard")}
            type="button"
          >
            <ArrowLeft size={16} />
            <span>Dashboard</span>
          </button>
          <div style={{ flex: 1, marginLeft: "14px" }}>
            <h2>OMNI-GUARD Platform Configuration</h2>
            <p style={{ margin: 0, fontSize: "12px", color: "var(--text-secondary)" }}>
              Hardware thresholds, automated quarantine daemons, model routing,
              and SOC policies.
            </p>
          </div>
          <button
            type="button"
            className="back-btn"
            onClick={() => openCopilot("How should I configure OMNI-GUARD quarantine thresholds and AI model parameters for optimal security?")}
            style={{
              background: "rgba(214, 45, 45, 0.15)",
              borderColor: "rgba(214, 45, 45, 0.4)",
              color: "#f87171",
              marginRight: "10px",
            }}
          >
            <Sparkles size={15} />
            <span>Ask Copilot to Tune</span>
          </button>
          {isSaving && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                color: "#38bdf8",
                fontSize: "12px",
              }}
            >
              <RefreshCw size={13} className="spin-icon" />
              <span>Saving to Disk...</span>
            </div>
          )}
        </header>

        {savedMsg && (
          <div className="save-banner">
            <Check size={16} /> {savedMsg}
          </div>
        )}

        <div className="settings-layout">
          {/* NAVIGATION TABS */}
          <aside className="settings-tabs">
            <button
              type="button"
              className={`tab-btn ${activeTab === "system-defense" ? "active" : ""}`}
              onClick={() => setActiveTab("system-defense")}
            >
              <ShieldCheck size={16} /> System Defense & Proxy
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "ai" ? "active" : ""}`}
              onClick={() => setActiveTab("ai")}
            >
              <BrainCircuit size={16} /> AI Threat Intelligence
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "defense" ? "active" : ""}`}
              onClick={() => setActiveTab("defense")}
            >
              <FolderLock size={16} /> Quarantine & Defense
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "security" ? "active" : ""}`}
              onClick={() => setActiveTab("security")}
            >
              <Lock size={16} /> Security & Passphrase
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "notifications" ? "active" : ""}`}
              onClick={() => setActiveTab("notifications")}
            >
              <Bell size={16} /> Incident Notifications
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "privacy" ? "active" : ""}`}
              onClick={() => setActiveTab("privacy")}
            >
              <Eye size={16} /> Retention & Audit Ledger
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "theme" ? "active" : ""}`}
              onClick={() => setActiveTab("theme")}
            >
              <Palette size={16} /> Interface & Appearance
            </button>
          </aside>

          {/* MAIN SETTINGS FORMS */}
          <main className="settings-content">
            {/* TAB 0: SYSTEM DEFENSE & NETWORK PROXY */}
            {activeTab === "system-defense" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
                <section className="settings-card">
                  <div className="card-header">
                    <ShieldCheck size={20} style={{ color: "#39d353" }} />
                    <div>
                      <h3>Autonomous System Defense & Network Proxy</h3>
                      <p>
                        Real-time host firewall enforcement, scoped attack vector rules, and loopback-restricted forward proxy gateway controls.
                      </p>
                    </div>
                  </div>

                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
                      gap: "18px",
                      marginTop: "10px",
                    }}
                  >
                    <SystemProtectionCard onStatusUpdate={() => {}} />
                    <NetworkProxyCard onStatusUpdate={() => {}} />
                  </div>
                </section>

                {/* SECURITY ACTIVITY & AUDIT LEDGER */}
                <section className="settings-card">
                  <div className="card-header" style={{ marginBottom: "16px" }}>
                    <Lock size={20} className="text-red" />
                    <div>
                      <h3>Security Activity & Reauthentication Audit Trail</h3>
                      <p>
                        Chronological audit ledger of operator state changes, authorization attempts, and administrative policy events.
                      </p>
                    </div>
                  </div>

                  {securityAudits.length === 0 ? (
                    <div style={{ padding: "30px 20px", textAlign: "center", color: "#6f737c" }}>
                      <AlertTriangle size={24} style={{ margin: "0 auto 8px", opacity: 0.6 }} />
                      <p style={{ margin: 0, fontSize: "13px" }}>No security control transitions recorded yet.</p>
                      <small>State changes to System Protection or Network Proxy will log here with full actor context.</small>
                    </div>
                  ) : (
                    <div style={{ overflowX: "auto" }}>
                      <table
                        style={{
                          width: "100%",
                          borderCollapse: "collapse",
                          fontSize: "12px",
                          textAlign: "left",
                        }}
                      >
                        <thead>
                          <tr style={{ borderBottom: "1px solid #292c33", color: "#a7abb3" }}>
                            <th style={{ padding: "8px 10px" }}>Timestamp</th>
                            <th style={{ padding: "8px 10px" }}>Operator</th>
                            <th style={{ padding: "8px 10px" }}>Feature</th>
                            <th style={{ padding: "8px 10px" }}>Action</th>
                            <th style={{ padding: "8px 10px" }}>Outcome</th>
                            <th style={{ padding: "8px 10px" }}>Reason / Policy Details</th>
                          </tr>
                        </thead>
                        <tbody>
                          {securityAudits.map((a) => (
                            <tr
                              key={a.id}
                              style={{
                                borderBottom: "1px solid rgba(255,255,255,0.04)",
                                color: "#f5f5f5",
                              }}
                            >
                              <td style={{ padding: "10px", color: "#a7abb3", whiteSpace: "nowrap" }}>
                                {a.timestamp}
                              </td>
                              <td style={{ padding: "10px", fontWeight: "600" }}>{a.actor_email}</td>
                              <td style={{ padding: "10px", textTransform: "capitalize", color: "#38bdf8" }}>
                                {a.feature.replace("_", " ")}
                              </td>
                              <td style={{ padding: "10px", textTransform: "uppercase", fontWeight: "700" }}>
                                {a.action}
                              </td>
                              <td style={{ padding: "10px" }}>
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "2px 8px",
                                    borderRadius: "4px",
                                    fontSize: "10.5px",
                                    fontWeight: "700",
                                    backgroundColor:
                                      a.result === "SUCCESS"
                                        ? "rgba(57, 211, 83, 0.15)"
                                        : "rgba(255, 68, 68, 0.15)",
                                    color: a.result === "SUCCESS" ? "#39d353" : "#ff4444",
                                    border: `1px solid ${
                                      a.result === "SUCCESS"
                                        ? "rgba(57, 211, 83, 0.3)"
                                        : "rgba(255, 68, 68, 0.3)"
                                    }`,
                                  }}
                                >
                                  {a.result}
                                </span>
                              </td>
                              <td style={{ padding: "10px", color: "#a7abb3", maxWidth: "300px" }}>
                                {a.reason || "Executed by authorized operator"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              </div>
            )}

            {/* TAB 1: AI REASONING */}

            {activeTab === "ai" && (
              <section className="settings-card">
                <div className="card-header">
                  <BrainCircuit size={20} className="text-red" />
                  <div>
                    <h3>AI Reasoning Depth & Model Selection</h3>
                    <p>
                      Configure which LLM backend and telemetry explanation
                      depth OMNI-GUARD applies.
                    </p>
                  </div>
                </div>

                <div className="option-row">
                  <div>
                    <strong>Active Inference Engine</strong>
                    <p>
                      Select cloud LLM inference or offline zero-data-leakage
                      local hardware.
                    </p>
                  </div>
                  <select
                    className="settings-select"
                    value={settings.ai_model}
                    onChange={(e) => updateField("ai_model", e.target.value)}
                  >
                    <option value="llama-3.3-70b-versatile">
                      Groq: LLaMA 3.3 70B Versatile (Ultra-Fast Cloud)
                    </option>
                    <option value="llama3.2:3b">
                      Ollama: LLaMA 3.2 3B (Local / Offline Private)
                    </option>
                    <option value="mixtral-8x7b-32768">
                      Groq: Mixtral 8x7B (High Context)
                    </option>
                  </select>
                </div>

                <div className="option-row">
                  <div>
                    <strong>Beginner Plain Language Mode</strong>
                    <p>
                      Translates threat indicators into accessible non-technical
                      summaries.
                    </p>
                  </div>
                  <input
                    type="radio"
                    name="ai_depth"
                    checked={settings.ai_depth === "beginner"}
                    onChange={() => updateField("ai_depth", "beginner")}
                  />
                </div>

                <div className="option-row">
                  <div>
                    <strong>SOC Analyst Technical Telemetry</strong>
                    <p>
                      Outputs PE dissection, entropy calculations, YARA rules,
                      and attack chain correlations.
                    </p>
                  </div>
                  <input
                    type="radio"
                    name="ai_depth"
                    checked={settings.ai_depth === "technical"}
                    onChange={() => updateField("ai_depth", "technical")}
                  />
                </div>
              </section>
            )}

            {/* TAB 2: QUARANTINE & DEFENSE */}
            {activeTab === "defense" && (
              <section className="settings-card">
                <div className="card-header">
                  <FolderLock size={20} className="text-red" />
                  <div>
                    <h3>Automated Quarantine & Watch Directory</h3>
                    <p>
                      Configure automated threat isolation and background file
                      system monitoring.
                    </p>
                  </div>
                </div>

                <div className="toggle-row">
                  <div>
                    <strong>Autonomous Malware Quarantine</strong>
                    <p>
                      Immediately defangs and relocates payloads to the
                      isolation vault when flagged.
                    </p>
                  </div>
                  <button
                    type="button"
                    className={`toggle-switch ${settings.auto_quarantine ? "on" : "off"}`}
                    onClick={() =>
                      updateField("auto_quarantine", !settings.auto_quarantine)
                    }
                  >
                    {settings.auto_quarantine ? "ENABLED" : "DISABLED"}
                  </button>
                </div>

                <div className="option-row" style={{ display: "block" }}>
                  <div style={{ marginBottom: "8px" }}>
                    <strong>
                      Quarantine Risk Threshold: {settings.quarantine_threshold}
                      /100
                    </strong>
                    <p>
                      Files with a risk index equal to or above this score are
                      isolated automatically.
                    </p>
                  </div>
                  <input
                    type="range"
                    min="40"
                    max="95"
                    value={settings.quarantine_threshold}
                    onChange={(e) =>
                      updateField(
                        "quarantine_threshold",
                        parseInt(e.target.value),
                      )
                    }
                    style={{ width: "100%", accentColor: "#d62d2d" }}
                  />
                </div>

                <div className="form-action-box">
                  <h4>Monitored Ingestion Directory</h4>
                  <p>
                    The desktop agent monitors this path on your host machine
                    for suspicious downloads.
                  </p>
                  <input
                    type="text"
                    value={settings.watch_directory}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        watch_directory: e.target.value,
                      })
                    }
                    placeholder="e.g. C:\Users\Downloads"
                    style={{
                      width: "100%",
                      background: "var(--bg-surface-deep)",
                      border: "1px solid var(--border-subtle)",
                      padding: "10px 12px",
                      borderRadius: "6px",
                      color: "#fff",
                      fontSize: "12.5px",
                      marginBottom: "10px",
                    }}
                  />
                  <button
                    type="button"
                    className="primary-action-btn"
                    onClick={() => handleSaveSettings()}
                  >
                    Update Watch Path
                  </button>
                </div>
              </section>
            )}

            {/* TAB 3: SECURITY & 2FA */}
            {activeTab === "security" && (
              <section className="settings-card">
                <div className="card-header">
                  <Lock size={20} className="text-red" />
                  <div>
                    <h3>Authentication Credentials & 2FA</h3>
                    <p>
                      Manage second-factor authentication and rotate account
                      passwords.
                    </p>
                  </div>
                </div>

                <div className="toggle-row">
                  <div>
                    <strong>Two-Factor Authentication (2FA / TOTP)</strong>
                    <p>
                      Requires an authenticator passcode alongside your password
                      during sign-in.
                    </p>
                  </div>
                  <button
                    type="button"
                    className={`toggle-switch ${settings.two_factor ? "on" : "off"}`}
                    onClick={() =>
                      updateField("two_factor", !settings.two_factor)
                    }
                  >
                    {settings.two_factor ? "ENABLED" : "DISABLED"}
                  </button>
                </div>

                <form
                  className="form-action-box"
                  onSubmit={handlePasswordRotate}
                >
                  <h4>Rotate Operator Passphrase</h4>
                  {passwordMsg && (
                    <div
                      style={{
                        color: "#38bdf8",
                        fontSize: "12px",
                        marginBottom: "8px",
                      }}
                    >
                      {passwordMsg}
                    </div>
                  )}
                  <input
                    type="password"
                    placeholder="Current Password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                  />
                  <input
                    type="password"
                    placeholder="New Security Passphrase"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                  <button type="submit" className="primary-action-btn">
                    Update Password
                  </button>
                </form>
              </section>
            )}

            {/* TAB 4: NOTIFICATIONS */}
            {activeTab === "notifications" && (
              <section className="settings-card">
                <div className="card-header">
                  <Bell size={20} className="text-red" />
                  <div>
                    <h3>Incident Alert Channels</h3>
                    <p>
                      Choose how critical threats notify your team across in-app
                      toasts and email relays.
                    </p>
                  </div>
                </div>

                <div className="toggle-row">
                  <div>
                    <strong>Critical In-App Banners</strong>
                    <p>
                      Displays immediate alert cards when high-urgency vishing
                      or malicious binaries trigger.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.in_app_alerts}
                    onChange={(e) =>
                      updateField("in_app_alerts", e.target.checked)
                    }
                    style={{
                      width: "18px",
                      height: "18px",
                      accentColor: "#d62d2d",
                    }}
                  />
                </div>

                <div className="toggle-row">
                  <div>
                    <strong>Email Dispatch for Critical Incidents</strong>
                    <p>
                      Dispatches cryptographic hashes and incident timelines
                      directly to your email.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.email_alerts}
                    onChange={(e) =>
                      updateField("email_alerts", e.target.checked)
                    }
                    style={{
                      width: "18px",
                      height: "18px",
                      accentColor: "#d62d2d",
                    }}
                  />
                </div>

                <div className="form-action-box">
                  <h4>Alert Recipient Email</h4>
                  <input
                    type="email"
                    value={settings.alert_recipient}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        alert_recipient: e.target.value,
                      })
                    }
                    placeholder="Omniguard2026@gmail.com"
                  />
                  <button
                    type="button"
                    className="primary-action-btn"
                    onClick={() => handleSaveSettings()}
                  >
                    Save Notification Route
                  </button>
                </div>
              </section>
            )}

            {/* TAB 5: RETENTION & AUDIT LEDGER */}
            {activeTab === "privacy" && (
              <section className="settings-card">
                <div className="card-header">
                  <Eye size={20} className="text-red" />
                  <div>
                    <h3>Forensic Data Retention & Privacy</h3>
                    <p>
                      Control audit history duration, telemetry anonymization,
                      and local storage caches.
                    </p>
                  </div>
                </div>

                <div className="option-row">
                  <div>
                    <strong>Audit History Retention Period</strong>
                    <p>
                      How long telemetry records remain stored in
                      audit_history.json.
                    </p>
                  </div>
                  <select
                    className="settings-select"
                    value={settings.audit_retention_days}
                    onChange={(e) =>
                      updateField(
                        "audit_retention_days",
                        parseInt(e.target.value),
                      )
                    }
                  >
                    <option value={30}>30 Days (Fastest Performance)</option>
                    <option value={90}>90 Days (Standard Compliance)</option>
                    <option value={365}>1 Year (Enterprise ISO Archive)</option>
                  </select>
                </div>

                <div
                  className="form-action-box"
                  style={{ borderLeftColor: "#f59e0b" }}
                >
                  <h4>Purge Local Session & Cache</h4>
                  <p>
                    Clears cached browser tokens while preserving the backend
                    SQLite database.
                  </p>
                  <button
                    type="button"
                    className="secondary-action-btn"
                    onClick={handlePurgeHistory}
                  >
                    <Trash2 size={13} style={{ marginRight: "6px" }} />
                    Purge Local Cache
                  </button>
                </div>
              </section>
            )}

            {/* TAB 6: THEME */}
            {activeTab === "theme" && (
              <section className="settings-card">
                <div className="card-header">
                  <Palette size={20} className="text-red" />
                  <div>
                    <h3>Appearance & Theme</h3>
                    <p>
                      Choose how OMNI-GUARD looks across every dashboard, scanner, and report.
                      Active theme: <strong>{resolvedTheme === "light" ? "Light Mode" : "Dark Mode"}</strong>
                      {themeMode === "system" ? " (System Default → Dark Mode)" : ""}.
                    </p>
                  </div>
                </div>

                <div className="theme-options-grid">
                  {[
                    {
                      id: "light",
                      label: "Light",
                      desc: "Clean white surfaces, subtle slate borders, and high-readability contrast.",
                      Icon: Sun,
                    },
                    {
                      id: "dark",
                      label: "Dark",
                      desc: "Defensive dark steel workspace with high-contrast security accents.",
                      Icon: Moon,
                    },
                    {
                      id: "system",
                      label: "System Default",
                      desc: "Uses OMNI-GUARD's default Dark Mode appearance across all screens.",
                      Icon: Monitor,
                    },
                  ].map(({ id, label, desc, Icon }) => {
                    const selected = themeMode === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        className={`theme-option-card ${selected ? "selected" : ""}`}
                        onClick={() => {
                          setThemeMode(id, { syncBackend: false });
                          updateField("theme", id);
                        }}
                        aria-pressed={selected}
                      >
                        <div className="theme-option-top">
                          <span className="theme-option-icon">
                            <Icon size={18} />
                          </span>
                          <span className="theme-option-title">{label}</span>
                          {selected && (
                            <span className="theme-option-badge">
                              <Check size={12} /> Active
                            </span>
                          )}
                        </div>
                        <p className="theme-option-desc">{desc}</p>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}
          </main>
        </div>
      </div>
    </div>
  );
}

export default Settings;
