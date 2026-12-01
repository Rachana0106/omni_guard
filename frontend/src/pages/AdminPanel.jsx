import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import Pagination from "../components/Pagination";
import {
  ShieldAlert,
  Users,
  Server,
  ArrowLeft,
  Search,
  FileCheck,
  Globe2,
  Mic2,
  Monitor,
  RefreshCw,
  Bot,
  X,
  Power,
  Lock,
  AlertTriangle,
  Sliders,
  Shield,
  Clock,
  CheckCircle2,
  AlertCircle,
  FileText,
  UserCheck,
  ShieldCheck,
  Download,
  KeyRound,
  UserPlus,
  Trash2,
  Flame,
  Eye,
} from "lucide-react";
import "./AdminPanel.css";
import { API_BASE } from "../services/api";

const ROLE_PREVIEW_MAP = {
  "Admin": {
    level: "Unified Administrator",
    description: "Full platform administration, user management, engine controls, firewall rules, and feedback triage.",
    badgeClass: "super-admin",
    rights: [
      "Engine & Daemon Control",
      "User & Role Management",
      "Emergency Lockdown Authority",
      "Global Policy & Firewall Rules",
      "User Feedback Review & Status Management",
      "Audit Trail Export",
    ],
  },
  "User": {
    level: "Standard User",
    description: "Standard security monitoring, URL/file/voice scanning, and personal profile/feedback access.",
    badgeClass: "security-analyst",
    rights: [
      "Dashboard & Threat Center Monitoring",
      "Web, File & Voice Security Scans",
      "Personal Scan History & Reports",
      "Profile & Feedback Submission",
    ],
  },
};
// Normalize legacy role strings cleanly
ROLE_PREVIEW_MAP["Super Admin"] = ROLE_PREVIEW_MAP["Admin"];
ROLE_PREVIEW_MAP["admin"] = ROLE_PREVIEW_MAP["Admin"];
ROLE_PREVIEW_MAP["Security Analyst"] = ROLE_PREVIEW_MAP["User"];
ROLE_PREVIEW_MAP["Incident Responder"] = ROLE_PREVIEW_MAP["User"];
ROLE_PREVIEW_MAP["Compliance Auditor"] = ROLE_PREVIEW_MAP["User"];
ROLE_PREVIEW_MAP["user"] = ROLE_PREVIEW_MAP["User"];

function AdminPanel() {
  const navigate = useNavigate();

  // Active Authenticated Admin from Session
  const adminSession = (() => {
    try {
      const stored = sessionStorage.getItem("omniAdminSession");
      return stored ? { ...JSON.parse(stored), name: "admin" } : { name: "admin", role: "Admin" };
    } catch {
      return { name: "admin", role: "Admin" };
    }
  })();

  // Navigation Tabs: "software" | "iam" | "ai" | "policies" | "audit" | "credentials"
  const [activeTab, setActiveTab] = useState("software");

  // Telemetry & Server States
  const [usersList, setUsersList] = useState([]);
  const [engineStates, setEngineStates] = useState({
    web: { name: "Web Protection", online: true, latency: "0ms", memory: "42 MB" },
    file: { name: "File Protection", online: true, latency: "1ms", memory: "68 MB" },
    voice: { name: "Voice Protection", online: true, latency: "0ms", memory: "55 MB" },
    endpoint: { name: "Endpoint Protection", online: true, latency: "0ms", memory: "31 MB" },
  });
  const [lockdownActive, setLockdownActive] = useState(false);
  const [governanceLogs, setGovernanceLogs] = useState([]);
  const [govPage, setGovPage] = useState(1);
  const [govPageSize, setGovPageSize] = useState(10);
  const [hostProcesses, setHostProcesses] = useState([]);
  const [blockedIps, setBlockedIps] = useState([]);
  const [newBlockIp, setNewBlockIp] = useState("");
  const [newBlockReason, setNewBlockReason] = useState("");

  const [searchQuery, setSearchQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState("ALL");
  const [isLoading, setIsLoading] = useState(true);
  const [toastMessage, setToastMessage] = useState(null);

  // UTC Live Clock
  const [currentTime, setCurrentTime] = useState(new Date().toUTCString().replace("GMT", "UTC"));
  useEffect(() => {
    const timer = setInterval(() => {
      setCurrentTime(new Date().toUTCString().replace("GMT", "UTC"));
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  // Modals States
  const [isAddUserModalOpen, setIsAddUserModalOpen] = useState(false);
  const [newUserData, setNewUserData] = useState({ name: "", email: "", password: "", role: "User", organization: "OMNI Defense" });

  const [selectedUserForRole, setSelectedUserForRole] = useState(null);
  const [modalRoleSelection, setModalRoleSelection] = useState("User");
  const [feedbackList, setFeedbackList] = useState([]);
  const [feedbackFilter, setFeedbackFilter] = useState("ALL");

  const [selectedUserForPasswordReset, setSelectedUserForPasswordReset] = useState(null);
  const [directNewPassword, setDirectNewPassword] = useState("");

  // Master Password Rotation Form
  const [currentMasterPwd, setCurrentMasterPwd] = useState("");
  const [newMasterPwd, setNewMasterPwd] = useState("");
  const [confirmMasterPwd, setConfirmMasterPwd] = useState("");

  // AI Brain Config
  const [aiConfig, setAiConfig] = useState({
    model: "llama-3.3-70b-versatile",
    temperature: 0.3,
    ai_depth: "technical",
  });

  // Policies Tab State
  const [policies, setPolicies] = useState({
    autoQuarantineThreshold: 75,
    strictTls: true,
    enforceMfa: false,
    emailAlerts: true,
  });

  const [controlPolicy, setControlPolicy] = useState({
    protection_user_toggle_allowed: true,
    proxy_user_toggle_allowed: true,
    protection_enforced_state: "permissive",
    proxy_port: 8899,
    ssrf_protection_enabled: true,
    policy_version: "1.0.0",
  });
  const [protectionStatus, setProtectionStatus] = useState(null);
  const [, setProxyStatus] = useState(null);


  // Central OMNI Copilot Integration
  useCopilot();

  usePageCopilotContext({
    page: "Admin Panel",
    route: "/admin",
    purpose: "Super Admin root SOC governance, daemon controls, user IAM, hardware tasks, and security engines",
    availableActions: ["Toggle defense engines", "Kill system processes", "Manage users & roles", "Deploy security rules"],
    currentInput: null,
    currentResult: {
      adminSession: adminSession?.name || "Super Admin",
      totalUsers: usersList.length,
      systemTasksCount: hostProcesses.length,
    },
    errors: [],
  });

  // Toast helper
  const showToast = (msg) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 4000);
  };

  // Inspected User for Modal 4 (Operator Detail & Telemetry)
  const [inspectedUser, setInspectedUser] = useState(null);
  const [, setIsInspectingLoading] = useState(false);

  // Secure Header Generator with Admin Token & Identity
  const getAdminHeaders = (extra = {}) => {
    const token = sessionStorage.getItem("omniAdminToken") || localStorage.getItem("omniToken") || "";
    const headers = { ...extra };
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    const adminEmail = `${(adminSession?.name || "admin").toLowerCase()}@omni-guard.local`;
    headers["X-Actor-Email"] = adminEmail;
    return headers;
  };

  const handleInspectUser = async (userId) => {
    setIsInspectingLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/admin/users/${userId}`, {
        headers: getAdminHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setInspectedUser(data);
      } else {
        showToast("Failed to load operator telemetry details.");
      }
    } catch {
      showToast("Error retrieving operator details.");
    } finally {
      setIsInspectingLoading(false);
    }
  };

  // Load All Admin Data
  const fetchAdminData = async () => {
    try {
      const [usersRes, enginesRes, auditRes, procRes, firewallRes, policyRes, protRes, proxyRes, fbRes] = await Promise.all([
        fetch(`${API_BASE}/api/admin/users`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/engines`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/governance-audit`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/processes`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/firewall`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/security-controls/policy`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/protection/status`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/proxy/status`, { headers: getAdminHeaders() }),
        fetch(`${API_BASE}/api/admin/feedback`, { headers: getAdminHeaders() }),
      ]);
      if ([usersRes, enginesRes, auditRes].some((r) => r.status === 401 || r.status === 403)) {
        window.dispatchEvent(new Event("omniAdminExpired"));
        return;
      }
      if (fbRes.ok) {
        const fbData = await fbRes.json();
        setFeedbackList(fbData.feedback || []);
      }

      if (usersRes.ok) {
        const uData = await usersRes.json();
        setUsersList(uData.users || []);
        if (uData.lockdown_active !== undefined) setLockdownActive(uData.lockdown_active);
      }
      if (enginesRes.ok) {
        const eData = await enginesRes.json();
        setEngineStates(eData.engines || {});
        if (eData.lockdown_active !== undefined) setLockdownActive(eData.lockdown_active);
      }
      if (auditRes.ok) {
        const aData = await auditRes.json();
        setGovernanceLogs(aData.logs || []);
      }
      if (procRes.ok) {
        const pData = await procRes.json();
        setHostProcesses(pData.processes || []);
      }
      if (firewallRes.ok) {
        const fData = await firewallRes.json();
        setBlockedIps(fData.blocked_ips || []);
      }
      if (policyRes.ok) {
        const polData = await policyRes.json();
        if (polData.policy) setControlPolicy(polData.policy);
      }
      if (protRes.ok) {
        const prData = await protRes.json();
        if (prData.data) setProtectionStatus(prData.data);
      }
      if (proxyRes.ok) {
        const pxData = await proxyRes.json();
        if (pxData.data) setProxyStatus(pxData.data);
      }
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  const handleUpdateControlPolicy = async (updates) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/security-controls/policy`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ...updates,
          actor_email: adminSession.name || "Super Admin",
        }),
      });
      if (res.ok) {
        const json = await res.json();
        if (json.policy) setControlPolicy(json.policy);
        showToast("Security control governance policy updated.");
      } else {
        showToast("Failed to update control policy.");
      }
    } catch {
      showToast("Error connecting to server for policy update.");
    }
  };


  useEffect(() => {
    Promise.resolve().then(fetchAdminData);
    const interval = setInterval(fetchAdminData, 7000);
    return () => clearInterval(interval);
  }, []);

  // Lock session and return to gate
  const handleLockAdminSession = () => {
    sessionStorage.removeItem("omniAdminSession");
    sessionStorage.removeItem("omniAdminToken");
    navigate("/dashboard");
  };

  // Toggle defensive engine
  const handleToggleEngine = async (engKey) => {
    const nextState = !engineStates[engKey]?.online;
    setEngineStates((prev) => ({
      ...prev,
      [engKey]: { ...prev[engKey], online: nextState },
    }));

    try {
      const res = await fetch(`${API_BASE}/api/admin/engine/toggle`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ engine_name: engKey, enabled: nextState }),
      });
      if (res.ok) {
        showToast(`Engine '${engKey.toUpperCase()}' set to ${nextState ? "ONLINE" : "DISABLED"}.`);
        fetchAdminData();
      }
    } catch {
      showToast("Gateway error toggling engine.");
    }
  };

  // Toggle Emergency Lockdown
  const handleToggleLockdown = async () => {
    const nextLockdown = !lockdownActive;
    try {
      const res = await fetch(`${API_BASE}/api/admin/lockdown`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: nextLockdown,
          reason: nextLockdown ? "Super Admin initiated emergency isolation" : "Super Admin restored normal operations",
          actor_email: `${adminSession.name.toLowerCase()}@omni-guard.local`,
        }),
      });
      if (res.ok) {
        setLockdownActive(nextLockdown);
        showToast(
          nextLockdown
            ? "CRITICAL: Platform Lockdown ACTIVATED. All vectors sealed."
            : "Lockdown CLEARED. Normal telemetry resumed."
        );
        fetchAdminData();
      }
    } catch {
      showToast("Error updating lockdown status.");
    }
  };

  // Control Desktop Sentinel
  const handleSentinelAction = async (action) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/sentinel/action`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ action }),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(data.message || `Sentinel action ${action} executed.`);
        fetchAdminData();
      }
    } catch {
      showToast("Failed to communicate with Desktop Sentinel process.");
    }
  };

  // Terminate a host process directly
  const handleKillProcess = async (pid, procName) => {
    if (!window.confirm(`Are you sure you want to terminate process ${procName} (PID: ${pid})?`)) return;

    try {
      const res = await fetch(`${API_BASE}/api/admin/process/kill`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ pid }),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(`Process ${procName} (PID: ${pid}) terminated.`);
        fetchAdminData();
      } else {
        showToast(data.detail || "Failed to terminate process.");
      }
    } catch {
      showToast("Error sending process kill signal.");
    }
  };

  // Purge System Cache
  const handlePurgeCache = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/system/purge-cache`, {
        method: "POST",
        headers: getAdminHeaders(),
      });
      if (res.ok) showToast("System telemetry buffers purged.");
    } catch {
      showToast("Error purging cache.");
    }
  };

  // Purge Quarantine Vault
  const handlePurgeVault = async () => {
    if (!window.confirm("Permanently delete all quarantined malware artifacts?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/admin/system/quarantine-purge`, {
        method: "POST",
        headers: getAdminHeaders(),
      });
      const data = await res.json();
      if (res.ok) showToast(data.message);
    } catch {
      showToast("Error purging quarantine vault.");
    }
  };

  // Add / Provision New Operator
  const handleCreateUser = async (e) => {
    e.preventDefault();
    if (!newUserData.email || !newUserData.password) {
      showToast("Email and Password are required.");
      return;
    }

    try {
      const res = await fetch(`${API_BASE}/api/admin/user/create`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(newUserData),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(`Operator '${newUserData.name}' created successfully.`);
        setIsAddUserModalOpen(false);
        setNewUserData({ name: "", email: "", password: "", role: "Security Analyst", organization: "OMNI Defense" });
        fetchAdminData();
      } else {
        showToast(data.detail || "Failed to create operator account.");
      }
    } catch {
      showToast("Network error creating user.");
    }
  };

  // Direct Password Reset for any user
  const handleDirectPasswordReset = async (e) => {
    e.preventDefault();
    if (!directNewPassword || directNewPassword.length < 8) {
      showToast("New password must be at least 8 characters.");
      return;
    }

    try {
      const res = await fetch(`${API_BASE}/api/admin/user/reset-password`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          user_id: selectedUserForPasswordReset.id,
          new_password: directNewPassword,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(`Password for ${selectedUserForPasswordReset.name} reset successfully.`);
        setSelectedUserForPasswordReset(null);
        setDirectNewPassword("");
      } else {
        showToast(data.detail || "Failed to reset password.");
      }
    } catch {
      showToast("Error resetting password.");
    }
  };

  // Delete User
  const handleDeleteUser = async (user) => {
    if (!window.confirm(`Permanently delete operator ${user.name} (${user.email})?`)) return;

    try {
      const res = await fetch(`${API_BASE}/api/admin/user/${user.id}`, {
        method: "DELETE",
        headers: getAdminHeaders(),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(`Operator #${user.id} deleted.`);
        fetchAdminData();
      } else {
        showToast(data.detail || "Could not delete operator.");
      }
    } catch {
      showToast("Error deleting operator.");
    }
  };

  // Save Role Clearance Update
  const handleSaveRole = async () => {
    if (!selectedUserForRole) return;
    try {
      const res = await fetch(`${API_BASE}/api/admin/user/role`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          user_id: selectedUserForRole.id,
          new_role: modalRoleSelection,
          actor_email: `${adminSession.name.toLowerCase()}@omni-guard.local`,
        }),
      });

      if (res.ok) {
        showToast(`Clearance for #${selectedUserForRole.id} updated to ${modalRoleSelection}.`);
        setSelectedUserForRole(null);
        fetchAdminData();
      }
    } catch {
      showToast("Error updating operator role.");
    }
  };

  // Toggle User Status (Active vs Suspended)
  const handleToggleUserStatus = async (user) => {
    const nextStatus = user.status === "Active" ? "Suspended" : "Active";
    try {
      const res = await fetch(`${API_BASE}/api/admin/user/status`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          user_id: user.id,
          status: nextStatus,
          actor_email: `${adminSession.name.toLowerCase()}@omni-guard.local`,
        }),
      });

      if (res.ok) {
        showToast(`Operator '${user.email}' status set to ${nextStatus}.`);
        fetchAdminData();
      }
    } catch {
      showToast("Error updating account status.");
    }
  };

  // Add Blocked IP to Firewall
  const handleBlockIp = async (e) => {
    e.preventDefault();
    if (!newBlockIp.trim()) return;

    try {
      const res = await fetch(`${API_BASE}/api/admin/firewall/ip`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ip: newBlockIp.trim(),
          action: "block",
          reason: newBlockReason.trim() || "Administrative Block",
        }),
      });
      if (res.ok) {
        showToast(`IP ${newBlockIp} added to firewall blacklist.`);
        setNewBlockIp("");
        setNewBlockReason("");
        fetchAdminData();
      }
    } catch {
      showToast("Error adding firewall rule.");
    }
  };

  // Unblock IP
  const handleUnblockIp = async (ip) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/firewall/ip`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ ip, action: "unblock" }),
      });
      if (res.ok) {
        showToast(`IP ${ip} unblocked.`);
        fetchAdminData();
      }
    } catch {
      showToast("Error unblocking IP.");
    }
  };

  // Save AI Config
  const handleSaveAiConfig = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/ai/config`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(aiConfig),
      });
      if (res.ok) showToast("AI Brain configuration deployed.");
    } catch {
      showToast("Error updating AI configuration.");
    }
  };

  // Rotate Master Password
  const handleRotateMasterPassword = async (e) => {
    e.preventDefault();
    if (!currentMasterPwd || !newMasterPwd) {
      showToast("All password fields are required.");
      return;
    }
    if (newMasterPwd !== confirmMasterPwd) {
      showToast("New password confirmation does not match.");
      return;
    }
    if (newMasterPwd.length < 8) {
      showToast("New password must be at least 8 characters.");
      return;
    }

    try {
      const res = await fetch(`${API_BASE}/api/admin/change-master-password`, {
        method: "POST",
        headers: getAdminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          current_password: currentMasterPwd,
          new_password: newMasterPwd,
          actor_name: adminSession.name,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        showToast("Administrator password updated successfully.");
        setCurrentMasterPwd("");
        setNewMasterPwd("");
        setConfirmMasterPwd("");
      } else {
        showToast(data.detail || "Failed to rotate master password.");
      }
    } catch {
      showToast("Network error rotating master password.");
    }
  };

  // Filtered operators
  const filteredUsers = usersList.filter((u) => {
    const matchesSearch =
      u.name?.toLowerCase().includes(searchQuery.toLowerCase()) ||
      u.email?.toLowerCase().includes(searchQuery.toLowerCase()) ||
      u.organization?.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesRole = roleFilter === "ALL" || u.role === roleFilter;
    return matchesSearch && matchesRole;
  });

  const onlineEnginesCount = Object.values(engineStates).filter((e) => e.online).length;



  return (
    <div className="admin-exec-root">
      {/* Toast Notification */}
      {toastMessage && (
        <div
          style={{
            position: "fixed",
            top: "70px",
            right: "24px",
            background: "var(--bg-surface)",
            border: "1px solid var(--admin-amber)",
            boxShadow: "0 8px 25px rgba(0,0,0,0.7), 0 0 15px var(--admin-amber-glow)",
            color: "#fff",
            padding: "12px 20px",
            borderRadius: "8px",
            fontSize: "12.5px",
            fontWeight: "600",
            zIndex: 1100,
            display: "flex",
            alignItems: "center",
            gap: "10px",
          }}
        >
          <ShieldAlert size={16} color="#f59e0b" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* TOP COMMAND BAR */}
      <header className="admin-exec-topbar">
        <div className="topbar-brand">
          <div className="topbar-shield-icon">
            <ShieldAlert size={22} />
          </div>
          <div className="topbar-brand-text">
            <h2>
              OMNI-GUARD ROOT CONSOLE
              <span className="topbar-clearance-pill">ROOT L5</span>
            </h2>
            <small>Autonomous Multi-Vector Defense & System Command Center</small>
          </div>
        </div>

        {/* Real-time Telemetry Cluster */}
        <div className="topbar-telemetry-cluster">
          <div className="telemetry-node">
            <span className="heartbeat-dot" />
            <span style={{ color: "var(--text-secondary)" }}>CONTAINMENT:</span>
            <strong style={{ color: lockdownActive ? "#ef4444" : "#10b981" }}>
              {lockdownActive ? "LOCKDOWN ARMED" : "NOMINAL"}
            </strong>
          </div>
          <span style={{ color: "rgba(255,255,255,0.15)" }}>•</span>
          <div className="telemetry-node">
            <Clock size={13} color="#f59e0b" />
            <span style={{ color: "var(--text-secondary)", fontFamily: "monospace" }}>{currentTime}</span>
          </div>
        </div>

        {/* Topbar Actions & Admin Identity */}
        <div className="topbar-actions-right">
          {/* Active Admin Pill */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              background: "rgba(245, 158, 11, 0.12)",
              border: "1px solid rgba(245, 158, 11, 0.35)",
              padding: "5px 12px",
              borderRadius: "20px",
              fontSize: "12px",
              color: "#fbbf24",
              fontWeight: "700",
            }}
          >
            <UserCheck size={14} />
            <span>Admin: {adminSession.name}</span>
          </div>

          {/* Lockdown Switch */}
          <button
            type="button"
            className={`btn-lockdown ${lockdownActive ? "active-lockdown" : ""}`}
            onClick={handleToggleLockdown}
            title="Trigger platform-wide containment lockdown"
          >
            <AlertTriangle size={14} />
            <span>{lockdownActive ? "DISARM LOCKDOWN" : "EMERGENCY LOCKDOWN"}</span>
          </button>

          {/* Lock Session / Logout */}
          <button
            type="button"
            onClick={handleLockAdminSession}
            title="Lock administrative session"
            style={{
              background: "rgba(239, 68, 68, 0.1)",
              border: "1px solid rgba(239, 68, 68, 0.3)",
              color: "#f87171",
              padding: "7px 12px",
              borderRadius: "8px",
              fontSize: "11.5px",
              fontWeight: "600",
              cursor: "pointer",
              display: "flex",
              alignItems: "center",
              gap: "5px",
            }}
          >
            <Lock size={13} />
            <span>Lock Session</span>
          </button>

          {/* Return to Dashboard */}
          <button
            type="button"
            className="btn-return-dash"
            onClick={() => navigate("/dashboard")}
            title="Exit Root Console and return to Operator Dashboard"
          >
            <ArrowLeft size={14} />
            <span>Dashboard</span>
          </button>
        </div>
      </header>

      {/* 3 SUPER ADMINS SYNCHRONIZATION BANNER */}
      <div style={{ padding: "12px 28px 0" }}>
        <div className="super-admins-banner">
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <KeyRound size={18} color="#f59e0b" />
            <div>
              <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>
                Root Administrative Authority (Synchronized Clearance)
              </strong>
              <small style={{ display: "block", fontSize: "11px", color: "var(--text-secondary)" }}>
                Unified Platform Administrator Console:
              </small>
            </div>
          </div>

          <div className="super-admin-pill-group">
            <span className="super-admin-pill" style={{ borderColor: "#f59e0b" }}>
              ★ admin (Administrator)
            </span>
          </div>
        </div>
      </div>

      {/* 6 GOVERNANCE TABS */}
      <nav className="admin-tabs-nav">
        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "software" ? "active" : ""}`}
          onClick={() => setActiveTab("software")}
        >
          <Server size={15} />
          <span>Software, Daemons & Processes</span>
          <span className="tab-count-badge">{onlineEnginesCount}/4 Online</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "iam" ? "active" : ""}`}
          onClick={() => setActiveTab("iam")}
        >
          <Users size={15} />
          <span>Operator & IAM Management</span>
          <span className="tab-count-badge">{usersList.length} Operators</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "ai" ? "active" : ""}`}
          onClick={() => setActiveTab("ai")}
        >
          <Bot size={15} />
          <span>AI Brain & Heuristics</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "policies" ? "active" : ""}`}
          onClick={() => setActiveTab("policies")}
        >
          <Sliders size={15} />
          <span>Policies & IP Firewall</span>
          <span className="tab-count-badge">{blockedIps.length} Blocked</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "audit" ? "active" : ""}`}
          onClick={() => setActiveTab("audit")}
        >
          <FileText size={15} />
          <span>Governance Audit Trail</span>
          <span className="tab-count-badge">{governanceLogs.length} Events</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "credentials" ? "active" : ""}`}
          onClick={() => setActiveTab("credentials")}
        >
          <KeyRound size={15} />
          <span>Admin Passphrase</span>
        </button>

        <button
          type="button"
          className={`admin-tab-btn ${activeTab === "feedback" ? "active" : ""}`}
          onClick={() => setActiveTab("feedback")}
        >
          <FileText size={15} />
          <span>User Feedback</span>
          <span className="tab-count-badge">{feedbackList.length}</span>
        </button>
      </nav>

      {/* MAIN CONTENT AREA */}
      <main className="admin-exec-container">
        {/* =========================================================
            TAB 1: SOFTWARE, DAEMONS, SENTINEL & HOST PROCESSES
        ========================================================= */}
        {activeTab === "software" && (
          <section>
            {/* Desktop Sentinel & Platform Cleanup Controls */}
            <div className="sentinel-control-panel">
              <div>
                <strong style={{ fontSize: "14px", color: "var(--text-primary)", display: "block", marginBottom: "4px" }}>
                  Desktop Sentinel Floating Avatar Daemon
                </strong>
                <p style={{ margin: 0, fontSize: "11.5px", color: "var(--text-secondary)" }}>
                  Autonomous Windows background process supervising user endpoint events and voice greetings.
                </p>
              </div>

              <div className="sentinel-actions-row">
                <button
                  type="button"
                  className="btn-sentinel-action"
                  onClick={() => handleSentinelAction("start")}
                >
                  <Power size={13} color="#10b981" />
                  <span>Start Agent</span>
                </button>
                <button
                  type="button"
                  className="btn-sentinel-action"
                  onClick={() => handleSentinelAction("restart")}
                >
                  <RefreshCw size={13} color="#38bdf8" />
                  <span>Restart Agent</span>
                </button>
                <button
                  type="button"
                  className="btn-sentinel-action btn-sentinel-kill"
                  onClick={() => handleSentinelAction("kill")}
                >
                  <Flame size={13} />
                  <span>Terminate Agent</span>
                </button>
                <button
                  type="button"
                  className="btn-sentinel-action"
                  onClick={handlePurgeCache}
                  title="Purge ephemeral scan telemetry cache"
                >
                  <Trash2 size={13} color="#f59e0b" />
                  <span>Purge Cache</span>
                </button>
                <button
                  type="button"
                  className="btn-sentinel-action"
                  onClick={handlePurgeVault}
                  title="Permanently remove files from encrypted quarantine"
                >
                  <Lock size={13} color="#ef4444" />
                  <span>Purge Vault</span>
                </button>
              </div>
            </div>

            {/* Defense Engines Grid */}
            <div style={{ marginBottom: "24px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
                <h3 style={{ margin: 0, fontSize: "15px", color: "var(--text-primary)" }}>
                  Multi-Vector Autonomous Defense Engines
                </h3>
                <span style={{ fontSize: "11.5px", color: "var(--text-secondary)" }}>
                  Direct OS Daemon Killswitch Controls
                </span>
              </div>

              <div className="engine-grid">
                {/* Web Engine */}
                <div className={`engine-card ${!engineStates.web?.online ? "disabled-engine" : ""}`}>
                  <div className="engine-card-header">
                    <div className="engine-title-group">
                      <div className="engine-vector-icon"><Globe2 size={20} /></div>
                      <div>
                        <strong>Web Protection Vector</strong>
                        <small>DGA Domain Analysis & SSRF Interceptor</small>
                      </div>
                    </div>
                    <span className={`engine-status-pill ${engineStates.web?.online ? "online" : "disabled"}`}>
                      {engineStates.web?.online ? "ONLINE" : "DISABLED"}
                    </span>
                  </div>
                  <div className="engine-meta-row">
                    <div className="engine-meta-item"><span>Latency:</span><strong>{engineStates.web?.latency || "0ms"}</strong></div>
                    <div className="engine-meta-item"><span>RAM:</span><strong>{engineStates.web?.memory || "42 MB"}</strong></div>
                  </div>
                  <div className="engine-action-footer">
                    <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Vector: 01 (HTTP/TLS)</span>
                    <button
                      type="button"
                      className={`engine-toggle-switch ${engineStates.web?.online ? "is-on" : ""}`}
                      onClick={() => handleToggleEngine("web")}
                    >
                      <Power size={13} />
                      <span>{engineStates.web?.online ? "Engaged" : "Disabled"}</span>
                    </button>
                  </div>
                </div>

                {/* File Engine */}
                <div className={`engine-card ${!engineStates.file?.online ? "disabled-engine" : ""}`}>
                  <div className="engine-card-header">
                    <div className="engine-title-group">
                      <div className="engine-vector-icon"><FileCheck size={20} /></div>
                      <div>
                        <strong>File Protection Vector</strong>
                        <small>Shannon Entropy, YARA & PE Static Analyzer</small>
                      </div>
                    </div>
                    <span className={`engine-status-pill ${engineStates.file?.online ? "online" : "disabled"}`}>
                      {engineStates.file?.online ? "ONLINE" : "DISABLED"}
                    </span>
                  </div>
                  <div className="engine-meta-row">
                    <div className="engine-meta-item"><span>Latency:</span><strong>{engineStates.file?.latency || "1ms"}</strong></div>
                    <div className="engine-meta-item"><span>RAM:</span><strong>{engineStates.file?.memory || "68 MB"}</strong></div>
                  </div>
                  <div className="engine-action-footer">
                    <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Vector: 02 (Binaries)</span>
                    <button
                      type="button"
                      className={`engine-toggle-switch ${engineStates.file?.online ? "is-on" : ""}`}
                      onClick={() => handleToggleEngine("file")}
                    >
                      <Power size={13} />
                      <span>{engineStates.file?.online ? "Engaged" : "Disabled"}</span>
                    </button>
                  </div>
                </div>

                {/* Voice Engine */}
                <div className={`engine-card ${!engineStates.voice?.online ? "disabled-engine" : ""}`}>
                  <div className="engine-card-header">
                    <div className="engine-title-group">
                      <div className="engine-vector-icon"><Mic2 size={20} /></div>
                      <div>
                        <strong>Voice Protection Vector</strong>
                        <small>Vishing & Acoustic Cadence Pitch Engine</small>
                      </div>
                    </div>
                    <span className={`engine-status-pill ${engineStates.voice?.online ? "online" : "disabled"}`}>
                      {engineStates.voice?.online ? "ONLINE" : "DISABLED"}
                    </span>
                  </div>
                  <div className="engine-meta-row">
                    <div className="engine-meta-item"><span>Latency:</span><strong>{engineStates.voice?.latency || "0ms"}</strong></div>
                    <div className="engine-meta-item"><span>RAM:</span><strong>{engineStates.voice?.memory || "55 MB"}</strong></div>
                  </div>
                  <div className="engine-action-footer">
                    <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Vector: 03 (Audio/Call)</span>
                    <button
                      type="button"
                      className={`engine-toggle-switch ${engineStates.voice?.online ? "is-on" : ""}`}
                      onClick={() => handleToggleEngine("voice")}
                    >
                      <Power size={13} />
                      <span>{engineStates.voice?.online ? "Engaged" : "Disabled"}</span>
                    </button>
                  </div>
                </div>

                {/* Endpoint Engine */}
                <div className={`engine-card ${!engineStates.endpoint?.online ? "disabled-engine" : ""}`}>
                  <div className="engine-card-header">
                    <div className="engine-title-group">
                      <div className="engine-vector-icon"><Monitor size={20} /></div>
                      <div>
                        <strong>Endpoint Host Sentinel</strong>
                        <small>psutil Hardware Telemetry & Startup Integrity</small>
                      </div>
                    </div>
                    <span className={`engine-status-pill ${engineStates.endpoint?.online ? "online" : "disabled"}`}>
                      {engineStates.endpoint?.online ? "ONLINE" : "DISABLED"}
                    </span>
                  </div>
                  <div className="engine-meta-row">
                    <div className="engine-meta-item"><span>Latency:</span><strong>{engineStates.endpoint?.latency || "0ms"}</strong></div>
                    <div className="engine-meta-item"><span>RAM:</span><strong>{engineStates.endpoint?.memory || "31 MB"}</strong></div>
                  </div>
                  <div className="engine-action-footer">
                    <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>Vector: 04 (psutil)</span>
                    <button
                      type="button"
                      className={`engine-toggle-switch ${engineStates.endpoint?.online ? "is-on" : ""}`}
                      onClick={() => handleToggleEngine("endpoint")}
                    >
                      <Power size={13} />
                      <span>{engineStates.endpoint?.online ? "Engaged" : "Disabled"}</span>
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {/* Live Windows Host Process Task Manager & Killswitch */}
            <div className="iam-section-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
                <div>
                  <h3 style={{ margin: "0 0 4px 0", fontSize: "15px", color: "var(--text-primary)" }}>
                    Live Windows Host Process Integrity & Task Killswitch
                  </h3>
                  <small style={{ color: "var(--text-secondary)" }}>
                    Real-time psutil process enumeration. Super Admins can terminate rogue or suspicious background tasks directly.
                  </small>
                </div>
                <button
                  type="button"
                  onClick={fetchAdminData}
                  style={{
                    background: "var(--bg-surface-deep)",
                    border: "1px solid var(--border-subtle)",
                    color: "var(--text-secondary)",
                    padding: "6px 12px",
                    borderRadius: "6px",
                    fontSize: "11.5px",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                  }}
                >
                  <RefreshCw size={12} className={isLoading ? "spin-icon" : ""} />
                  <span>Refresh Processes</span>
                </button>
              </div>

              <div className="iam-table-container">
                <table className="iam-table">
                  <thead>
                    <tr>
                      <th>PID</th>
                      <th>Process Binary</th>
                      <th>CPU %</th>
                      <th>RAM</th>
                      <th>Status</th>
                      <th>Integrity Verdict</th>
                      <th>Executable Path</th>
                      <th>Killswitch Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hostProcesses.slice(0, 15).map((proc) => (
                      <tr key={proc.pid}>
                        <td style={{ fontFamily: "monospace", color: "#fbbf24", fontWeight: "700" }}>{proc.pid}</td>
                        <td><strong style={{ color: "var(--text-primary)" }}>{proc.name}</strong></td>
                        <td style={{ color: "#38bdf8" }}>{proc.cpu}</td>
                        <td style={{ color: "var(--text-secondary)" }}>{proc.memory}</td>
                        <td style={{ color: "var(--text-secondary)" }}>{proc.status}</td>
                        <td>
                          <span
                            style={{
                              padding: "2px 7px",
                              borderRadius: "4px",
                              fontSize: "10.5px",
                              fontWeight: "700",
                              background: proc.verdict === "Suspicious" ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)",
                              color: proc.verdict === "Suspicious" ? "#f87171" : "#34d399",
                              border: `1px solid ${proc.verdict === "Suspicious" ? "rgba(239, 68, 68, 0.3)" : "rgba(16, 185, 129, 0.3)"}`,
                            }}
                          >
                            {proc.verdict}
                          </span>
                        </td>
                        <td style={{ color: "var(--text-secondary)", maxWidth: "250px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={proc.path}>
                          {proc.path}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="proc-kill-btn"
                            onClick={() => handleKillProcess(proc.pid, proc.name)}
                            title={`Terminate process PID ${proc.pid}`}
                          >
                            <Flame size={12} />
                            <span>Kill Task</span>
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}

        {/* =========================================================
            TAB 2: OPERATOR & IAM GOVERNANCE (CRUD & PASSWORD RESET)
        ========================================================= */}
        {activeTab === "iam" && (
          <section className="iam-section-card">
            <div className="iam-header-controls">
              <div className="iam-header-title">
                <Users size={18} color="#f59e0b" />
                <div>
                  <h3>Identity Governance & Operator Management</h3>
                  <small style={{ color: "var(--text-secondary)" }}>
                    Provision accounts, assign clearance roles, and directly rotate credentials.
                  </small>
                </div>
              </div>

              <div className="iam-filter-cluster">
                {/* Search */}
                <div className="iam-search-box">
                  <Search size={14} color="#64748b" />
                  <input
                    type="text"
                    placeholder="Search operators..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>

                {/* Role Filter */}
                <select
                  value={roleFilter}
                  onChange={(e) => setRoleFilter(e.target.value)}
                  style={{
                    background: "var(--bg-surface-deep)",
                    border: "1px solid var(--border-subtle)",
                    color: "var(--text-primary)",
                    padding: "7px 12px",
                    borderRadius: "8px",
                    fontSize: "12px",
                    outline: "none",
                  }}
                >
                  <option value="ALL">All Roles ({usersList.length})</option>
                  <option value="Admin">Admin</option>
                  <option value="User">User</option>
                </select>

                {/* Add Operator Button */}
                <button
                  type="button"
                  onClick={() => setIsAddUserModalOpen(true)}
                  style={{
                    background: "linear-gradient(135deg, #f59e0b, #d97706)",
                    color: "var(--bg-surface-deep)",
                    fontWeight: "700",
                    border: "none",
                    padding: "8px 16px",
                    borderRadius: "8px",
                    fontSize: "12px",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                  }}
                >
                  <UserPlus size={14} />
                  <span>Add Operator</span>
                </button>
              </div>
            </div>

            {/* Operator Table */}
            <div className="iam-table-container">
              <table className="iam-table">
                <thead>
                  <tr>
                    <th>Operator</th>
                    <th>Clearance Tier</th>
                    <th>Effective Rights</th>
                    <th>Provider</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredUsers.map((u) => {
                    const roleConfig = ROLE_PREVIEW_MAP[u.role] || ROLE_PREVIEW_MAP["Security Analyst"];
                    const isCoreAdmin = (u.email || "").toLowerCase() === "admin@omni-guard.local" || (u.name || "").toLowerCase() === "admin";
                    return (
                      <tr key={u.id}>
                        <td>
                          <div className="user-identity-cell">
                            <div className="user-cell-avatar">{u.name ? u.name.charAt(0).toUpperCase() : "O"}</div>
                            <div>
                              <strong style={{ color: "var(--text-primary)", display: "block" }}>{u.name || "Operator"}</strong>
                              <small style={{ color: "var(--text-secondary)", fontSize: "11px" }}>{u.email}</small>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className={`role-badge ${roleConfig.badgeClass}`}>
                            <Shield size={11} />
                            {u.role}
                          </span>
                        </td>
                        <td>
                          <div className="rights-chips-row">
                            {roleConfig.rights.slice(0, 2).map((r, i) => (
                              <span key={i} className="right-chip">✓ {r.split("(")[0]}</span>
                            ))}
                            <span className="right-chip" style={{ color: "#f59e0b" }}>
                              +{roleConfig.rights.length - 2} more
                            </span>
                          </div>
                        </td>
                        <td style={{ color: "var(--text-secondary)" }}>{u.provider}</td>
                        <td>
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                              fontSize: "11px",
                              fontWeight: "700",
                              color: u.status === "Active" ? "#34d399" : "#f87171",
                            }}
                          >
                            {u.status === "Active" ? <CheckCircle2 size={12} /> : <AlertCircle size={12} />}
                            {u.status}
                          </span>
                        </td>
                        <td>
                          <div className="iam-action-btn-group">
                            <button
                              type="button"
                              className="btn-edit-role"
                              style={{ background: "rgba(168, 85, 247, 0.12)", borderColor: "rgba(168, 85, 247, 0.35)", color: "#c084fc" }}
                              onClick={() => handleInspectUser(u.id)}
                              title="Inspect operator detail and telemetry"
                            >
                              Inspect
                            </button>

                            <button
                              type="button"
                              className="btn-edit-role"
                              onClick={() => {
                                setSelectedUserForRole(u);
                                setModalRoleSelection(u.role || "Security Analyst");
                              }}
                              title="Edit clearance rights"
                            >
                              Role
                            </button>

                            <button
                              type="button"
                              className="btn-edit-role"
                              style={{ background: "rgba(56, 189, 248, 0.1)", borderColor: "rgba(56, 189, 248, 0.3)", color: "#38bdf8" }}
                              onClick={() => setSelectedUserForPasswordReset(u)}
                              title="Directly assign new password"
                            >
                              Reset Pwd
                            </button>

                            <button
                              type="button"
                              className={u.status === "Active" ? "btn-toggle-suspend" : "btn-toggle-activate"}
                              onClick={() => handleToggleUserStatus(u)}
                            >
                              {u.status === "Active" ? "Suspend" : "Activate"}
                            </button>

                            {!isCoreAdmin && (
                              <button
                                type="button"
                                onClick={() => handleDeleteUser(u)}
                                style={{
                                  background: "transparent",
                                  border: "none",
                                  color: "#ef4444",
                                  cursor: "pointer",
                                  padding: "4px",
                                }}
                                title="Delete operator"
                              >
                                <Trash2 size={14} />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* =========================================================
            TAB 3: AI BRAIN & HEURISTICS CONFIGURATION
        ========================================================= */}
        {activeTab === "ai" && (
          <section className="iam-section-card">
            <div style={{ marginBottom: "20px" }}>
              <h3 style={{ margin: "0 0 4px 0", fontSize: "16px", color: "#fff" }}>
                AI Core Brain Engine & Model Governance
              </h3>
              <p style={{ margin: 0, fontSize: "12px", color: "var(--text-secondary)" }}>
                Select LLM inference engines, tune neural temperature, and adjust heuristic sensitivity.
              </p>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: "20px" }}>
              <div className="admin-form-group">
                <label>Active Threat Analysis LLM Engine:</label>
                <select
                  value={aiConfig.model}
                  onChange={(e) => setAiConfig((prev) => ({ ...prev, model: e.target.value }))}
                >
                  <option value="llama-3.3-70b-versatile">Groq LLaMA 3.3 70B (High-Speed Cloud Inference)</option>
                  <option value="openai/gpt-oss-20b">GPT-OSS 20B (Enterprise Model)</option>
                  <option value="llama3.2:3b">Ollama Local LLaMA 3.2 (Offline Privacy Mode)</option>
                </select>
              </div>

              <div className="admin-form-group">
                <label>AI Analysis Depth:</label>
                <select
                  value={aiConfig.ai_depth}
                  onChange={(e) => setAiConfig((prev) => ({ ...prev, ai_depth: e.target.value }))}
                >
                  <option value="technical">Technical (Full Forensic Dissection)</option>
                  <option value="concise">Concise (Executive Summary Only)</option>
                  <option value="soc_strict">SOC Strict (Strict Compliance Mode)</option>
                </select>
              </div>

              <div className="admin-form-group" style={{ gridColumn: "span 2" }}>
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
                  <label style={{ margin: 0 }}>Heuristic Temperature: {aiConfig.temperature}</label>
                  <span style={{ fontSize: "11px", color: "#f59e0b" }}>
                    {aiConfig.temperature <= 0.3 ? "Deterministic / Strict SOC Mode" : "Creative Heuristic Mode"}
                  </span>
                </div>
                <input
                  type="range"
                  min="0.0"
                  max="1.0"
                  step="0.05"
                  value={aiConfig.temperature}
                  onChange={(e) => setAiConfig((prev) => ({ ...prev, temperature: parseFloat(e.target.value) }))}
                  style={{ width: "100%", accentColor: "#f59e0b" }}
                />
              </div>
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end", marginTop: "16px" }}>
              <button
                type="button"
                onClick={handleSaveAiConfig}
                style={{
                  background: "linear-gradient(135deg, #f59e0b, #d97706)",
                  color: "var(--bg-surface-deep)",
                  fontWeight: "700",
                  border: "none",
                  padding: "10px 22px",
                  borderRadius: "8px",
                  fontSize: "12.5px",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  gap: "7px",
                }}
              >
                <ShieldCheck size={16} />
                <span>Save & Deploy AI Config</span>
              </button>
            </div>
          </section>
        )}

        {/* =========================================================
            TAB 4: POLICIES & NETWORK FIREWALL BLACKLIST
        ========================================================= */}
        {activeTab === "policies" && (
          <section>
            <div className="iam-section-card" style={{ marginBottom: "20px" }}>
              <div style={{ marginBottom: "16px" }}>
                <h3 style={{ margin: "0 0 4px 0", fontSize: "16px", color: "#fff" }}>
                  Network Firewall & IP Blocklist Manager
                </h3>
                <small style={{ color: "var(--text-secondary)" }}>
                  Autonomous edge firewall blocks malicious IP addresses and CIDR subnets at the network socket layer.
                </small>
              </div>

              {/* Block IP Form */}
              <form onSubmit={handleBlockIp} style={{ display: "flex", gap: "10px", marginBottom: "20px" }}>
                <input
                  type="text"
                  placeholder="Enter IP to block (e.g. 185.220.101.5)..."
                  value={newBlockIp}
                  onChange={(e) => setNewBlockIp(e.target.value)}
                  style={{
                    flex: 1,
                    background: "var(--bg-surface-deep)",
                    border: "1px solid rgba(255,255,255,0.15)",
                    borderRadius: "6px",
                    padding: "9px 12px",
                    color: "#fff",
                    fontSize: "12.5px",
                    fontFamily: "monospace",
                    outline: "none",
                  }}
                />
                <input
                  type="text"
                  placeholder="Reason / Threat Vector..."
                  value={newBlockReason}
                  onChange={(e) => setNewBlockReason(e.target.value)}
                  style={{
                    flex: 1,
                    background: "var(--bg-surface-deep)",
                    border: "1px solid rgba(255,255,255,0.15)",
                    borderRadius: "6px",
                    padding: "9px 12px",
                    color: "#fff",
                    fontSize: "12.5px",
                    outline: "none",
                  }}
                />
                <button
                  type="submit"
                  style={{
                    background: "rgba(239, 68, 68, 0.15)",
                    border: "1px solid #ef4444",
                    color: "#fca5a5",
                    padding: "9px 18px",
                    borderRadius: "6px",
                    fontWeight: "700",
                    fontSize: "12px",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                  }}
                >
                  <ShieldAlert size={14} />
                  <span>Block IP</span>
                </button>
              </form>

              {/* Blocked IP Table */}
              <div className="iam-table-container">
                <table className="iam-table">
                  <thead>
                    <tr>
                      <th>Blocked Network IP</th>
                      <th>Reason / Intelligence</th>
                      <th>Blocked Timestamp</th>
                      <th>Firewall Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {blockedIps.map((b, idx) => (
                      <tr key={idx}>
                        <td style={{ fontFamily: "monospace", color: "#f87171", fontWeight: "700" }}>{b.ip}</td>
                        <td style={{ color: "var(--text-primary)" }}>{b.reason}</td>
                        <td style={{ color: "var(--text-secondary)" }}>{b.blocked_at}</td>
                        <td>
                          <button
                            type="button"
                            onClick={() => handleUnblockIp(b.ip)}
                            style={{
                              background: "rgba(16, 185, 129, 0.1)",
                              border: "1px solid rgba(16, 185, 129, 0.3)",
                              color: "#34d399",
                              padding: "4px 10px",
                              borderRadius: "4px",
                              fontSize: "11px",
                              cursor: "pointer",
                            }}
                          >
                            Unblock IP
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Threshold and Security Sliders */}
            <div className="iam-section-card">
              <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: "20px" }}>
                <div style={{ background: "var(--bg-surface-deep)", padding: "16px", borderRadius: "8px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "8px" }}>
                    <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>Quarantine Sensitivity Threshold</strong>
                    <span style={{ color: "#f59e0b", fontWeight: "700" }}>{policies.autoQuarantineThreshold}%</span>
                  </div>
                  <input
                    type="range"
                    min="50"
                    max="95"
                    value={policies.autoQuarantineThreshold}
                    onChange={(e) => setPolicies((prev) => ({ ...prev, autoQuarantineThreshold: Number(e.target.value) }))}
                    style={{ width: "100%", accentColor: "#f59e0b" }}
                  />
                </div>

                <div style={{ background: "var(--bg-surface-deep)", padding: "16px", borderRadius: "8px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <strong style={{ fontSize: "13px", color: "var(--text-primary)", display: "block" }}>Strict TLS 1.3 Encryption</strong>
                    <small style={{ color: "var(--text-secondary)" }}>Blocks legacy SSL/TLS ciphers</small>
                  </div>
                  <button
                    type="button"
                    onClick={() => setPolicies((prev) => ({ ...prev, strictTls: !prev.strictTls }))}
                    style={{
                      background: policies.strictTls ? "rgba(16, 185, 129, 0.15)" : "#171b28",
                      border: `1px solid ${policies.strictTls ? "#10b981" : "rgba(255,255,255,0.1)"}`,
                      color: policies.strictTls ? "#34d399" : "#64748b",
                      padding: "6px 14px",
                      borderRadius: "20px",
                      fontWeight: "700",
                      fontSize: "11px",
                      cursor: "pointer",
                    }}
                  >
                    {policies.strictTls ? "ENFORCED" : "PERMISSIVE"}
                  </button>
                </div>
              </div>
            </div>

            {/* System Protection & Network Proxy Governance Policies */}
            <div className="iam-section-card" style={{ marginTop: "20px" }}>
              <div style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
                <div>
                  <h3 style={{ margin: "0 0 4px 0", fontSize: "16px", color: "#fff" }}>
                    System Protection & Network Proxy Governance
                  </h3>
                  <small style={{ color: "var(--text-secondary)" }}>
                    Defines whether operational users and security analysts may toggle host firewall filters and network proxy services.
                  </small>
                </div>
                <span
                  style={{
                    fontSize: "11px",
                    color: "#f59e0b",
                    backgroundColor: "rgba(245, 158, 11, 0.12)",
                    border: "1px solid rgba(245, 158, 11, 0.3)",
                    padding: "3px 8px",
                    borderRadius: "4px",
                    fontWeight: "700",
                  }}
                >
                  Policy v{controlPolicy.policy_version || "1.0.0"}
                </span>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "16px", marginBottom: "20px" }}>
                {/* Policy 1: User Toggle of System Protection */}
                <div style={{ background: "var(--bg-surface-deep)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.05)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
                    <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>User System Protection Toggle</strong>
                    <button
                      type="button"
                      onClick={() =>
                        handleUpdateControlPolicy({
                          protection_user_toggle_allowed: !controlPolicy.protection_user_toggle_allowed,
                        })
                      }
                      style={{
                        background: controlPolicy.protection_user_toggle_allowed
                          ? "rgba(16, 185, 129, 0.15)"
                          : "rgba(239, 68, 68, 0.15)",
                        border: `1px solid ${
                          controlPolicy.protection_user_toggle_allowed ? "#10b981" : "#ef4444"
                        }`,
                        color: controlPolicy.protection_user_toggle_allowed ? "#34d399" : "#fca5a5",
                        padding: "4px 12px",
                        borderRadius: "16px",
                        fontWeight: "700",
                        fontSize: "11px",
                        cursor: "pointer",
                      }}
                    >
                      {controlPolicy.protection_user_toggle_allowed ? "ALLOWED" : "BLOCKED"}
                    </button>
                  </div>
                  <small style={{ color: "var(--text-secondary)", display: "block", lineHeight: "1.4" }}>
                    When BLOCKED, regular operators cannot turn OFF or ON the host firewall filter from Dashboard or Settings.
                  </small>
                </div>

                {/* Policy 2: User Toggle of Network Proxy */}
                <div style={{ background: "var(--bg-surface-deep)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.05)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
                    <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>User Network Proxy Toggle</strong>
                    <button
                      type="button"
                      onClick={() =>
                        handleUpdateControlPolicy({
                          proxy_user_toggle_allowed: !controlPolicy.proxy_user_toggle_allowed,
                        })
                      }
                      style={{
                        background: controlPolicy.proxy_user_toggle_allowed
                          ? "rgba(16, 185, 129, 0.15)"
                          : "rgba(239, 68, 68, 0.15)",
                        border: `1px solid ${
                          controlPolicy.proxy_user_toggle_allowed ? "#10b981" : "#ef4444"
                        }`,
                        color: controlPolicy.proxy_user_toggle_allowed ? "#34d399" : "#fca5a5",
                        padding: "4px 12px",
                        borderRadius: "16px",
                        fontWeight: "700",
                        fontSize: "11px",
                        cursor: "pointer",
                      }}
                    >
                      {controlPolicy.proxy_user_toggle_allowed ? "ALLOWED" : "BLOCKED"}
                    </button>
                  </div>
                  <small style={{ color: "var(--text-secondary)", display: "block", lineHeight: "1.4" }}>
                    When BLOCKED, operators cannot stop or start the local security proxy daemon.
                  </small>
                </div>

                {/* Policy 3: Anti-SSRF Enforcement */}
                <div style={{ background: "var(--bg-surface-deep)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.05)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
                    <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>Strict Anti-SSRF Filter</strong>
                    <button
                      type="button"
                      onClick={() =>
                        handleUpdateControlPolicy({
                          ssrf_protection_enabled: !controlPolicy.ssrf_protection_enabled,
                        })
                      }
                      style={{
                        background: controlPolicy.ssrf_protection_enabled
                          ? "rgba(16, 185, 129, 0.15)"
                          : "rgba(239, 68, 68, 0.15)",
                        border: `1px solid ${
                          controlPolicy.ssrf_protection_enabled ? "#10b981" : "#ef4444"
                        }`,
                        color: controlPolicy.ssrf_protection_enabled ? "#34d399" : "#fca5a5",
                        padding: "4px 12px",
                        borderRadius: "16px",
                        fontWeight: "700",
                        fontSize: "11px",
                        cursor: "pointer",
                      }}
                    >
                      {controlPolicy.ssrf_protection_enabled ? "ENFORCED" : "OFF"}
                    </button>
                  </div>
                  <small style={{ color: "var(--text-secondary)", display: "block", lineHeight: "1.4" }}>
                    Blocks requests targeting internal RFC 1918 subnets (10/8, 172.16/12, 192.168/16) and cloud metadata.
                  </small>
                </div>
              </div>

              {/* Live Integration Status Overview */}
              <div
                style={{
                  background: "var(--bg-surface-deep)",
                  padding: "14px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.07)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "12px",
                }}
              >
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                    <span style={{ fontSize: "12px", color: "#a7abb3" }}>Windows Firewall Service:</span>
                    <strong style={{ color: protectionStatus?.service_state === "RUNNING" ? "#34d399" : "#f87171" }}>
                      {protectionStatus?.service_state || "Inspecting"}
                    </strong>
                    <span style={{ color: "#475569" }}>•</span>
                    <span style={{ fontSize: "12px", color: "#a7abb3" }}>Elevation:</span>
                    <strong style={{ color: protectionStatus?.elevation_present ? "#34d399" : "#f59e0b" }}>
                      {protectionStatus?.elevation || "Standard User"}
                    </strong>
                  </div>
                  <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>
                    Proxy Binding: <span style={{ color: "#38bdf8", fontFamily: "monospace" }}>127.0.0.1:{controlPolicy.proxy_port || 8899}</span> (Loopback Restricted)
                  </div>
                </div>

                <div style={{ display: "flex", gap: "8px" }}>
                  <button
                    type="button"
                    onClick={() => {
                      fetchAdminData();
                      showToast("Control telemetry refreshed.");
                    }}
                    style={{
                      background: "rgba(56, 189, 248, 0.12)",
                      border: "1px solid rgba(56, 189, 248, 0.35)",
                      color: "#38bdf8",
                      padding: "6px 12px",
                      borderRadius: "6px",
                      fontSize: "11px",
                      fontWeight: "700",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      gap: "5px",
                    }}
                  >
                    <RefreshCw size={12} />
                    <span>Recheck Sensors</span>
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}


        {/* =========================================================
            TAB 5: GOVERNANCE AUDIT & FORENSIC TRAIL
        ========================================================= */}
        {activeTab === "audit" && (
          <section className="audit-table-card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "20px" }}>
              <div>
                <h3 style={{ margin: "0 0 4px 0", fontSize: "16px", color: "#fff" }}>
                  Cryptographic Forensic Audit Trail
                </h3>
                <small style={{ color: "var(--text-secondary)" }}>
                  Immutable chronological record of administrative actions, process killswitches, and role alterations.
                </small>
              </div>

              <button
                type="button"
                onClick={() => {
                  const blob = new Blob([JSON.stringify(governanceLogs, null, 2)], { type: "application/json" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `OMNI_AUDIT_LOGS_${Date.now()}.json`;
                  a.click();
                  URL.revokeObjectURL(url);
                  showToast("Audit logs exported to JSON.");
                }}
                style={{
                  background: "rgba(245, 158, 11, 0.12)",
                  border: "1px solid var(--admin-amber)",
                  color: "#fbbf24",
                  padding: "8px 16px",
                  borderRadius: "8px",
                  fontSize: "12px",
                  fontWeight: "600",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  gap: "7px",
                }}
              >
                <Download size={14} />
                <span>Export Audit JSON</span>
              </button>
            </div>

            <div className="iam-table-container">
              <table className="iam-table">
                <thead>
                  <tr>
                    <th>Log ID</th>
                    <th>Severity</th>
                    <th>Action</th>
                    <th>Actor / Authority</th>
                    <th>Target</th>
                    <th>Details</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {governanceLogs
                    .slice((govPage - 1) * govPageSize, govPage * govPageSize)
                    .map((log) => (
                    <tr key={log.id}>
                      <td style={{ fontFamily: "monospace", color: "var(--text-secondary)" }}>{log.id}</td>
                      <td><span className={`severity-pill ${log.severity}`}>{log.severity}</span></td>
                      <td style={{ fontWeight: "700", color: "#fff" }}>{log.action}</td>
                      <td style={{ color: "#38bdf8" }}>{log.actor}</td>
                      <td style={{ color: "var(--text-primary)" }}>{log.target}</td>
                      <td style={{ color: "var(--text-secondary)", maxWidth: "300px" }}>{log.details}</td>
                      <td style={{ color: "var(--text-secondary)", whiteSpace: "nowrap" }}>{log.timestamp}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={govPage}
              pageSize={govPageSize}
              total={governanceLogs.length}
              totalPages={Math.max(1, Math.ceil(governanceLogs.length / govPageSize))}
              onPageChange={(nextPage) => setGovPage(nextPage)}
              onPageSizeChange={(nextSize) => {
                setGovPageSize(nextSize);
                setGovPage(1);
              }}
            />
          </section>
        )}

        {/* =========================================================
            TAB 6: MASTER PASSPHRASE SETTINGS (SYNCHRONIZED ROTATION)
        ========================================================= */}
        {activeTab === "credentials" && (
          <section className="iam-section-card" style={{ maxWidth: "600px", margin: "0 auto" }}>
            <div style={{ marginBottom: "20px" }}>
              <h3 style={{ margin: "0 0 6px 0", fontSize: "16px", color: "#fff" }}>
                Rotate Master Administrator Password
              </h3>
              <p style={{ margin: 0, fontSize: "12px", color: "var(--text-secondary)" }}>
                Rotate the password for the consolidated <strong>admin</strong> account.
              </p>
            </div>

            <form onSubmit={handleRotateMasterPassword}>
              <div className="admin-form-group">
                <label>Current Master Passphrase:</label>
                <input
                  type="password"
                  placeholder="Enter current master password..."
                  value={currentMasterPwd}
                  onChange={(e) => setCurrentMasterPwd(e.target.value)}
                />
              </div>

              <div className="admin-form-group">
                <label>New Master Passphrase (Min 8 chars):</label>
                <input
                  type="password"
                  placeholder="Enter new master password..."
                  value={newMasterPwd}
                  onChange={(e) => setNewMasterPwd(e.target.value)}
                />
              </div>

              <div className="admin-form-group">
                <label>Confirm New Master Passphrase:</label>
                <input
                  type="password"
                  placeholder="Re-type new master password..."
                  value={confirmMasterPwd}
                  onChange={(e) => setConfirmMasterPwd(e.target.value)}
                />
              </div>

              <button
                type="submit"
                style={{
                  width: "100%",
                  background: "linear-gradient(135deg, #f59e0b, #d97706)",
                  color: "var(--bg-surface-deep)",
                  fontWeight: "700",
                  border: "none",
                  padding: "12px",
                  borderRadius: "8px",
                  fontSize: "13px",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: "7px",
                  marginTop: "10px",
                }}
              >
                <KeyRound size={15} />
                <span>Synchronize New Master Password Across All 3 Admins</span>
              </button>
            </form>
          </section>
        )}

        {/* =========================================================
            TAB 7: USER FEEDBACK TRIAGE
        ========================================================= */}
        {activeTab === "feedback" && (
          <section className="admin-panel-card">
            <div className="iam-toolbar" style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
              <div>
                <h3 style={{ margin: 0, color: "var(--text-primary)" }}>Submitted User Feedback ({feedbackList.length})</h3>
                <p style={{ margin: "4px 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>
                  Review feedback submitted from User Profiles and track resolution status.
                </p>
              </div>
              <select
                value={feedbackFilter}
                onChange={(e) => setFeedbackFilter(e.target.value)}
                className="role-select-box"
                style={{ width: "auto", minWidth: "160px", margin: 0 }}
              >
                <option value="ALL">All Statuses</option>
                <option value="Pending">Pending</option>
                <option value="Reviewed">Reviewed</option>
                <option value="Resolved">Resolved</option>
              </select>
            </div>

            {feedbackList.filter((f) => feedbackFilter === "ALL" || f.status === feedbackFilter).length === 0 ? (
              <p style={{ color: "var(--text-secondary)", fontSize: "13px" }}>
                No feedback entries match the current filter.
              </p>
            ) : (
              <div style={{ display: "grid", gap: "12px" }}>
                {feedbackList
                  .filter((f) => feedbackFilter === "ALL" || f.status === feedbackFilter)
                  .map((fb) => (
                    <div
                      key={fb.id}
                      style={{
                        background: "var(--bg-surface-deep)",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "10px",
                        padding: "14px 16px",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "flex-start",
                        gap: "14px",
                        flexWrap: "wrap",
                      }}
                    >
                      <div style={{ flex: 1, minWidth: "240px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                          <strong style={{ color: "var(--text-primary)", fontSize: "14px" }}>{fb.subject}</strong>
                          <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>({fb.category})</span>
                          {fb.rating && <span style={{ fontSize: "11px", color: "#f59e0b" }}>{fb.rating}/5 ★</span>}
                        </div>
                        <small style={{ color: "var(--text-secondary)", fontSize: "11.5px", display: "block", marginTop: "3px" }}>
                          From: {fb.user_name} ({fb.user_email}) • {new Date(fb.created_at).toLocaleString()}
                        </small>
                        <p style={{ margin: "8px 0 0", fontSize: "13px", color: "var(--text-primary)" }}>{fb.message}</p>
                      </div>
                      <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                        {["Pending", "Reviewed", "Resolved"].map((st) => (
                          <button
                            key={st}
                            type="button"
                            onClick={async () => {
                              const res = await fetch(`${API_BASE}/api/admin/feedback/${fb.id}`, {
                                method: "PATCH",
                                headers: getAdminHeaders({ "Content-Type": "application/json" }),
                                body: JSON.stringify({ status: st }),
                              });
                              if (res.ok) {
                                showToast(`Feedback ${fb.id} marked as ${st}.`);
                                fetchAdminData();
                              }
                            }}
                            style={{
                              padding: "5px 10px",
                              borderRadius: "6px",
                              fontSize: "11.5px",
                              cursor: "pointer",
                              border: "1px solid var(--border-subtle)",
                              background: fb.status === st ? "#2563eb" : "var(--bg-surface)",
                              color: fb.status === st ? "#fff" : "var(--text-primary)",
                              fontWeight: fb.status === st ? 700 : 500,
                            }}
                          >
                            {st}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </section>
        )}
      </main>

      {/* =========================================================
          MODAL 1: ADD NEW OPERATOR
      ========================================================= */}
      {isAddUserModalOpen && (
        <div className="modal-backdrop" onClick={() => setIsAddUserModalOpen(false)}>
          <div className="role-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="role-modal-header">
              <h3><UserPlus size={18} color="#f59e0b" /><span>Provision New Operator Account</span></h3>
              <button type="button" className="modal-close-btn" onClick={() => setIsAddUserModalOpen(false)}><X size={18} /></button>
            </div>

            <form onSubmit={handleCreateUser}>
              <div className="admin-form-group">
                <label>Operator Full Name:</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Alex Mercer"
                  value={newUserData.name}
                  onChange={(e) => setNewUserData((prev) => ({ ...prev, name: e.target.value }))}
                />
              </div>

              <div className="admin-form-group">
                <label>Operator Email Address:</label>
                <input
                  type="email"
                  required
                  placeholder="e.g. alex@omni-guard.local"
                  value={newUserData.email}
                  onChange={(e) => setNewUserData((prev) => ({ ...prev, email: e.target.value }))}
                />
              </div>

              <div className="admin-form-group">
                <label>Initial Password (Min 8 chars):</label>
                <input
                  type="password"
                  required
                  placeholder="Set initial password..."
                  value={newUserData.password}
                  onChange={(e) => setNewUserData((prev) => ({ ...prev, password: e.target.value }))}
                />
              </div>

              <div className="admin-form-group">
                <label>Clearance Tier & Role:</label>
                <select
                  value={newUserData.role}
                  onChange={(e) => setNewUserData((prev) => ({ ...prev, role: e.target.value }))}
                >
                  <option value="User">User (Standard Access)</option>
                  <option value="Admin">Admin (Authorized Accounts Only)</option>
                </select>
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "20px" }}>
                <button type="button" onClick={() => setIsAddUserModalOpen(false)} style={{ background: "transparent", border: "1px solid rgba(255,255,255,0.15)", color: "var(--text-secondary)", padding: "8px 16px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                  Cancel
                </button>
                <button type="submit" style={{ background: "linear-gradient(135deg, #f59e0b, #d97706)", color: "#000", fontWeight: "700", border: "none", padding: "8px 18px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                  Provision Account
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================
          MODAL 2: DIRECT PASSWORD RESET FOR USER
      ========================================================= */}
      {selectedUserForPasswordReset && (
        <div className="modal-backdrop" onClick={() => setSelectedUserForPasswordReset(null)}>
          <div className="role-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="role-modal-header">
              <h3><KeyRound size={18} color="#38bdf8" /><span>Direct Password Reset</span></h3>
              <button type="button" className="modal-close-btn" onClick={() => setSelectedUserForPasswordReset(null)}><X size={18} /></button>
            </div>

            <p style={{ fontSize: "12.5px", color: "var(--text-secondary)", marginBottom: "16px" }}>
              Reset password for <strong>{selectedUserForPasswordReset.name}</strong> ({selectedUserForPasswordReset.email}).
            </p>

            <form onSubmit={handleDirectPasswordReset}>
              <div className="admin-form-group">
                <label>New Passphrase (Min 8 chars):</label>
                <input
                  type="password"
                  required
                  placeholder="Enter new password for user..."
                  value={directNewPassword}
                  onChange={(e) => setDirectNewPassword(e.target.value)}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "20px" }}>
                <button type="button" onClick={() => setSelectedUserForPasswordReset(null)} style={{ background: "transparent", border: "1px solid rgba(255,255,255,0.15)", color: "var(--text-secondary)", padding: "8px 16px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                  Cancel
                </button>
                <button type="submit" style={{ background: "#38bdf8", color: "#000", fontWeight: "700", border: "none", padding: "8px 18px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                  Rotate Password
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================
          MODAL 3: EDIT ROLE CLEARANCE & RIGHTS
      ========================================================= */}
      {selectedUserForRole && (
        <div className="modal-backdrop" onClick={() => setSelectedUserForRole(null)}>
          <div className="role-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="role-modal-header">
              <h3><Shield size={18} color="#f59e0b" /><span>Reassign Clearance Tier & Rights</span></h3>
              <button type="button" className="modal-close-btn" onClick={() => setSelectedUserForRole(null)}><X size={18} /></button>
            </div>

            <div style={{ marginBottom: "16px" }}>
              <strong style={{ fontSize: "14px", color: "var(--text-primary)" }}>{selectedUserForRole.name}</strong>{" "}
              <span style={{ color: "var(--text-secondary)", fontSize: "12px" }}>({selectedUserForRole.email})</span>
            </div>

            <select
              className="role-select-box"
              value={modalRoleSelection}
              onChange={(e) => setModalRoleSelection(e.target.value)}
            >
              <option value="User">User (Standard Access)</option>
              <option value="Admin">Admin (Authorized Accounts Only)</option>
            </select>

            <div className="rights-preview-list">
              {(ROLE_PREVIEW_MAP[modalRoleSelection]?.rights || []).map((right, idx) => (
                <div key={idx} className="rights-preview-item">
                  <CheckCircle2 size={13} color="#10b981" />
                  <span>{right}</span>
                </div>
              ))}
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
              <button type="button" onClick={() => setSelectedUserForRole(null)} style={{ background: "transparent", border: "1px solid rgba(255,255,255,0.15)", color: "var(--text-secondary)", padding: "8px 16px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                Cancel
              </button>
              <button type="button" onClick={handleSaveRole} style={{ background: "linear-gradient(135deg, #f59e0b, #d97706)", color: "#000", fontWeight: "700", border: "none", padding: "8px 18px", borderRadius: "6px", fontSize: "12px", cursor: "pointer" }}>
                Update Clearance
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================
          MODAL 4: OPERATOR DETAIL & TELEMETRY OVERVIEW (SECTION 8.3)
      ========================================================= */}
      {inspectedUser && (
        <div className="modal-backdrop" onClick={() => setInspectedUser(null)}>
          <div className="role-modal-card" style={{ maxWidth: "650px", width: "95%" }} onClick={(e) => e.stopPropagation()}>
            <div className="role-modal-header">
              <h3><Eye size={18} color="#c084fc" /><span>Operator Detail & Security Telemetry</span></h3>
              <button type="button" className="modal-close-btn" onClick={() => setInspectedUser(null)}><X size={18} /></button>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "12px", background: "rgba(255,255,255,0.03)", borderRadius: "8px", marginBottom: "16px", border: "1px solid rgba(255,255,255,0.07)" }}>
              <div style={{ width: "42px", height: "42px", borderRadius: "50%", background: "linear-gradient(135deg, #a855f7, #6366f1)", display: "flex", alignItems: "center", justifyContent: "center", fontWeight: "700", color: "#fff", fontSize: "16px" }}>
                {inspectedUser.name ? inspectedUser.name[0].toUpperCase() : "O"}
              </div>
              <div style={{ flex: 1 }}>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <h4 style={{ margin: 0, fontSize: "15px", color: "#fff" }}>{inspectedUser.name}</h4>
                  <span style={{ fontSize: "10px", padding: "2px 6px", borderRadius: "4px", background: inspectedUser.account_status === "Active" ? "rgba(16,185,129,0.2)" : "rgba(239,68,68,0.2)", color: inspectedUser.account_status === "Active" ? "#10b981" : "#ef4444", fontWeight: "700" }}>
                    {inspectedUser.account_status}
                  </span>
                </div>
                <p style={{ margin: "2px 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>{inspectedUser.email} • ID #{inspectedUser.id}</p>
              </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: "12px", marginBottom: "18px", fontSize: "12px" }}>
              <div style={{ background: "rgba(0,0,0,0.25)", padding: "10px", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.05)" }}>
                <span style={{ color: "var(--text-secondary)", display: "block", fontSize: "11px", marginBottom: "2px" }}>Assigned Role / Clearance</span>
                <span style={{ color: "#f59e0b", fontWeight: "600" }}>{inspectedUser.role}</span>
              </div>
              <div style={{ background: "rgba(0,0,0,0.25)", padding: "10px", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.05)" }}>
                <span style={{ color: "var(--text-secondary)", display: "block", fontSize: "11px", marginBottom: "2px" }}>Organization / Squadron</span>
                <span style={{ color: "var(--text-primary)" }}>{inspectedUser.organization || "OMNI Defense"}</span>
              </div>
              <div style={{ background: "rgba(0,0,0,0.25)", padding: "10px", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.05)" }}>
                <span style={{ color: "var(--text-secondary)", display: "block", fontSize: "11px", marginBottom: "2px" }}>Enrolled Timestamp</span>
                <span style={{ color: "var(--text-primary)" }}>{inspectedUser.created_at ? new Date(inspectedUser.created_at).toLocaleString() : "Initial deployment"}</span>
              </div>
              <div style={{ background: "rgba(0,0,0,0.25)", padding: "10px", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.05)" }}>
                <span style={{ color: "var(--text-secondary)", display: "block", fontSize: "11px", marginBottom: "2px" }}>Last Authenticated Session</span>
                <span style={{ color: "var(--text-primary)" }}>{inspectedUser.last_login_at ? new Date(inspectedUser.last_login_at).toLocaleString() : "Never"}</span>
              </div>
            </div>

            <div style={{ marginBottom: "16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
                <h5 style={{ margin: 0, fontSize: "12.5px", color: "var(--text-primary)", textTransform: "uppercase", letterSpacing: "0.5px" }}>
                  Isolated Threat Scans ({inspectedUser.total_scans || 0})
                </h5>
                <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>User-Owned Records Only</span>
              </div>

              {(!inspectedUser.recent_scans || inspectedUser.recent_scans.length === 0) ? (
                <div style={{ padding: "16px", textAlign: "center", background: "rgba(0,0,0,0.2)", borderRadius: "6px", border: "1px dashed rgba(255,255,255,0.1)", color: "var(--text-secondary)", fontSize: "12px" }}>
                  No security scans performed yet by this operator.
                </div>
              ) : (
                <div style={{ maxHeight: "160px", overflowY: "auto", display: "flex", flexDirection: "column", gap: "6px" }}>
                  {inspectedUser.recent_scans.map((scan) => (
                    <div key={scan.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 12px", background: "rgba(255,255,255,0.02)", borderRadius: "4px", fontSize: "11.5px", borderLeft: `3px solid ${scan.risk_score >= 70 ? "#ef4444" : scan.risk_score >= 30 ? "#f59e0b" : "#10b981"}` }}>
                      <div>
                        <span style={{ color: "var(--text-primary)", fontWeight: "600", marginRight: "6px" }}>[{scan.type.toUpperCase()}]</span>
                        <span style={{ color: "var(--text-secondary)" }}>{scan.target?.substring(0, 32)}{scan.target?.length > 32 ? "..." : ""}</span>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <span style={{ color: scan.risk_score >= 70 ? "#ef4444" : scan.risk_score >= 30 ? "#f59e0b" : "#10b981", fontWeight: "700" }}>
                          Score: {scan.risk_score}
                        </span>
                        <span style={{ color: "var(--text-secondary)", fontSize: "10px" }}>{new Date(scan.created_at).toLocaleDateString()}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => setInspectedUser(null)}
                style={{ background: "rgba(255,255,255,0.1)", border: "none", color: "#fff", padding: "8px 18px", borderRadius: "6px", fontSize: "12px", cursor: "pointer", fontWeight: "600" }}
              >
                Close Profile
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default AdminPanel;
