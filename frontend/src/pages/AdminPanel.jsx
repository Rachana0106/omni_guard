import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowUpDown,
  CheckCircle2,
  Eye,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  MessageSquare,
  RefreshCw,
  Search,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  Users,
  UserX,
  X,
} from "lucide-react";
import { API_BASE } from "../services/api";
import "./AdminPanel.css";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "users", label: "Users", icon: Users },
  { id: "feedback", label: "Feedback", icon: MessageSquare },
  { id: "activity", label: "Activity", icon: Activity },
  { id: "security", label: "Security", icon: ShieldAlert },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

export default function AdminPanel({ adminSession, adminToken, onExitAdmin }) {
  const [activeTab, setActiveTab] = useState("overview");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [toastMsg, setToastMsg] = useState("");
  const [connectionStatus, setConnectionStatus] = useState("Reconnecting");
  const [lastSyncAt, setLastSyncAt] = useState(null);

  const sseRef = useRef(null);
  const reconnectTimerRef = useRef(null);
  const syncDebounceRef = useRef(null);
  const backoffRef = useRef(1000);
  const failCountRef = useRef(0);

  // Overview metrics
  const [metrics, setMetrics] = useState(null);

  // Users state
  const [usersList, setUsersList] = useState([]);
  const [usersTotal, setUsersTotal] = useState(0);
  const [usersTotalPages, setUsersTotalPages] = useState(1);
  const [userSearch, setUserSearch] = useState("");
  const [userFilter, setUserFilter] = useState("all");
  const [userSort, setUserSort] = useState("created_desc");
  const [userPage, setUserPage] = useState(1);
  const [userPageSize, setUserPageSize] = useState(10);
  const [selectedUserDetail, setSelectedUserDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Feedback state
  const [feedbackList, setFeedbackList] = useState([]);
  const [fbTotal, setFbTotal] = useState(0);
  const [fbTotalPages, setFbTotalPages] = useState(1);
  const [fbPage, setFbPage] = useState(1);
  const [fbPageSize, setFbPageSize] = useState(10);
  const [unreadFeedbackCount, setUnreadFeedbackCount] = useState(0);
  const [feedbackSearch, setFeedbackSearch] = useState("");
  const [feedbackStatusFilter, setFeedbackStatusFilter] = useState("ALL");
  const [feedbackReadFilter, setFeedbackReadFilter] = useState("ALL");
  const [activeFeedback, setActiveFeedback] = useState(null);
  const [feedbackNotes, setFeedbackNotes] = useState("");

  // Activity & Login History state
  const [activityData, setActivityData] = useState({
    online_users: [],
    offline_users: [],
    offline_page: 1,
    offline_total: 0,
    offline_total_pages: 1,
    online_count: 0,
    offline_count: 0,
    online_timeout_seconds: 120,
    auth_events: [],
    total: 0,
    page: 1,
    total_pages: 1,
  });
  const [actPage, setActPage] = useState(1);
  const [actPageSize, setActPageSize] = useState(10);
  const [actActionFilter, setActActionFilter] = useState("ALL");
  const [actSearch, setActSearch] = useState("");
  const [offlinePage, setOfflinePage] = useState(1);
  const [offlinePageSize, setOfflinePageSize] = useState(10);

  // Security Events, Agents & Audit Logs state
  const [endpointEvents, setEndpointEvents] = useState([]);
  const [evTotal, setEvTotal] = useState(0);
  const [evTotalPages, setEvTotalPages] = useState(1);
  const [evPage, setEvPage] = useState(1);
  const [evPageSize, setEvPageSize] = useState(10);

  const [endpointAgents, setEndpointAgents] = useState([]);
  const [agTotal, setAgTotal] = useState(0);
  const [agPage, setAgPage] = useState(1);
  const [agPageSize, setAgPageSize] = useState(10);

  const [auditLogs, setAuditLogs] = useState([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditTotalPages, setAuditTotalPages] = useState(1);
  const [auditPage, setAuditPage] = useState(1);
  const [auditPageSize, setAuditPageSize] = useState(10);
  const [auditSearch, setAuditSearch] = useState("");

  // Settings state
  const [controlPolicy, setControlPolicy] = useState({
    require_reauth_for_system_protection: true,
    require_reauth_for_network_proxy: true,
    proxy_port: 8899,
  });
  const [newAdminPwd, setNewAdminPwd] = useState("");
  const [confirmAdminPwd, setConfirmAdminPwd] = useState("");

  const showToast = useCallback((msg) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(""), 4000);
  }, []);

  const getHeaders = useCallback(
    (extra = {}) => ({
      ...extra,
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
    }),
    [adminToken]
  );

  const apiFetch = useCallback(
    async (path, options = {}) => {
      const res = await fetch(`${API_BASE}${path}`, {
        credentials: "include",
        ...options,
        headers: getHeaders(options.headers || {}),
      });
      if (res.status === 401 || res.status === 403) {
        window.dispatchEvent(new Event("omniAdminExpired"));
        throw new Error("Administrator session expired or unauthorized.");
      }
      return res;
    },
    [getHeaders]
  );

  const loadAllAdminData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setErrorMsg("");
    try {
      const userParams = new URLSearchParams({
        page: String(userPage),
        page_size: String(userPageSize),
        sort_by: userSort,
      });
      if (userSearch.trim()) userParams.set("search", userSearch.trim());
      if (userFilter !== "all") userParams.set("status_filter", userFilter);

      const fbParams = new URLSearchParams({
        page: String(fbPage),
        page_size: String(fbPageSize),
      });
      if (feedbackStatusFilter !== "ALL") fbParams.set("status", feedbackStatusFilter);
      if (feedbackReadFilter !== "ALL") fbParams.set("read", feedbackReadFilter);
      if (feedbackSearch.trim()) fbParams.set("search", feedbackSearch.trim());

      const actParams = new URLSearchParams({
        page: String(actPage),
        page_size: String(actPageSize),
        offline_page: String(offlinePage),
        offline_page_size: String(offlinePageSize),
      });
      if (actActionFilter !== "ALL") actParams.set("action_filter", actActionFilter);
      if (actSearch.trim()) actParams.set("search", actSearch.trim());

      const evParams = new URLSearchParams({ page: String(evPage), limit: String(evPageSize) });
      const agParams = new URLSearchParams({ page: String(agPage), page_size: String(agPageSize) });
      const audParams = new URLSearchParams({ page: String(auditPage), page_size: String(auditPageSize) });
      if (auditSearch.trim()) audParams.set("search", auditSearch.trim());

      const [mRes, uRes, fRes, actRes, evRes, agRes, audRes, polRes] = await Promise.all([
        apiFetch("/api/admin/metrics"),
        apiFetch(`/api/admin/users?${userParams.toString()}`),
        apiFetch(`/api/admin/feedback?${fbParams.toString()}`),
        apiFetch(`/api/admin/activity?${actParams.toString()}`),
        apiFetch(`/api/admin/endpoint-events?${evParams.toString()}`),
        apiFetch(`/api/admin/endpoint-agents?${agParams.toString()}`),
        apiFetch(`/api/admin/governance-audit?${audParams.toString()}`),
        apiFetch("/api/admin/security-controls/policy"),
      ]);

      if (!mRes.ok && !uRes.ok) {
        throw new Error("Unable to load data.");
      }

      if (mRes.ok) setMetrics(await mRes.json());
      if (uRes.ok) {
        const uData = await uRes.json();
        setUsersList(uData.users || []);
        setUsersTotal(uData.total || 0);
        setUsersTotalPages(uData.total_pages || Math.max(1, Math.ceil((uData.total || 0) / userPageSize)));
      }
      if (fRes.ok) {
        const fData = await fRes.json();
        setFeedbackList(fData.feedback || []);
        setFbTotal(fData.total || 0);
        setFbTotalPages(fData.total_pages || Math.max(1, Math.ceil((fData.total || 0) / fbPageSize)));
        setUnreadFeedbackCount(fData.unread_count || 0);
      }
      if (actRes.ok) setActivityData(await actRes.json());
      if (evRes.ok) {
        const evData = await evRes.json();
        setEndpointEvents(evData.events || []);
        setEvTotal(evData.total || 0);
        setEvTotalPages(evData.total_pages || Math.max(1, Math.ceil((evData.total || 0) / evPageSize)));
      }
      if (agRes.ok) {
        const agData = await agRes.json();
        setEndpointAgents(agData.agents || []);
        setAgTotal(agData.total ?? (agData.agents || []).length);
      }
      if (audRes.ok) {
        const audData = await audRes.json();
        setAuditLogs(audData.logs || []);
        setAuditTotal(audData.total || 0);
        setAuditTotalPages(audData.total_pages || Math.max(1, Math.ceil((audData.total || 0) / auditPageSize)));
      }
      if (polRes.ok) {
        const polData = await polRes.json();
        if (polData.policy) setControlPolicy(polData.policy);
      }
      setLastSyncAt(new Date().toISOString());
    } catch (err) {
      setErrorMsg(err.message || "Unable to load live data.");
    } finally {
      if (!silent) setLoading(false);
    }
  }, [
    apiFetch,
    userPage,
    userPageSize,
    userSort,
    userSearch,
    userFilter,
    fbPage,
    fbPageSize,
    feedbackStatusFilter,
    feedbackReadFilter,
    feedbackSearch,
    actPage,
    actPageSize,
    actActionFilter,
    actSearch,
    offlinePage,
    offlinePageSize,
    evPage,
    evPageSize,
    agPage,
    agPageSize,
    auditPage,
    auditPageSize,
    auditSearch,
  ]);

  useEffect(() => {
    Promise.resolve().then(() => loadAllAdminData());
  }, [loadAllAdminData]);

  // Periodic presence-expiry check (30s) so 2-min inactivity transitions reflect automatically
  useEffect(() => {
    const timer = setInterval(() => {
      loadAllAdminData(true);
    }, 30000);
    return () => clearInterval(timer);
  }, [loadAllAdminData]);

  // Real-time SSE synchronization with exponential backoff & zero duplicate timers
  useEffect(() => {
    let active = true;

    const connectSSE = async () => {
      if (!active) return;
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }

      try {
        const ticketRes = await apiFetch("/api/admin/events/stream-ticket", { method: "POST" });
        if (!ticketRes.ok) {
          throw new Error("Unable to obtain live stream ticket.");
        }
        const { ticket } = await ticketRes.json();
        if (!active) return;

        const es = new EventSource(
          `${API_BASE}/api/admin/events/stream?ticket=${encodeURIComponent(ticket)}`,
          { withCredentials: true }
        );
        sseRef.current = es;

        const markConnected = () => {
          if (!active) return;
          setConnectionStatus("Connected");
          backoffRef.current = 1000;
          failCountRef.current = 0;
          setLastSyncAt(new Date().toISOString());
        };

        es.addEventListener("connected", markConnected);
        es.addEventListener("heartbeat", markConnected);
        es.addEventListener("admin_sync", () => {
          if (!active) return;
          setConnectionStatus("Connected");
          if (syncDebounceRef.current) clearTimeout(syncDebounceRef.current);
          syncDebounceRef.current = setTimeout(() => {
            loadAllAdminData(true);
          }, 200);
        });

        es.onerror = () => {
          if (!active) return;
          es.close();
          if (sseRef.current === es) sseRef.current = null;
          failCountRef.current += 1;
          setConnectionStatus(failCountRef.current >= 3 ? "Disconnected" : "Reconnecting");

          if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
          const delay = backoffRef.current;
          backoffRef.current = Math.min(backoffRef.current * 2, 15000);
          reconnectTimerRef.current = setTimeout(() => {
            if (active) connectSSE();
          }, delay);
        };
      } catch {
        if (!active) return;
        failCountRef.current += 1;
        setConnectionStatus(failCountRef.current >= 3 ? "Disconnected" : "Reconnecting");
        if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
        const delay = backoffRef.current;
        backoffRef.current = Math.min(backoffRef.current * 2, 15000);
        reconnectTimerRef.current = setTimeout(() => {
          if (active) connectSSE();
        }, delay);
      }
    };

    connectSSE();

    return () => {
      active = false;
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
      if (syncDebounceRef.current) clearTimeout(syncDebounceRef.current);
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }
    };
  }, [apiFetch, loadAllAdminData]);

  // Formatters
  const formatTimestamp = (iso) => {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString();
  };

  // Navigation handler
  const handleSelectTab = (tabId) => {
    setActiveTab(tabId);
    setMobileMenuOpen(false);
  };

  // User Actions
  const handleInspectUser = async (userId) => {
    setDetailLoading(true);
    try {
      const res = await apiFetch(`/api/admin/users/${userId}`);
      if (res.ok) {
        setSelectedUserDetail(await res.json());
      } else {
        showToast("Unable to load user details.");
      }
    } catch {
      showToast("Unable to load user details.");
    } finally {
      setDetailLoading(false);
    }
  };

  const handleUserStatusChange = async (user, targetStatus) => {
    const label = targetStatus === "Active" ? "unblock/restore" : targetStatus.toLowerCase();
    if (!window.confirm(`Confirm: ${label} account '${user.email}'?`)) return;
    try {
      const res = await apiFetch("/api/admin/user/status", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          user_id: user.id,
          status: targetStatus,
          actor_email: adminSession?.email || "admin@omni-guard.local",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to update user status.");
      showToast(data.message || "User status updated.");
      await loadAllAdminData();
      if (selectedUserDetail?.id === user.id) {
        handleInspectUser(user.id);
      }
    } catch (err) {
      showToast(err.message);
    }
  };

  const handleRevokeUserSessions = async (user) => {
    if (!window.confirm(`Revoke all active login sessions for '${user.email}'?`)) return;
    try {
      const res = await apiFetch("/api/admin/user/revoke-sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_id: user.id }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to revoke sessions.");
      showToast(data.message);
      await loadAllAdminData();
    } catch (err) {
      showToast(err.message);
    }
  };

  // Feedback Actions
  const handleOpenFeedback = async (item) => {
    setActiveFeedback(item);
    setFeedbackNotes(item.admin_notes || "");
    if (!item.is_read) {
      try {
        const res = await apiFetch(`/api/admin/feedback/${item.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ is_read: true }),
        });
        if (res.ok) {
          const updated = await res.json();
          setActiveFeedback(updated.feedback);
          await loadAllAdminData();
        }
      } catch {
        // ignore mark-read error
      }
    }
  };

  const handleUpdateFeedback = async (feedbackId, patchPayload) => {
    try {
      const res = await apiFetch(`/api/admin/feedback/${feedbackId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patchPayload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to update feedback.");
      showToast("Feedback updated.");
      if (activeFeedback?.id === feedbackId) {
        setActiveFeedback(data.feedback);
      }
      await loadAllAdminData();
    } catch (err) {
      showToast(err.message);
    }
  };

  const handleDeleteFeedback = async (feedbackId) => {
    if (!window.confirm("Permanently delete this feedback record?")) return;
    try {
      const res = await apiFetch(`/api/admin/feedback/${feedbackId}`, { method: "DELETE" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to delete feedback.");
      showToast("Feedback deleted.");
      if (activeFeedback?.id === feedbackId) setActiveFeedback(null);
      await loadAllAdminData();
    } catch (err) {
      showToast(err.message);
    }
  };

  // Security Event Acknowledge
  const handleAcknowledgeEvent = async (eventId) => {
    try {
      const res = await apiFetch(`/api/admin/endpoint-events/${eventId}/acknowledge`, {
        method: "POST",
      });
      if (res.ok) {
        showToast("Security alert acknowledged.");
        await loadAllAdminData();
      }
    } catch (err) {
      showToast(err.message);
    }
  };

  // Settings: Policy + Admin Password + Lockdown
  const handleSavePolicy = async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/admin/security-controls/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          require_reauth_for_system_protection: controlPolicy.require_reauth_for_system_protection,
          require_reauth_for_network_proxy: controlPolicy.require_reauth_for_network_proxy,
          proxy_port: Number(controlPolicy.proxy_port) || 8899,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to save policy.");
      showToast("Security control policy saved.");
      await loadAllAdminData();
    } catch (err) {
      showToast(err.message);
    }
  };

  const handleChangeAdminPassword = async (e) => {
    e.preventDefault();
    if (newAdminPwd.length < 8) {
      showToast("Password must be at least 8 characters.");
      return;
    }
    if (newAdminPwd !== confirmAdminPwd) {
      showToast("Passwords do not match.");
      return;
    }
    try {
      const res = await apiFetch("/api/admin/change-master-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ new_password: newAdminPwd }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to rotate admin password.");
      setNewAdminPwd("");
      setConfirmAdminPwd("");
      showToast("Administrator password rotated.");
    } catch (err) {
      showToast(err.message);
    }
  };

  const handleToggleLockdown = async () => {
    const nextState = !metrics?.lockdown_active;
    if (!window.confirm(`${nextState ? "Enable" : "Disable"} system-wide lockdown?`)) return;
    try {
      const res = await apiFetch("/api/admin/lockdown", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ active: nextState }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to toggle lockdown.");
      showToast(data.message);
      await loadAllAdminData();
    } catch (err) {
      showToast(err.message);
    }
  };

  const agTotalPages = Math.max(1, Math.ceil(agTotal / agPageSize));

  return (
    <div className="admin-site-root">
      {/* HORIZONTAL TOP NAVBAR */}
      <header className="admin-navbar" role="banner">
        <div className="admin-navbar-inner">
          <div className="admin-navbar-left">
            <div className="admin-brand" onClick={() => handleSelectTab("overview")} role="button" tabIndex={0}>
              <div className="admin-brand-mark">
                <Shield size={18} />
              </div>
              <div className="admin-brand-text">
                <span className="admin-brand-name">OMNI Guard</span>
                <span className="admin-brand-badge">Admin</span>
              </div>
            </div>

            <nav className="admin-nav-links" aria-label="Admin Navigation">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`admin-nav-${item.id}`}
                    className={`admin-nav-link ${active ? "active" : ""}`}
                    onClick={() => handleSelectTab(item.id)}
                    aria-current={active ? "page" : undefined}
                  >
                    <Icon size={15} />
                    <span>{item.label}</span>
                    {item.id === "feedback" && unreadFeedbackCount > 0 && (
                      <span className="admin-nav-count">{unreadFeedbackCount}</span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="admin-navbar-right">
            <div
              className={`admin-sync-pill ${connectionStatus.toLowerCase()}`}
              data-testid="admin-connection-status"
              title={lastSyncAt ? `Last successful sync: ${formatTimestamp(lastSyncAt)}` : "Not synced yet"}
            >
              <span className="admin-sync-dot" />
              <span>{connectionStatus}</span>
              <span className="admin-sync-time">
                {lastSyncAt ? new Date(lastSyncAt).toLocaleTimeString() : "—"}
              </span>
            </div>

            <div className="admin-profile-pill" title={adminSession?.email || "admin@omni-guard.local"}>
              <span className="admin-profile-dot" />
              <span className="admin-profile-name">{adminSession?.name || "admin"}</span>
            </div>

            <button
              type="button"
              className="admin-icon-btn"
              onClick={loadAllAdminData}
              title="Refresh data"
              aria-label="Refresh admin data"
            >
              <RefreshCw size={15} className={loading ? "spin" : ""} />
            </button>

            <button
              type="button"
              data-testid="admin-exit-btn"
              className="admin-exit-btn"
              onClick={() => onExitAdmin?.("/dashboard")}
            >
              <LogOut size={15} />
              <span>Exit Admin</span>
            </button>

            <button
              type="button"
              className="admin-mobile-toggle"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label="Toggle navigation menu"
              aria-expanded={mobileMenuOpen}
            >
              {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>

        {/* RESPONSIVE MOBILE MENU */}
        {mobileMenuOpen && (
          <div className="admin-mobile-drawer" role="navigation" aria-label="Mobile Admin Navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`admin-mobile-link ${active ? "active" : ""}`}
                  onClick={() => handleSelectTab(item.id)}
                >
                  <Icon size={16} />
                  <span>{item.label}</span>
                  {item.id === "feedback" && unreadFeedbackCount > 0 && (
                    <span className="admin-nav-count">{unreadFeedbackCount}</span>
                  )}
                </button>
              );
            })}
            <div className="admin-mobile-footer">
              <span className="admin-muted">Signed in as {adminSession?.name || "admin"}</span>
              <button
                type="button"
                className="admin-exit-btn"
                onClick={() => onExitAdmin?.("/dashboard")}
              >
                <LogOut size={14} />
                <span>Exit Admin</span>
              </button>
            </div>
          </div>
        )}
      </header>

      {/* MAIN CONTENT CONTAINER */}
      <main className="admin-main-container">
        {toastMsg && (
          <div className="admin-banner admin-banner-info" role="status">
            <CheckCircle2 size={16} />
            <span>{toastMsg}</span>
          </div>
        )}

        {errorMsg && (
          <div className="admin-banner admin-banner-error" role="alert">
            <AlertCircle size={16} />
            <span>
              {errorMsg}
              {lastSyncAt ? ` (Last successful update: ${formatTimestamp(lastSyncAt)})` : ""}
            </span>
            <button type="button" className="admin-btn admin-btn-sm" onClick={() => loadAllAdminData(false)}>
              Retry
            </button>
          </div>
        )}

        {/* 1. OVERVIEW */}
        {activeTab === "overview" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>Administration Overview</h1>
                <p>
                  Live database metrics and presence monitoring (online threshold:{" "}
                  {Math.round((metrics?.online_timeout_seconds || 120) / 60)} min inactivity).
                </p>
              </div>
              {metrics?.lockdown_active && (
                <span className="admin-badge admin-badge-danger">System Lockdown Active</span>
              )}
            </div>

            {!metrics && !loading ? (
              <div className="admin-empty-card">Unable to load data.</div>
            ) : (
              <>
                <div className="admin-kpi-grid">
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Total Registered Users</span>
                    <strong className="admin-kpi-value">{metrics ? metrics.total_users : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Active Users Right Now</span>
                    <strong className="admin-kpi-value admin-text-success">{metrics ? metrics.online_users : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Offline Users</span>
                    <strong className="admin-kpi-value">{metrics ? metrics.offline_users : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Blocked Users</span>
                    <strong className="admin-kpi-value admin-text-danger">{metrics ? metrics.blocked_users : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">New Users Today</span>
                    <strong className="admin-kpi-value">{metrics ? metrics.new_users_today : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Total Feedback</span>
                    <strong className="admin-kpi-value">{metrics ? metrics.total_feedback : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Unread Feedback</span>
                    <strong className="admin-kpi-value admin-text-warning">{metrics ? metrics.unread_feedback : "—"}</strong>
                  </div>
                  <div className="admin-kpi-card">
                    <span className="admin-kpi-label">Failed Login Attempts</span>
                    <strong className="admin-kpi-value admin-text-danger">
                      {metrics ? metrics.recent_failed_login_count : "—"}
                    </strong>
                  </div>
                </div>

                <div className="admin-grid-2">
                  <div className="admin-card">
                    <div className="admin-card-header">
                      <h2>Recent Successful Logins</h2>
                      <button type="button" className="admin-link-btn" onClick={() => handleSelectTab("activity")}>
                        View all
                      </button>
                    </div>
                    {(metrics?.recent_logins || []).length === 0 ? (
                      <p className="admin-empty-text">No user activity recorded yet.</p>
                    ) : (
                      <ul className="admin-feed-list">
                        {metrics.recent_logins.map((item) => (
                          <li key={item.id}>
                            <div>
                              <strong>{item.actor_email || "System"}</strong>
                              <span className="admin-feed-sub">{item.action}</span>
                            </div>
                            <span className="admin-feed-time">{formatTimestamp(item.created_at)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="admin-card">
                    <div className="admin-card-header">
                      <h2>Recent Failed Login Attempts</h2>
                      <button type="button" className="admin-link-btn" onClick={() => handleSelectTab("activity")}>
                        View all
                      </button>
                    </div>
                    {(metrics?.recent_failed_logins || []).length === 0 ? (
                      <p className="admin-empty-text">No failed login attempts recorded yet.</p>
                    ) : (
                      <ul className="admin-feed-list">
                        {metrics.recent_failed_logins.map((item) => (
                          <li key={item.id}>
                            <div>
                              <strong className="admin-text-danger">{item.actor_email || "Unknown"}</strong>
                              <span className="admin-feed-sub">{item.details || item.action}</span>
                            </div>
                            <span className="admin-feed-time">{formatTimestamp(item.created_at)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="admin-card">
                    <div className="admin-card-header">
                      <h2>Recent Administrative Actions</h2>
                      <button type="button" className="admin-link-btn" onClick={() => handleSelectTab("security")}>
                        Audit log
                      </button>
                    </div>
                    {(metrics?.recent_admin_actions || []).length === 0 ? (
                      <p className="admin-empty-text">No administrative actions recorded yet.</p>
                    ) : (
                      <ul className="admin-feed-list">
                        {metrics.recent_admin_actions.map((item) => (
                          <li key={item.id}>
                            <div>
                              <strong>{item.action}</strong>
                              <span className="admin-feed-sub">{item.details || item.actor_email}</span>
                            </div>
                            <span className="admin-feed-time">{formatTimestamp(item.created_at)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="admin-card">
                    <div className="admin-card-header">
                      <h2>New User Registrations</h2>
                      <button type="button" className="admin-link-btn" onClick={() => handleSelectTab("users")}>
                        Manage users
                      </button>
                    </div>
                    {(metrics?.recent_registrations || []).length === 0 ? (
                      <p className="admin-empty-text">No registered users yet.</p>
                    ) : (
                      <ul className="admin-feed-list">
                        {metrics.recent_registrations.map((u) => (
                          <li key={u.id}>
                            <div>
                              <strong>{u.name}</strong>
                              <span className="admin-feed-sub">{u.email}</span>
                            </div>
                            <span className="admin-feed-time">{formatTimestamp(u.created_at)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </>
            )}
          </section>
        )}

        {/* 2. USERS */}
        {activeTab === "users" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>User Management</h1>
                <p>Search, filter, sort, inspect, and control registered user accounts ({usersTotal} total).</p>
              </div>
            </div>

            <div className="admin-toolbar">
              <div className="admin-search-box">
                <Search size={15} />
                <input
                  type="text"
                  placeholder="Search by name, email, or organization..."
                  value={userSearch}
                  onChange={(e) => {
                    setUserPage(1);
                    setUserSearch(e.target.value);
                  }}
                />
              </div>
              <select
                value={userFilter}
                onChange={(e) => {
                  setUserPage(1);
                  setUserFilter(e.target.value);
                }}
                aria-label="Filter users"
              >
                <option value="all">All Users</option>
                <option value="online">Online Now</option>
                <option value="offline">Offline</option>
                <option value="active">Active Accounts</option>
                <option value="blocked">Blocked / Suspended</option>
                <option value="unverified">Unverified Email</option>
                <option value="recent">Registered Last 7 Days</option>
              </select>
              <select
                value={userSort}
                onChange={(e) => setUserSort(e.target.value)}
                aria-label="Sort users"
              >
                <option value="created_desc">Newest Registered</option>
                <option value="created_asc">Oldest Registered</option>
                <option value="last_seen_desc">Most Recently Active</option>
                <option value="login_desc">Latest Login</option>
                <option value="name_asc">Name (A-Z)</option>
                <option value="name_desc">Name (Z-A)</option>
                <option value="status_asc">Account Status</option>
              </select>
            </div>

            <div className="admin-table-card">
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>
                        <button
                          type="button"
                          className="admin-th-sort"
                          onClick={() => setUserSort(userSort === "name_asc" ? "name_desc" : "name_asc")}
                        >
                          User <ArrowUpDown size={12} />
                        </button>
                      </th>
                      <th>Email</th>
                      <th>
                        <button
                          type="button"
                          className="admin-th-sort"
                          onClick={() => setUserSort(userSort === "created_desc" ? "created_asc" : "created_desc")}
                        >
                          Registered <ArrowUpDown size={12} />
                        </button>
                      </th>
                      <th>Account Status</th>
                      <th>Presence</th>
                      <th>
                        <button
                          type="button"
                          className="admin-th-sort"
                          onClick={() => setUserSort("login_desc")}
                        >
                          Last Login <ArrowUpDown size={12} />
                        </button>
                      </th>
                      <th>Email Verified</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {usersList.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="admin-empty-cell">
                          {loading ? "Loading users..." : "No matching users found."}
                        </td>
                      </tr>
                    ) : (
                      usersList.map((u) => {
                        const blocked = ["Suspended", "Blocked", "Deactivated"].includes(u.status);
                        return (
                          <tr key={u.id}>
                            <td>
                              <div className="admin-cell-primary">
                                <strong>{u.name}</strong>
                                {u.is_admin && <span className="admin-badge admin-badge-neutral">Admin</span>}
                              </div>
                            </td>
                            <td>{u.email}</td>
                            <td>{u.created_at}</td>
                            <td>
                              <span className={`admin-badge ${blocked ? "admin-badge-danger" : "admin-badge-success"}`}>
                                {u.status}
                              </span>
                            </td>
                            <td>
                              <span
                                className={`admin-presence-badge ${u.is_online ? "online" : "offline"}`}
                                title={u.last_seen_at ? `Last active: ${formatTimestamp(u.last_seen_at)}` : "No activity recorded"}
                              >
                                <span className="admin-presence-dot" />
                                {u.is_online ? "Online" : "Offline"}
                              </span>
                            </td>
                            <td>{u.last_login_iso ? formatTimestamp(u.last_login_iso) : "Never"}</td>
                            <td>
                              <span className={`admin-badge ${u.is_verified ? "admin-badge-info" : "admin-badge-warning"}`}>
                                {u.is_verified ? "Verified" : "Unverified"}
                              </span>
                            </td>
                            <td>
                              <div className="admin-row-actions">
                                <button
                                  type="button"
                                  className="admin-btn admin-btn-sm"
                                  onClick={() => handleInspectUser(u.id)}
                                  title="View user details"
                                >
                                  <Eye size={13} /> Details
                                </button>
                                {!u.is_admin &&
                                  (blocked ? (
                                    <button
                                      type="button"
                                      className="admin-btn admin-btn-sm admin-btn-success"
                                      onClick={() => handleUserStatusChange(u, "Active")}
                                    >
                                      <UserCheck size={13} /> Unblock
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      className="admin-btn admin-btn-sm admin-btn-danger"
                                      onClick={() => handleUserStatusChange(u, "Blocked")}
                                    >
                                      <UserX size={13} /> Block
                                    </button>
                                  ))}
                                {!u.is_admin && (
                                  <button
                                    type="button"
                                    className="admin-btn admin-btn-sm"
                                    onClick={() => handleRevokeUserSessions(u)}
                                    title="Revoke active sessions"
                                  >
                                    <Lock size={13} />
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              <AdminPaginationBar
                page={userPage}
                totalPages={usersTotalPages}
                total={usersTotal}
                pageSize={userPageSize}
                onPageChange={setUserPage}
                onPageSizeChange={(sz) => {
                  setUserPageSize(sz);
                  setUserPage(1);
                }}
              />
            </div>
          </section>
        )}

        {/* 3. FEEDBACK */}
        {activeTab === "feedback" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>User Feedback</h1>
                <p>Real database-persisted feedback submitted by OMNI Guard users ({unreadFeedbackCount} unread).</p>
              </div>
            </div>

            <div className="admin-toolbar">
              <div className="admin-search-box">
                <Search size={15} />
                <input
                  type="text"
                  placeholder="Search feedback by subject, message, or user..."
                  value={feedbackSearch}
                  onChange={(e) => {
                    setFbPage(1);
                    setFeedbackSearch(e.target.value);
                  }}
                />
              </div>
              <select
                value={feedbackReadFilter}
                onChange={(e) => {
                  setFbPage(1);
                  setFeedbackReadFilter(e.target.value);
                }}
                aria-label="Filter feedback by read status"
              >
                <option value="ALL">All Read States</option>
                <option value="UNREAD">Unread Only</option>
                <option value="READ">Read Only</option>
              </select>
              <select
                value={feedbackStatusFilter}
                onChange={(e) => {
                  setFbPage(1);
                  setFeedbackStatusFilter(e.target.value);
                }}
                aria-label="Filter feedback by resolution status"
              >
                <option value="ALL">All Statuses</option>
                <option value="NEW">New</option>
                <option value="IN_REVIEW">In Review</option>
                <option value="RESOLVED">Resolved</option>
              </select>
            </div>

            <div className="admin-table-card">
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>User</th>
                      <th>Email</th>
                      <th>Subject & Message</th>
                      <th>Submitted</th>
                      <th>Read</th>
                      <th>Resolution</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {feedbackList.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="admin-empty-cell">
                          No feedback submitted yet.
                        </td>
                      </tr>
                    ) : (
                      feedbackList.map((fb) => (
                        <tr key={fb.id} className={!fb.is_read ? "admin-row-unread" : ""}>
                          <td>
                            <strong>{fb.user_name || "User"}</strong>
                          </td>
                          <td>{fb.user_email}</td>
                          <td>
                            <div className="admin-fb-cell">
                              <strong>{fb.subject}</strong>
                              <span className="admin-muted">{fb.message}</span>
                            </div>
                          </td>
                          <td>{formatTimestamp(fb.created_at)}</td>
                          <td>
                            <span className={`admin-badge ${fb.is_read ? "admin-badge-neutral" : "admin-badge-warning"}`}>
                              {fb.is_read ? "Read" : "Unread"}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`admin-badge ${
                                fb.status === "RESOLVED"
                                  ? "admin-badge-success"
                                  : fb.status === "IN_REVIEW"
                                  ? "admin-badge-info"
                                  : "admin-badge-warning"
                              }`}
                            >
                              {fb.status}
                            </span>
                          </td>
                          <td>
                            <div className="admin-row-actions">
                              <button
                                type="button"
                                className="admin-btn admin-btn-sm"
                                onClick={() => handleOpenFeedback(fb)}
                              >
                                <Eye size={13} /> View
                              </button>
                              {!fb.is_read && (
                                <button
                                  type="button"
                                  className="admin-btn admin-btn-sm"
                                  onClick={() => handleUpdateFeedback(fb.id, { is_read: true })}
                                >
                                  Mark Read
                                </button>
                              )}
                              {fb.status !== "RESOLVED" && (
                                <button
                                  type="button"
                                  className="admin-btn admin-btn-sm admin-btn-success"
                                  onClick={() => handleUpdateFeedback(fb.id, { status: "RESOLVED", is_read: true })}
                                >
                                  Resolve
                                </button>
                              )}
                              <button
                                type="button"
                                className="admin-btn admin-btn-sm admin-btn-danger"
                                onClick={() => handleDeleteFeedback(fb.id)}
                                aria-label="Delete feedback"
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <AdminPaginationBar
                page={fbPage}
                totalPages={fbTotalPages}
                total={fbTotal}
                pageSize={fbPageSize}
                onPageChange={setFbPage}
                onPageSizeChange={(sz) => {
                  setFbPageSize(sz);
                  setFbPage(1);
                }}
              />
            </div>
          </section>
        )}

        {/* 4. ACTIVITY */}
        {activeTab === "activity" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>Activity & Presence Monitoring</h1>
                <p>
                  {activityData.online_count} online, {activityData.offline_count} offline (users automatically
                  transition offline after {Math.round((activityData.online_timeout_seconds || 120) / 60)} minutes of
                  inactivity or on logout).
                </p>
              </div>
            </div>

            <div className="admin-grid-2">
              <div className="admin-card">
                <div className="admin-card-header">
                  <h2>Currently Online Users ({activityData.online_count})</h2>
                </div>
                {(activityData.online_users || []).length === 0 ? (
                  <p className="admin-empty-text">No users currently online.</p>
                ) : (
                  <ul className="admin-feed-list">
                    {activityData.online_users.map((u) => (
                      <li key={u.id}>
                        <div>
                          <span className="admin-presence-badge online">
                            <span className="admin-presence-dot" />
                            {u.name}
                          </span>
                          <span className="admin-feed-sub">{u.email}</span>
                        </div>
                        <span className="admin-feed-time">Last active: {formatTimestamp(u.last_seen_at)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="admin-card">
                <div className="admin-card-header">
                  <h2>Recently Offline Users ({activityData.offline_count})</h2>
                </div>
                {(activityData.offline_users || []).length === 0 ? (
                  <p className="admin-empty-text">No offline users recorded.</p>
                ) : (
                  <ul className="admin-feed-list">
                    {activityData.offline_users.map((u) => (
                      <li key={u.id}>
                        <div>
                          <span className="admin-presence-badge offline">
                            <span className="admin-presence-dot" />
                            {u.name}
                          </span>
                          <span className="admin-feed-sub">{u.email}</span>
                        </div>
                        <span className="admin-feed-time">
                          Last seen: {u.last_seen_at ? formatTimestamp(u.last_seen_at) : u.last_login_at ? formatTimestamp(u.last_login_at) : "Never"}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <AdminPaginationBar
                  page={offlinePage}
                  totalPages={activityData.offline_total_pages || 1}
                  total={activityData.offline_total ?? activityData.offline_count ?? 0}
                  pageSize={offlinePageSize}
                  onPageChange={setOfflinePage}
                  onPageSizeChange={(sz) => {
                    setOfflinePageSize(sz);
                    setOfflinePage(1);
                  }}
                />
              </div>
            </div>

            <div className="admin-table-card">
              <div className="admin-card-header" style={{ padding: "16px 20px 8px" }}>
                <h2>Authentication, Blocking & Admin Activity Events</h2>
                <div className="admin-toolbar">
                  <div className="admin-search-box" style={{ maxWidth: 260 }}>
                    <Search size={14} />
                    <input
                      type="text"
                      placeholder="Search actor or details..."
                      value={actSearch}
                      onChange={(e) => {
                        setActPage(1);
                        setActSearch(e.target.value);
                      }}
                    />
                  </div>
                  <select
                    value={actActionFilter}
                    onChange={(e) => {
                      setActPage(1);
                      setActActionFilter(e.target.value);
                    }}
                    aria-label="Filter activity event type"
                  >
                    <option value="ALL">All Events</option>
                    <option value="USER_LOGIN">User Login</option>
                    <option value="USER_LOGOUT">User Logout</option>
                    <option value="LOGIN_FAILED">Failed Login</option>
                    <option value="ACCOUNT_STATUS_CHANGE">Account Block/Unblock</option>
                    <option value="ADMIN_AUTH_SUCCESS">Admin Login</option>
                    <option value="ADMIN_LOGOUT">Admin Logout</option>
                  </select>
                </div>
              </div>
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Actor</th>
                      <th>Details</th>
                      <th>Severity</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(activityData.auth_events || []).length === 0 ? (
                      <tr>
                        <td colSpan={5} className="admin-empty-cell">
                          No user activity recorded yet.
                        </td>
                      </tr>
                    ) : (
                      activityData.auth_events.map((ev) => (
                        <tr key={ev.id}>
                          <td>
                            <code>{ev.action}</code>
                          </td>
                          <td>{ev.actor_email || "System"}</td>
                          <td>{ev.details}</td>
                          <td>
                            <span
                              className={`admin-badge ${
                                ev.severity === "CRITICAL" || ev.severity === "WARNING"
                                  ? "admin-badge-danger"
                                  : "admin-badge-info"
                              }`}
                            >
                              {ev.severity}
                            </span>
                          </td>
                          <td>{formatTimestamp(ev.created_at)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <AdminPaginationBar
                page={actPage}
                totalPages={activityData.total_pages || 1}
                total={activityData.total ?? 0}
                pageSize={actPageSize}
                onPageChange={setActPage}
                onPageSizeChange={(sz) => {
                  setActPageSize(sz);
                  setActPage(1);
                }}
              />
            </div>
          </section>
        )}

        {/* 5. SECURITY */}
        {activeTab === "security" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>Security Events & Audit Logs</h1>
                <p>Real endpoint security alerts, enrolled endpoint agents, and immutable administrative audit logs.</p>
              </div>
            </div>

            <div className="admin-table-card">
              <div className="admin-card-header" style={{ padding: "16px 20px 0" }}>
                <h2>Endpoint Security Alerts ({evTotal})</h2>
              </div>
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Target / File</th>
                      <th>Risk Level</th>
                      <th>Score</th>
                      <th>Status</th>
                      <th>Detected</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpointEvents.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="admin-empty-cell">
                          No security alerts recorded yet.
                        </td>
                      </tr>
                    ) : (
                      endpointEvents.map((ev) => (
                        <tr key={ev.id}>
                          <td>{ev.event_type || ev.threat_title || "Endpoint Event"}</td>
                          <td>{ev.file_name || ev.source_path || "N/A"}</td>
                          <td>
                            <span
                              className={`admin-badge ${
                                ev.risk_level === "CRITICAL" || ev.risk_level === "HIGH"
                                  ? "admin-badge-danger"
                                  : "admin-badge-warning"
                              }`}
                            >
                              {ev.risk_level || "INFO"}
                            </span>
                          </td>
                          <td>{ev.risk_score ?? 0}</td>
                          <td>{ev.acknowledged ? "Acknowledged" : ev.quarantined ? "Quarantined" : "Open"}</td>
                          <td>{formatTimestamp(ev.created_at)}</td>
                          <td>
                            {!ev.acknowledged && (
                              <button
                                type="button"
                                className="admin-btn admin-btn-sm"
                                onClick={() => handleAcknowledgeEvent(ev.id)}
                              >
                                Acknowledge
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <AdminPaginationBar
                page={evPage}
                totalPages={evTotalPages}
                total={evTotal}
                pageSize={evPageSize}
                onPageChange={setEvPage}
                onPageSizeChange={(sz) => {
                  setEvPageSize(sz);
                  setEvPage(1);
                }}
              />
            </div>

            <div className="admin-table-card">
              <div className="admin-card-header" style={{ padding: "16px 20px 0" }}>
                <h2>Enrolled Endpoint Agents ({agTotal})</h2>
              </div>
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>OS</th>
                      <th>Status</th>
                      <th>Security</th>
                      <th>Last Heartbeat</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpointAgents.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="admin-empty-cell">
                          No endpoint agents enrolled yet.
                        </td>
                      </tr>
                    ) : (
                      endpointAgents.map((ag) => (
                        <tr key={ag.agent_id || ag.id}>
                          <td>{ag.device_name || ag.hostname || ag.agent_id}</td>
                          <td>{ag.os_info || "Unknown"}</td>
                          <td>
                            <span
                              className={`admin-badge ${
                                ag.status === "online" || ag.status === "monitoring"
                                  ? "admin-badge-success"
                                  : "admin-badge-neutral"
                              }`}
                            >
                              {ag.status}
                            </span>
                          </td>
                          <td>{ag.security_status || "Protected"}</td>
                          <td>{formatTimestamp(ag.last_heartbeat_iso || ag.last_heartbeat)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <AdminPaginationBar
                page={agPage}
                totalPages={agTotalPages}
                total={agTotal}
                pageSize={agPageSize}
                onPageChange={setAgPage}
                onPageSizeChange={(sz) => {
                  setAgPageSize(sz);
                  setAgPage(1);
                }}
              />
            </div>

            <div className="admin-table-card">
              <div className="admin-card-header" style={{ padding: "16px 20px 8px" }}>
                <h2>Governance & Administrative Audit Trail ({auditTotal})</h2>
                <div className="admin-search-box" style={{ maxWidth: 280 }}>
                  <Search size={14} />
                  <input
                    type="text"
                    placeholder="Filter audit logs..."
                    value={auditSearch}
                    onChange={(e) => {
                      setAuditPage(1);
                      setAuditSearch(e.target.value);
                    }}
                  />
                </div>
              </div>
              <div className="admin-table-responsive">
                <table className="admin-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Action</th>
                      <th>Actor</th>
                      <th>Target</th>
                      <th>Details</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="admin-empty-cell">
                          No audit logs recorded yet.
                        </td>
                      </tr>
                    ) : (
                      auditLogs.map((log) => (
                        <tr key={log.id}>
                          <td>
                            <code>{log.id}</code>
                          </td>
                          <td>
                            <strong>{log.action}</strong>
                          </td>
                          <td>{log.actor}</td>
                          <td>{log.target}</td>
                          <td>{log.details}</td>
                          <td>{formatTimestamp(log.timestamp)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <AdminPaginationBar
                page={auditPage}
                totalPages={auditTotalPages}
                total={auditTotal}
                pageSize={auditPageSize}
                onPageChange={setAuditPage}
                onPageSizeChange={(sz) => {
                  setAuditPageSize(sz);
                  setAuditPage(1);
                }}
              />
            </div>
          </section>
        )}

        {/* 6. SETTINGS */}
        {activeTab === "settings" && (
          <section className="admin-section">
            <div className="admin-page-header">
              <div>
                <h1>Administrator Settings</h1>
                <p>Server-persisted security policies, emergency system lockdown, and admin password rotation.</p>
              </div>
            </div>

            <div className="admin-grid-2">
              <form className="admin-card admin-form-card" onSubmit={handleSavePolicy}>
                <h2>Security Control Policy</h2>
                <label className="admin-checkbox-row">
                  <input
                    type="checkbox"
                    checked={Boolean(controlPolicy.require_reauth_for_system_protection)}
                    onChange={(e) =>
                      setControlPolicy({
                        ...controlPolicy,
                        require_reauth_for_system_protection: e.target.checked,
                      })
                    }
                  />
                  <span>Require password re-authentication for system protection changes</span>
                </label>
                <label className="admin-checkbox-row">
                  <input
                    type="checkbox"
                    checked={Boolean(controlPolicy.require_reauth_for_network_proxy)}
                    onChange={(e) =>
                      setControlPolicy({
                        ...controlPolicy,
                        require_reauth_for_network_proxy: e.target.checked,
                      })
                    }
                  />
                  <span>Require password re-authentication for network proxy toggles</span>
                </label>
                <div className="admin-field">
                  <label htmlFor="admin-proxy-port">Network Proxy Port</label>
                  <input
                    id="admin-proxy-port"
                    type="number"
                    min={1024}
                    max={65535}
                    value={controlPolicy.proxy_port || 8899}
                    onChange={(e) => setControlPolicy({ ...controlPolicy, proxy_port: e.target.value })}
                  />
                </div>
                <button type="submit" className="admin-btn admin-btn-primary">
                  <ShieldCheck size={15} /> Save Policy
                </button>
              </form>

              <div className="admin-stack">
                <form className="admin-card admin-form-card" onSubmit={handleChangeAdminPassword}>
                  <h2>Rotate Administrator Password</h2>
                  <div className="admin-field">
                    <label htmlFor="new-admin-pwd">New Administrator Password</label>
                    <input
                      id="new-admin-pwd"
                      type="password"
                      placeholder="Minimum 8 characters"
                      value={newAdminPwd}
                      onChange={(e) => setNewAdminPwd(e.target.value)}
                    />
                  </div>
                  <div className="admin-field">
                    <label htmlFor="confirm-admin-pwd">Confirm Password</label>
                    <input
                      id="confirm-admin-pwd"
                      type="password"
                      placeholder="Re-enter password"
                      value={confirmAdminPwd}
                      onChange={(e) => setConfirmAdminPwd(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="admin-btn admin-btn-primary">
                    <KeyRound size={15} /> Update Admin Password
                  </button>
                </form>

                <div className="admin-card admin-form-card">
                  <h2>Emergency System Lockdown</h2>
                  <p className="admin-muted">
                    Current status:{" "}
                    <strong>{metrics?.lockdown_active ? "LOCKDOWN ACTIVE" : "Normal Operation"}</strong>
                  </p>
                  <button
                    type="button"
                    className={`admin-btn ${metrics?.lockdown_active ? "admin-btn-success" : "admin-btn-danger"}`}
                    onClick={handleToggleLockdown}
                  >
                    <Lock size={15} />
                    {metrics?.lockdown_active ? "Disable System Lockdown" : "Enable System Lockdown"}
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}
      </main>

      {/* USER DETAIL MODAL */}
      {(selectedUserDetail || detailLoading) && (
        <div className="admin-modal-overlay" onClick={() => setSelectedUserDetail(null)}>
          <div className="admin-modal" onClick={(e) => e.stopPropagation()}>
            <div className="admin-modal-header">
              <h2>User Account Details</h2>
              <button type="button" className="admin-icon-btn" onClick={() => setSelectedUserDetail(null)}>
                <X size={16} />
              </button>
            </div>
            {detailLoading || !selectedUserDetail ? (
              <p className="admin-empty-text">Loading user profile...</p>
            ) : (
              <div className="admin-modal-body">
                <div className="admin-detail-grid">
                  <div>
                    <span className="admin-detail-label">Name</span>
                    <strong>{selectedUserDetail.name}</strong>
                  </div>
                  <div>
                    <span className="admin-detail-label">Email</span>
                    <strong>{selectedUserDetail.email}</strong>
                  </div>
                  <div>
                    <span className="admin-detail-label">Account Status</span>
                    <strong>{selectedUserDetail.account_status}</strong>
                  </div>
                  <div>
                    <span className="admin-detail-label">Presence</span>
                    <strong>{selectedUserDetail.is_online ? "Online" : "Offline"}</strong>
                  </div>
                  <div>
                    <span className="admin-detail-label">Last Active</span>
                    <strong>{formatTimestamp(selectedUserDetail.last_seen_at)}</strong>
                  </div>
                  <div>
                    <span className="admin-detail-label">Last Login</span>
                    <strong>{formatTimestamp(selectedUserDetail.last_login_at)}</strong>
                  </div>
                </div>

                <h3>Recent Login & Auth History</h3>
                {(selectedUserDetail.login_history || []).length === 0 ? (
                  <p className="admin-empty-text">No login history recorded.</p>
                ) : (
                  <ul className="admin-feed-list">
                    {selectedUserDetail.login_history.map((l) => (
                      <li key={l.id}>
                        <span>{l.action}</span>
                        <span className="admin-feed-time">{formatTimestamp(l.created_at)}</span>
                      </li>
                    ))}
                  </ul>
                )}

                <h3>User Feedback ({(selectedUserDetail.feedback || []).length})</h3>
                {(selectedUserDetail.feedback || []).length === 0 ? (
                  <p className="admin-empty-text">No feedback submitted by this user.</p>
                ) : (
                  <ul className="admin-feed-list">
                    {selectedUserDetail.feedback.map((f) => (
                      <li key={f.id}>
                        <span>{f.subject}</span>
                        <span className="admin-badge admin-badge-neutral">{f.status}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* FEEDBACK DETAIL MODAL */}
      {activeFeedback && (
        <div className="admin-modal-overlay" onClick={() => setActiveFeedback(null)}>
          <div className="admin-modal" onClick={(e) => e.stopPropagation()}>
            <div className="admin-modal-header">
              <h2>Feedback Details</h2>
              <button type="button" className="admin-icon-btn" onClick={() => setActiveFeedback(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="admin-modal-body">
              <div className="admin-detail-grid">
                <div>
                  <span className="admin-detail-label">Submitted By</span>
                  <strong>
                    {activeFeedback.user_name} ({activeFeedback.user_email})
                  </strong>
                </div>
                <div>
                  <span className="admin-detail-label">Submitted At</span>
                  <strong>{formatTimestamp(activeFeedback.created_at)}</strong>
                </div>
                <div>
                  <span className="admin-detail-label">Category</span>
                  <strong>{activeFeedback.category}</strong>
                </div>
                <div>
                  <span className="admin-detail-label">Status</span>
                  <strong>{activeFeedback.status}</strong>
                </div>
              </div>
              <div className="admin-fb-message-box">
                <strong>{activeFeedback.subject}</strong>
                <p>{activeFeedback.message}</p>
              </div>
              <div className="admin-field">
                <label htmlFor="fb-admin-notes">Administrator Notes</label>
                <textarea
                  id="fb-admin-notes"
                  rows={3}
                  value={feedbackNotes}
                  onChange={(e) => setFeedbackNotes(e.target.value)}
                  placeholder="Optional internal resolution notes..."
                />
              </div>
              <div className="admin-modal-actions">
                <button
                  type="button"
                  className="admin-btn"
                  onClick={() =>
                    handleUpdateFeedback(activeFeedback.id, {
                      status: "IN_REVIEW",
                      is_read: true,
                      admin_notes: feedbackNotes,
                    })
                  }
                >
                  Mark In Review
                </button>
                <button
                  type="button"
                  className="admin-btn admin-btn-success"
                  onClick={() =>
                    handleUpdateFeedback(activeFeedback.id, {
                      status: "RESOLVED",
                      is_read: true,
                      admin_notes: feedbackNotes,
                    })
                  }
                >
                  Resolve Feedback
                </button>
                <button
                  type="button"
                  className="admin-btn admin-btn-danger"
                  onClick={() => handleDeleteFeedback(activeFeedback.id)}
                >
                  Delete
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AdminPaginationBar({ page, totalPages, total, pageSize, onPageChange, onPageSizeChange }) {
  const safeTotalPages = Math.max(1, totalPages || 1);
  const safePage = Math.max(1, Math.min(page || 1, safeTotalPages));
  return (
    <div className="admin-pagination">
      <span>
        Page {safePage} of {safeTotalPages} ({total ?? 0} records)
      </span>
      <div className="admin-pagination-controls">
        <select
          className="admin-page-size-select"
          value={pageSize}
          onChange={(e) => onPageSizeChange(Number(e.target.value))}
          aria-label="Records per page"
        >
          <option value={10}>10 / page</option>
          <option value={20}>20 / page</option>
          <option value={50}>50 / page</option>
        </select>
        <button
          type="button"
          className="admin-btn admin-btn-sm"
          disabled={safePage <= 1}
          onClick={() => onPageChange(Math.max(1, safePage - 1))}
        >
          Previous
        </button>
        <button
          type="button"
          className="admin-btn admin-btn-sm"
          disabled={safePage >= safeTotalPages}
          onClick={() => onPageChange(Math.min(safeTotalPages, safePage + 1))}
        >
          Next
        </button>
      </div>
    </div>
  );
}
