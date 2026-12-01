import { useLocation, useNavigate } from "react-router";
import {
  Activity,
  FileSearch,
  FileText,
  Globe2,
  History as HistoryIcon,
  LogOut,
  Mail,
  MessageSquareCode,
  Mic2,
  Monitor,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  User as UserIcon,
  X,
} from "lucide-react";
import { useCopilot } from "../context/CopilotContext";
import { useRealtime } from "../context/RealtimeContext";
import { API_BASE, getAuthToken } from "../services/api";

export default function Sidebar({ isOpen = false, onClose = () => {} }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { openCopilot } = useCopilot();
  const { clearRealtimeState } = useRealtime();

  const user = (() => {
    try {
      return JSON.parse(localStorage.getItem("omniUser") || "{}");
    } catch {
      return {};
    }
  })();

  const path = location.pathname;
  const isActive = (target, prefix = false) =>
    prefix ? path === target || path.startsWith(`${target}/`) : path === target;

  const go = (route) => {
    navigate(route);
    onClose();
  };

  const handleLogout = async () => {
    const token = getAuthToken();
    if (token) {
      fetch(`${API_BASE}/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    }
    clearRealtimeState();
    localStorage.removeItem("omniLoggedIn");
    localStorage.removeItem("omniToken");
    localStorage.removeItem("omniUser");
    localStorage.removeItem("omniDemoActive");
    localStorage.removeItem("omniDemoExpiresAt");
    sessionStorage.removeItem("omniAdminSession");
    sessionStorage.removeItem("omniAdminToken");
    onClose();
    navigate("/", { replace: true });
  };

  return (
    <>
      {isOpen && <div className="sidebar-backdrop" onClick={onClose} />}
      <aside className={`sidebar ${isOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-logo">
          <img
            src="/omni-logo.png"
            alt="OMNI-GUARD"
            onClick={() => go("/dashboard")}
            style={{ cursor: "pointer" }}
          />
          <button
            type="button"
            className="sidebar-close-btn"
            onClick={onClose}
            aria-label="Close navigation menu"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav sidebar-scroll">
          <button
            className={`nav-item ${isActive("/dashboard") ? "active" : ""}`}
            onClick={() => go("/dashboard")}
            type="button"
          >
            <Activity size={16} />
            <span>Dashboard</span>
          </button>
          <button
            className={`nav-item ${isActive("/threats") ? "active" : ""}`}
            onClick={() => go("/threats")}
            type="button"
          >
            <ShieldAlert size={16} />
            <span>Threat Center</span>
          </button>
          <button
            className={`nav-item ${isActive("/web-protection") ? "active" : ""}`}
            onClick={() => go("/web-protection")}
            type="button"
          >
            <Globe2 size={16} />
            <span>Web Protection</span>
          </button>
          <button
            className={`nav-item ${isActive("/file-protection") ? "active" : ""}`}
            onClick={() => go("/file-protection")}
            type="button"
          >
            <FileSearch size={16} />
            <span>File Protection</span>
          </button>
          <button
            className={`nav-item ${isActive("/voice-protection") ? "active" : ""}`}
            onClick={() => go("/voice-protection")}
            type="button"
          >
            <Mic2 size={16} />
            <span>Voice Protection</span>
          </button>
          <button
            className={`nav-item ${isActive("/email-intelligence") || isActive("/email-header") ? "active" : ""}`}
            onClick={() => go("/email-intelligence")}
            type="button"
          >
            <Mail size={16} />
            <span>Email Intelligence</span>
          </button>
          <button
            className={`nav-item ${isActive("/endpoint") ? "active" : ""}`}
            onClick={() => go("/endpoint")}
            type="button"
          >
            <Monitor size={16} />
            <span>Endpoint Monitor</span>
          </button>
          <button
            className={`nav-item ${isActive("/copilot") ? "active" : ""}`}
            onClick={() => {
              openCopilot();
              onClose();
            }}
            type="button"
          >
            <MessageSquareCode size={16} />
            <span>OMNI Copilot</span>
          </button>
          <button
            className={`nav-item ${isActive("/history") ? "active" : ""}`}
            onClick={() => go("/history")}
            type="button"
          >
            <HistoryIcon size={16} />
            <span>Scan History</span>
          </button>
          <button
            className={`nav-item ${isActive("/reports", true) ? "active" : ""}`}
            onClick={() => go("/reports")}
            type="button"
          >
            <FileText size={16} />
            <span>Reports</span>
          </button>
          <button
            className={`nav-item ${isActive("/settings") ? "active" : ""}`}
            onClick={() => go("/settings")}
            type="button"
          >
            <SettingsIcon size={16} />
            <span>Settings</span>
          </button>
          <button
            className={`nav-item ${isActive("/profile") ? "active" : ""}`}
            onClick={() => go("/profile")}
            type="button"
          >
            <UserIcon size={16} />
            <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {user.name ? `Profile (${user.name})` : "Profile"}
            </span>
          </button>
          <button
            className={`nav-item ${isActive("/admin") ? "active" : ""}`}
            onClick={() => go("/admin")}
            type="button"
            data-testid="sidebar-admin-btn"
          >
            <ShieldCheck size={16} />
            <span>Admin</span>
          </button>
          <button
            className="nav-item nav-item-logout"
            onClick={handleLogout}
            type="button"
          >
            <LogOut size={16} />
            <span>Logout</span>
          </button>
        </nav>
      </aside>
    </>
  );
}
