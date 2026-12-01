import { useEffect, useState } from "react";
import { Menu } from "lucide-react";
import Sidebar from "./Sidebar";
import { API_BASE, getAuthToken } from "../services/api";

export default function AuthenticatedLayout({ children }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    const sendHeartbeat = () => {
      const token = localStorage.getItem("omniToken") || getAuthToken();
      if (!token) return;
      fetch(`${API_BASE}/api/auth/heartbeat`, {
        method: "POST",
        credentials: "include",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        sendHeartbeat();
      }
    };

    sendHeartbeat();
    const timer = setInterval(sendHeartbeat, 30000);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, []);

  return (
    <div className="app-shell">
      <Sidebar isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="app-shell-main">
        <button
          type="button"
          className="mobile-nav-trigger"
          onClick={() => setSidebarOpen(true)}
          aria-label="Open navigation menu"
        >
          <Menu size={20} />
          <span>Menu</span>
        </button>
        {children}
      </div>
    </div>
  );
}
