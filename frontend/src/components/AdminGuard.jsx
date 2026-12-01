import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import { API_BASE } from "../services/api";
import {
  ArrowLeft,
  Lock,
  Eye,
  EyeOff,
  ShieldCheck,
  AlertCircle,
  KeyRound,
} from "lucide-react";

function isTokenValid(token) {
  if (!token || typeof token !== "string") return false;
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
    if (!payload.exp) return false;
    return payload.exp * 1000 > Date.now() + 5000;
  } catch {
    return false;
  }
}

export default function AdminGuard({ children }) {
  const navigate = useNavigate();

  const [adminSession, setAdminSession] = useState(() => {
    try {
      const token = sessionStorage.getItem("omniAdminToken");
      const stored = sessionStorage.getItem("omniAdminSession");
      if (stored && isTokenValid(token)) {
        return JSON.parse(stored);
      }
      sessionStorage.removeItem("omniAdminSession");
      sessionStorage.removeItem("omniAdminToken");
      return null;
    } catch {
      return null;
    }
  });

  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  // First-login mandatory password change state
  const [requirePwdChange, setRequirePwdChange] = useState(false);
  const [pendingSession, setPendingSession] = useState(null);
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  useEffect(() => {
    const onExpired = () => {
      sessionStorage.removeItem("omniAdminSession");
      sessionStorage.removeItem("omniAdminToken");
      setAdminSession(null);
      setErrorMsg("Your administrator session expired. Please sign in again.");
    };
    window.addEventListener("omniAdminExpired", onExpired);
    return () => window.removeEventListener("omniAdminExpired", onExpired);
  }, []);

  // Verify/renew existing session on mount
  useEffect(() => {
    const token = sessionStorage.getItem("omniAdminToken");
    if (!adminSession || !token) return;
    fetch(`${API_BASE}/api/admin/refresh`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(async (res) => {
        if (!res.ok) {
          sessionStorage.removeItem("omniAdminSession");
          sessionStorage.removeItem("omniAdminToken");
          setAdminSession(null);
          return;
        }
        const data = await res.json();
        if (data.access_token) {
          sessionStorage.setItem("omniAdminToken", data.access_token);
          localStorage.setItem("omniToken", data.access_token);
        }
        if (data.require_password_change) {
          setPendingSession(data.admin || adminSession);
          setRequirePwdChange(true);
        }
      })
      .catch(() => {
        // Keep current valid JWT if network hiccups
      });
  }, []);

  const finalizeAdminSession = (sessionData, adminToken) => {
    const normalizedSession = { ...(sessionData || {}), name: "admin", role: "Admin" };
    sessionStorage.setItem("omniAdminSession", JSON.stringify(normalizedSession));
    if (adminToken) {
      sessionStorage.setItem("omniAdminToken", adminToken);
      localStorage.setItem("omniToken", adminToken);
    }
    const rawUser = localStorage.getItem("omniUser");
    const baseUser = rawUser ? JSON.parse(rawUser) : {};
    localStorage.setItem(
      "omniUser",
      JSON.stringify({
        ...baseUser,
        name: "admin",
        email: normalizedSession.email || "admin@omni-guard.local",
        role: "Admin",
        is_admin: true,
        permissions: [
          "engine_control",
          "user_management",
          "policy_override",
          "emergency_lockdown",
          "audit_export",
          "feedback_management",
          "read_telemetry",
          "execute_scans",
        ],
      })
    );
    setAdminSession(normalizedSession);
  };

  const handleAdminLogin = async (e) => {
    if (e) e.preventDefault();
    if (!username.trim() || !password.trim()) {
      setErrorMsg("Administrator username and password are required.");
      return;
    }

    setIsLoading(true);
    setErrorMsg("");

    try {
      const res = await fetch(`${API_BASE}/api/admin/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: username.trim(),
          password: password.trim(),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Administrator authentication failed.");
      }

      const adminToken = data.access_token || data.token || data.admin?.session_token;
      const sessionData = data.admin || { name: "admin", role: "Admin" };

      if (data.require_password_change) {
        sessionStorage.setItem("omniAdminToken", adminToken);
        setPendingSession({ sessionData, adminToken });
        setRequirePwdChange(true);
      } else {
        finalizeAdminSession(sessionData, adminToken);
      }
    } catch (err) {
      setErrorMsg(err.message || "Invalid administrator credentials.");
    } finally {
      setIsLoading(false);
    }
  };

  const handleFirstLoginPasswordChange = async (e) => {
    e.preventDefault();
    if (!newPassword || newPassword !== confirmPassword) {
      setErrorMsg("New password and confirmation do not match.");
      return;
    }
    setIsLoading(true);
    setErrorMsg("");
    try {
      const token = pendingSession?.adminToken || sessionStorage.getItem("omniAdminToken");
      const res = await fetch(`${API_BASE}/api/admin/change-master-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          current_password: password.trim(),
          new_password: newPassword,
          confirm_password: confirmPassword,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Password update failed.");
      }
      setRequirePwdChange(false);
      finalizeAdminSession(pendingSession?.sessionData, token);
      setPassword("");
      setNewPassword("");
      setConfirmPassword("");
    } catch (err) {
      setErrorMsg(err.message || "Failed to update administrator password.");
    } finally {
      setIsLoading(false);
    }
  };

  if (adminSession && !requirePwdChange) {
    return children;
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "var(--bg-surface-deep)",
        backgroundImage:
          "radial-gradient(circle at 50% 15%, rgba(245, 158, 11, 0.09) 0%, transparent 60%), radial-gradient(circle at 85% 85%, rgba(239, 68, 68, 0.06) 0%, transparent 50%)",
        color: "var(--text-primary)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "24px",
        fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          maxWidth: "480px",
          width: "100%",
          background: "var(--bg-surface)",
          border: "1px solid rgba(245, 158, 11, 0.3)",
          boxShadow: "0 25px 60px rgba(0, 0, 0, 0.85), 0 0 35px rgba(245, 158, 11, 0.12)",
          borderRadius: "16px",
          padding: "34px 30px",
          position: "relative",
          overflow: "hidden",
        }}
      >
        <div
          style={{
            position: "absolute",
            top: 0,
            left: 0,
            right: 0,
            height: "4px",
            background: "linear-gradient(90deg, #f59e0b, #ef4444, #fbbf24)",
          }}
        />

        <div
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "8px",
            background: "rgba(245, 158, 11, 0.12)",
            border: "1px solid rgba(245, 158, 11, 0.35)",
            color: "#fbbf24",
            padding: "5px 12px",
            borderRadius: "20px",
            fontSize: "10.5px",
            fontWeight: "700",
            letterSpacing: "1px",
            textTransform: "uppercase",
            marginBottom: "18px",
          }}
        >
          <Lock size={12} />
          ADMIN GOVERNANCE GATEWAY
        </div>

        <div style={{ marginBottom: "20px" }}>
          <h2 style={{ margin: "0 0 6px 0", fontSize: "21px", fontWeight: "800", color: "var(--text-primary)" }}>
            {requirePwdChange ? "Change Initial Admin Password" : "Administrator Authentication"}
          </h2>
          <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-secondary)", lineHeight: "1.5" }}>
            {requirePwdChange
              ? "Security policy requires updating the initial administrator password after your first login."
              : "Sign in with the unified administrator account (admin) to access platform governance, IAM, and security controls."}
          </p>
        </div>

        {!requirePwdChange ? (
          <form onSubmit={handleAdminLogin}>
            <div style={{ marginBottom: "14px" }}>
              <label style={{ display: "block", fontSize: "12px", color: "var(--text-secondary)", fontWeight: "600", marginBottom: "6px" }}>
                Administrator Username:
              </label>
              <div style={{ position: "relative" }}>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    setErrorMsg("");
                  }}
                  placeholder="admin"
                  style={{
                    width: "100%",
                    background: "var(--bg-surface-deep)",
                    border: "1px solid rgba(245, 158, 11, 0.35)",
                    borderRadius: "8px",
                    padding: "11px 14px",
                    color: "#fff",
                    fontSize: "13px",
                    outline: "none",
                    boxSizing: "border-box",
                  }}
                />
              </div>
            </div>

            <div style={{ marginBottom: "18px" }}>
              <label style={{ display: "block", fontSize: "12px", color: "var(--text-secondary)", fontWeight: "600", marginBottom: "6px" }}>
                Administrator Password:
              </label>
              <div style={{ position: "relative" }}>
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder="Enter administrator password..."
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setErrorMsg("");
                  }}
                  style={{
                    width: "100%",
                    background: "var(--bg-surface-deep)",
                    border: "1px solid rgba(245, 158, 11, 0.35)",
                    borderRadius: "8px",
                    padding: "11px 42px 11px 14px",
                    color: "#fff",
                    fontSize: "13px",
                    fontFamily: "monospace",
                    outline: "none",
                    boxSizing: "border-box",
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  style={{
                    position: "absolute",
                    right: "12px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    background: "transparent",
                    border: "none",
                    color: "var(--text-secondary)",
                    cursor: "pointer",
                  }}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {errorMsg && (
              <div
                style={{
                  background: "rgba(239, 68, 68, 0.12)",
                  border: "1px solid rgba(239, 68, 68, 0.35)",
                  borderRadius: "8px",
                  padding: "10px 14px",
                  marginBottom: "16px",
                  color: "#fca5a5",
                  fontSize: "12px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <AlertCircle size={15} color="#ef4444" />
                <span>{errorMsg}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              style={{
                width: "100%",
                background: "linear-gradient(135deg, #f59e0b, #d97706)",
                color: "var(--bg-surface-deep)",
                border: "none",
                borderRadius: "8px",
                padding: "12px",
                fontSize: "13.5px",
                fontWeight: "700",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: "8px",
                marginBottom: "12px",
              }}
            >
              <ShieldCheck size={16} />
              <span>{isLoading ? "Authenticating..." : "Sign In as admin"}</span>
            </button>
          </form>
        ) : (
          <form onSubmit={handleFirstLoginPasswordChange}>
            <div style={{ marginBottom: "14px" }}>
              <label style={{ display: "block", fontSize: "12px", color: "var(--text-secondary)", fontWeight: "600", marginBottom: "6px" }}>
                New Administrator Password:
              </label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  setErrorMsg("");
                }}
                placeholder="Min 8 chars, upper, lower, digit, symbol"
                style={{
                  width: "100%",
                  background: "var(--bg-surface-deep)",
                  border: "1px solid rgba(245, 158, 11, 0.35)",
                  borderRadius: "8px",
                  padding: "11px 14px",
                  color: "#fff",
                  fontSize: "13px",
                  boxSizing: "border-box",
                }}
              />
            </div>

            <div style={{ marginBottom: "16px" }}>
              <label style={{ display: "block", fontSize: "12px", color: "var(--text-secondary)", fontWeight: "600", marginBottom: "6px" }}>
                Confirm New Password:
              </label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  setErrorMsg("");
                }}
                placeholder="Re-enter new password"
                style={{
                  width: "100%",
                  background: "var(--bg-surface-deep)",
                  border: "1px solid rgba(245, 158, 11, 0.35)",
                  borderRadius: "8px",
                  padding: "11px 14px",
                  color: "#fff",
                  fontSize: "13px",
                  boxSizing: "border-box",
                }}
              />
            </div>

            {errorMsg && (
              <div
                style={{
                  background: "rgba(239, 68, 68, 0.12)",
                  border: "1px solid rgba(239, 68, 68, 0.35)",
                  borderRadius: "8px",
                  padding: "10px 14px",
                  marginBottom: "16px",
                  color: "#fca5a5",
                  fontSize: "12px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <AlertCircle size={15} color="#ef4444" />
                <span>{errorMsg}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              style={{
                width: "100%",
                background: "linear-gradient(135deg, #f59e0b, #d97706)",
                color: "var(--bg-surface-deep)",
                border: "none",
                borderRadius: "8px",
                padding: "12px",
                fontSize: "13.5px",
                fontWeight: "700",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: "8px",
                marginBottom: "12px",
              }}
            >
              <KeyRound size={16} />
              <span>{isLoading ? "Updating..." : "Update Password & Continue"}</span>
            </button>
          </form>
        )}

        <button
          type="button"
          onClick={() => navigate("/dashboard")}
          style={{
            width: "100%",
            background: "transparent",
            border: "1px solid rgba(255, 255, 255, 0.1)",
            color: "var(--text-secondary)",
            borderRadius: "8px",
            padding: "10px",
            fontSize: "12px",
            cursor: "pointer",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "6px",
          }}
        >
          <ArrowLeft size={14} />
          <span>Return to Operator Dashboard</span>
        </button>
      </div>
    </div>
  );
}
