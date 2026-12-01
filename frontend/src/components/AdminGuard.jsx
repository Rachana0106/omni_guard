import { cloneElement, isValidElement, useCallback, useEffect, useState } from "react";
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

export default function AdminGuard({ children }) {
  const navigate = useNavigate();

  // Ephemeral in-memory only admin session (never persisted in localStorage or sessionStorage)
  const [adminSession, setAdminSession] = useState(null);
  const [adminToken, setAdminToken] = useState("");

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

  // Scrub any legacy stored admin credentials on mount
  useEffect(() => {
    try {
      sessionStorage.removeItem("omniAdminSession");
      sessionStorage.removeItem("omniAdminToken");
    } catch {
      // ignore storage errors
    }
  }, []);

  const revokeServerAdminSession = useCallback((tok) => {
    try {
      fetch(`${API_BASE}/api/admin/logout`, {
        method: "POST",
        credentials: "include",
        keepalive: true,
        headers: tok ? { Authorization: `Bearer ${tok}` } : {},
      }).catch(() => {});
    } catch {
      // ignore network errors during unload
    }
  }, []);

  const handleExitAdmin = useCallback(
    (redirectPath = "/dashboard") => {
      revokeServerAdminSession(adminToken);
      setAdminSession(null);
      setAdminToken("");
      setPassword("");
      setRequirePwdChange(false);
      setPendingSession(null);
      if (redirectPath) {
        navigate(redirectPath);
      }
    },
    [adminToken, navigate, revokeServerAdminSession]
  );

  // Revoke admin session on unmount (leaving /admin), refresh, or tab close
  useEffect(() => {
    const onExpired = () => {
      revokeServerAdminSession(adminToken);
      setAdminSession(null);
      setAdminToken("");
      setErrorMsg("Your administrator session expired. Please authenticate again.");
    };
    const onPageHide = () => {
      if (adminToken) {
        revokeServerAdminSession(adminToken);
      }
    };

    window.addEventListener("omniAdminExpired", onExpired);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("beforeunload", onPageHide);

    return () => {
      window.removeEventListener("omniAdminExpired", onExpired);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("beforeunload", onPageHide);
      if (adminToken) {
        revokeServerAdminSession(adminToken);
      }
    };
  }, [adminToken, revokeServerAdminSession]);

  const finalizeAdminSession = (sessionData, tok) => {
    const normalizedSession = { ...(sessionData || {}), name: "admin", role: "Admin" };
    setAdminToken(tok || "");
    setAdminSession(normalizedSession);
    setPassword("");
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
        credentials: "include",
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

      const tok = data.access_token || data.token || data.admin?.session_token || "";
      const sessionData = data.admin || { name: "admin", role: "Admin" };

      if (data.require_password_change) {
        setAdminToken(tok);
        setPendingSession({ sessionData, adminToken: tok });
        setRequirePwdChange(true);
      } else {
        finalizeAdminSession(sessionData, tok);
      }
    } catch (err) {
      setErrorMsg(err.message || "Invalid administrator credentials.");
    } finally {
      setIsLoading(false);
    }
  };

  const handleMandatoryPasswordChange = async (e) => {
    if (e) e.preventDefault();
    if (newPassword.length < 8) {
      setErrorMsg("New administrator password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg("Passwords do not match.");
      return;
    }

    setIsLoading(true);
    setErrorMsg("");

    try {
      const tok = pendingSession?.adminToken || adminToken;
      const res = await fetch(`${API_BASE}/api/admin/change-master-password`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
        },
        body: JSON.stringify({ new_password: newPassword }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Failed to update administrator password.");
      }

      setRequirePwdChange(false);
      finalizeAdminSession(pendingSession?.sessionData, tok);
    } catch (err) {
      setErrorMsg(err.message || "Failed to update password.");
    } finally {
      setIsLoading(false);
    }
  };

  if (requirePwdChange) {
    return (
      <div className="admin-gate-wrapper" style={{
        minHeight: "100vh",
        background: "var(--bg-obsidian, #0a0b10)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "24px",
        color: "#f8fafc",
      }}>
        <div style={{
          width: "100%",
          maxWidth: "440px",
          background: "rgba(18, 22, 34, 0.96)",
          border: "1px solid rgba(56, 189, 248, 0.25)",
          borderRadius: "16px",
          padding: "32px",
          boxShadow: "0 24px 60px rgba(0, 0, 0, 0.5)",
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "18px" }}>
            <KeyRound size={24} color="#38bdf8" />
            <div>
              <h2 style={{ margin: 0, fontSize: "19px", fontWeight: 700 }}>Rotate Administrator Password</h2>
              <p style={{ margin: "2px 0 0", fontSize: "12px", color: "#94a3b8" }}>
                Initial password rotation required before entering Admin Control Panel.
              </p>
            </div>
          </div>
          {errorMsg && (
            <div style={{
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              padding: "10px 12px",
              borderRadius: "8px",
              fontSize: "12px",
              marginBottom: "14px",
              display: "flex",
              alignItems: "center",
              gap: "8px",
            }}>
              <AlertCircle size={15} />
              <span>{errorMsg}</span>
            </div>
          )}
          <form onSubmit={handleMandatoryPasswordChange} style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
            <input
              type="password"
              placeholder="New password (min 8 chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              style={{
                padding: "11px 14px",
                borderRadius: "10px",
                border: "1px solid rgba(255,255,255,0.14)",
                background: "rgba(9,11,18,0.8)",
                color: "#f8fafc",
              }}
              required
            />
            <input
              type="password"
              placeholder="Confirm new password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              style={{
                padding: "11px 14px",
                borderRadius: "10px",
                border: "1px solid rgba(255,255,255,0.14)",
                background: "rgba(9,11,18,0.8)",
                color: "#f8fafc",
              }}
              required
            />
            <button
              type="submit"
              disabled={isLoading}
              style={{
                padding: "12px",
                borderRadius: "10px",
                border: "none",
                background: "#38bdf8",
                color: "#090b12",
                fontWeight: 700,
                cursor: "pointer",
              }}
            >
              {isLoading ? "Updating..." : "Save Password & Enter Admin"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (!adminSession) {
    return (
      <div className="admin-gate-wrapper" style={{
        minHeight: "100vh",
        background: "var(--bg-obsidian, #0a0b10)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "24px",
        color: "#f8fafc",
      }}>
        <div style={{
          width: "100%",
          maxWidth: "430px",
          background: "rgba(18, 22, 34, 0.96)",
          border: "1px solid rgba(56, 189, 248, 0.25)",
          borderRadius: "16px",
          padding: "32px",
          boxShadow: "0 24px 60px rgba(0, 0, 0, 0.55)",
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "18px" }}>
            <ShieldCheck size={28} color="#38bdf8" />
            <div>
              <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 700 }}>OMNI Guard Admin Access</h2>
              <p style={{ margin: "2px 0 0", fontSize: "12px", color: "#94a3b8" }}>
                Temporary privileged session — requires fresh verification on every visit.
              </p>
            </div>
          </div>

          {errorMsg && (
            <div style={{
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              padding: "10px 12px",
              borderRadius: "8px",
              fontSize: "12px",
              marginBottom: "14px",
              display: "flex",
              alignItems: "center",
              gap: "8px",
            }}>
              <AlertCircle size={15} />
              <span>{errorMsg}</span>
            </div>
          )}

          <form onSubmit={handleAdminLogin} style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
            <div>
              <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                Administrator Username
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                style={{
                  width: "100%",
                  boxSizing: "border-box",
                  padding: "11px 14px",
                  borderRadius: "10px",
                  border: "1px solid rgba(255,255,255,0.14)",
                  background: "rgba(9,11,18,0.85)",
                  color: "#f8fafc",
                }}
              />
            </div>

            <div>
              <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                Administrator Password
              </label>
              <div style={{ position: "relative" }}>
                <Lock size={15} style={{ position: "absolute", left: "12px", top: "50%", transform: "translateY(-50%)", color: "#64748b" }} />
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder="Enter administrator password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  autoFocus
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "11px 40px 11px 36px",
                    borderRadius: "10px",
                    border: "1px solid rgba(255,255,255,0.14)",
                    background: "rgba(9,11,18,0.85)",
                    color: "#f8fafc",
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  style={{
                    position: "absolute",
                    right: "10px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    background: "transparent",
                    border: "none",
                    color: "#94a3b8",
                    cursor: "pointer",
                  }}
                  aria-label="Toggle password visibility"
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={isLoading}
              style={{
                padding: "12px",
                borderRadius: "10px",
                border: "none",
                background: "#38bdf8",
                color: "#090b12",
                fontWeight: 700,
                fontSize: "14px",
                cursor: "pointer",
                marginTop: "4px",
              }}
            >
              {isLoading ? "Verifying..." : "Authenticate Admin Session"}
            </button>
          </form>

          <button
            type="button"
            onClick={() => navigate("/dashboard")}
            style={{
              marginTop: "14px",
              width: "100%",
              padding: "10px",
              borderRadius: "10px",
              border: "1px solid rgba(255,255,255,0.12)",
              background: "transparent",
              color: "#94a3b8",
              cursor: "pointer",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "6px",
              fontSize: "13px",
            }}
          >
            <ArrowLeft size={14} />
            <span>Back to Dashboard</span>
          </button>
        </div>
      </div>
    );
  }

  return isValidElement(children)
    ? cloneElement(children, { adminSession, adminToken, onExitAdmin: handleExitAdmin })
    : children;
}
