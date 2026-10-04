import { useState, useEffect } from "react";
import { useNavigate } from "react-router";
import {
  ShieldAlert,
  ArrowLeft,
  KeyRound,
  Lock,
  Eye,
  EyeOff,
  ShieldCheck,
  UserCheck,
  AlertCircle,
  Sparkles,
} from "lucide-react";

const SUPER_ADMINS = [
  {
    name: "Rachana",
    title: "Chief Information Security Officer (CISO)",
    role: "Super Admin (Level 5 Root)",
    avatar: "R",
    email: "rachana@omni-guard.local",
    color: "#f59e0b",
  },
  {
    name: "Hasti",
    title: "Platform Operations Director",
    role: "Super Admin (Level 5 Root)",
    avatar: "H",
    email: "hasti@omni-guard.local",
    color: "#38bdf8",
  },
  {
    name: "Ridhish",
    title: "Threat Architecture Lead",
    role: "Super Admin (Level 5 Root)",
    avatar: "R",
    email: "ridhish@omni-guard.local",
    color: "#a855f7",
  },
];

export default function AdminGuard({ children }) {
  const navigate = useNavigate();

  // Check if an active verified admin session already exists in sessionStorage
  const [adminSession, setAdminSession] = useState(() => {
    try {
      const stored = sessionStorage.getItem("omniAdminSession");
      return stored ? JSON.parse(stored) : null;
    } catch {
      return null;
    }
  });

  const [selectedAdmin, setSelectedAdmin] = useState("Rachana");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  const handleAdminLogin = async (e) => {
    if (e) e.preventDefault();
    if (!password.trim()) {
      setErrorMsg("Master administrator passphrase is required.");
      return;
    }

    setIsLoading(true);
    setErrorMsg("");

    try {
      const res = await fetch("http://localhost:8000/api/admin/verify-access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          admin_name: selectedAdmin,
          password: password.trim(),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Authentication challenge failed.");
      }

      // Store verified admin session
      const sessionData = data.admin || {
        name: selectedAdmin,
        role: "Super Admin",
        level: "Level 5 Root",
      };
      sessionStorage.setItem("omniAdminSession", JSON.stringify(sessionData));
      
      const adminToken = data.access_token || sessionData.session_token || sessionData.token;
      if (adminToken) {
        sessionStorage.setItem("omniAdminToken", adminToken);
        localStorage.setItem("omniToken", adminToken);
      }
      
      // Also ensure omniUser is elevated in localStorage
      const rawUser = localStorage.getItem("omniUser");
      const baseUser = rawUser ? JSON.parse(rawUser) : {};
      localStorage.setItem(
        "omniUser",
        JSON.stringify({
          ...baseUser,
          name: selectedAdmin,
          role: "Super Admin",
          is_admin: true,
          permissions: [
            "engine_control",
            "user_management",
            "policy_override",
            "emergency_lockdown",
            "audit_export",
            "read_telemetry",
            "execute_scans",
          ],
        })
      );

      setAdminSession(sessionData);
    } catch (err) {
      setErrorMsg(err.message || "Invalid master administrator passphrase.");
    } finally {
      setIsLoading(false);
    }
  };

  // If already authenticated with master password, render the Admin Panel
  if (adminSession) {
    return children;
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "#07080c",
        backgroundImage:
          "radial-gradient(circle at 50% 15%, rgba(245, 158, 11, 0.09) 0%, transparent 60%), radial-gradient(circle at 85% 85%, rgba(239, 68, 68, 0.06) 0%, transparent 50%)",
        color: "#f8fafc",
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
          maxWidth: "560px",
          width: "100%",
          background: "rgba(14, 17, 26, 0.96)",
          border: "1px solid rgba(245, 158, 11, 0.3)",
          boxShadow: "0 25px 60px rgba(0, 0, 0, 0.85), 0 0 35px rgba(245, 158, 11, 0.12)",
          borderRadius: "16px",
          padding: "36px 32px",
          position: "relative",
          overflow: "hidden",
        }}
      >
        {/* Top Gold Hazard Bar */}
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

        {/* Clearance Badge */}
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
          ROOT GOVERNANCE GATEWAY • LEVEL 5
        </div>

        {/* Title & Description */}
        <div style={{ marginBottom: "22px" }}>
          <h2 style={{ margin: "0 0 6px 0", fontSize: "22px", fontWeight: "800", color: "#fff", letterSpacing: "0.5px" }}>
            Admin Master Password Authentication
          </h2>
          <p style={{ margin: 0, fontSize: "12.5px", color: "#94a3b8", lineHeight: "1.5" }}>
            The Root Governance Console controls all platform software, defense daemons, IAM operator privileges, and host task killswitches. Access is synchronized for the 3 platform Super Admins.
          </p>
        </div>

        {/* 3 Super Admins Selection Grid */}
        <div style={{ marginBottom: "20px" }}>
          <label style={{ display: "block", fontSize: "11.5px", fontWeight: "600", color: "#cbd5e1", marginBottom: "8px" }}>
            Select Administrator Identity:
          </label>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "10px" }}>
            {SUPER_ADMINS.map((adm) => {
              const isSelected = selectedAdmin === adm.name;
              return (
                <button
                  key={adm.name}
                  type="button"
                  onClick={() => {
                    setSelectedAdmin(adm.name);
                    setErrorMsg("");
                  }}
                  style={{
                    background: isSelected ? "rgba(245, 158, 11, 0.18)" : "#090b10",
                    border: `1.5px solid ${isSelected ? "#f59e0b" : "rgba(255, 255, 255, 0.08)"}`,
                    borderRadius: "10px",
                    padding: "12px 8px",
                    textAlign: "center",
                    cursor: "pointer",
                    transition: "all 0.2s ease",
                    boxShadow: isSelected ? "0 0 16px rgba(245, 158, 11, 0.25)" : "none",
                  }}
                >
                  <div
                    style={{
                      width: "36px",
                      height: "36px",
                      borderRadius: "50%",
                      background: isSelected ? "#f59e0b" : "rgba(255, 255, 255, 0.05)",
                      color: isSelected ? "#07080c" : adm.color,
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      margin: "0 auto 8px",
                      fontWeight: "800",
                      fontSize: "14px",
                    }}
                  >
                    {adm.avatar}
                  </div>
                  <strong style={{ display: "block", fontSize: "13px", color: isSelected ? "#fff" : "#cbd5e1" }}>
                    {adm.name}
                  </strong>
                  <small style={{ display: "block", fontSize: "10px", color: isSelected ? "#fbbf24" : "#64748b", marginTop: "2px" }}>
                    Super Admin
                  </small>
                </button>
              );
            })}
          </div>
        </div>

        {/* Selected Administrator Role Info Card */}
        {(() => {
          const currentAdm = SUPER_ADMINS.find((a) => a.name === selectedAdmin);
          return (
            <div
              style={{
                background: "#090b10",
                border: "1px solid rgba(255, 255, 255, 0.06)",
                borderRadius: "8px",
                padding: "10px 14px",
                marginBottom: "20px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: "11.5px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <UserCheck size={14} color="#f59e0b" />
                <span style={{ color: "#94a3b8" }}>Designation:</span>
                <strong style={{ color: "#e2e8f0" }}>{currentAdm?.title}</strong>
              </div>
              <span
                style={{
                  background: "rgba(245, 158, 11, 0.15)",
                  color: "#fbbf24",
                  padding: "2px 8px",
                  borderRadius: "4px",
                  fontWeight: "700",
                  fontSize: "10px",
                }}
              >
                LEVEL 5 ROOT
              </span>
            </div>
          );
        })()}

        {/* Password Form */}
        <form onSubmit={handleAdminLogin}>
          <div style={{ marginBottom: "16px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
              <label style={{ fontSize: "12px", color: "#cbd5e1", fontWeight: "600" }}>
                Shared Master Admin Passphrase:
              </label>
              <span style={{ fontSize: "11px", color: "#64748b" }}>Synchronized for Hasti, Ridhish & Rachana</span>
            </div>
            <div style={{ position: "relative" }}>
              <input
                type={showPassword ? "text" : "password"}
                placeholder="Enter master admin password..."
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setErrorMsg("");
                }}
                style={{
                  width: "100%",
                  background: "#07080c",
                  border: "1px solid rgba(245, 158, 11, 0.35)",
                  borderRadius: "8px",
                  padding: "12px 42px 12px 14px",
                  color: "#fff",
                  fontSize: "13px",
                  fontFamily: "monospace",
                  letterSpacing: "1px",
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
                  color: "#64748b",
                  cursor: "pointer",
                }}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          {/* Quick-fill Helper Chips */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              marginBottom: "20px",
              flexWrap: "wrap",
            }}
          >
            <span style={{ fontSize: "11px", color: "#64748b" }}>Quick Fill:</span>
            <button
              type="button"
              onClick={() => {
                setPassword("OmniAdmin@2026!");
                setErrorMsg("");
              }}
              style={{
                background: "rgba(245, 158, 11, 0.12)",
                border: "1px solid rgba(245, 158, 11, 0.3)",
                color: "#fbbf24",
                padding: "3px 8px",
                borderRadius: "4px",
                fontSize: "11px",
                fontFamily: "monospace",
                cursor: "pointer",
              }}
            >
              OmniAdmin@2026!
            </button>
            <button
              type="button"
              onClick={() => {
                setPassword("Admin@123");
                setErrorMsg("");
              }}
              style={{
                background: "rgba(255, 255, 255, 0.05)",
                border: "1px solid rgba(255, 255, 255, 0.1)",
                color: "#94a3b8",
                padding: "3px 8px",
                borderRadius: "4px",
                fontSize: "11px",
                fontFamily: "monospace",
                cursor: "pointer",
              }}
            >
              Admin@123
            </button>
          </div>

          {/* Error Message */}
          {errorMsg && (
            <div
              style={{
                background: "rgba(239, 68, 68, 0.12)",
                border: "1px solid rgba(239, 68, 68, 0.35)",
                borderRadius: "8px",
                padding: "10px 14px",
                marginBottom: "18px",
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

          {/* Submit Button */}
          <button
            type="submit"
            disabled={isLoading}
            style={{
              width: "100%",
              background: "linear-gradient(135deg, #f59e0b, #d97706)",
              color: "#07080c",
              border: "none",
              borderRadius: "8px",
              padding: "13px",
              fontSize: "13.5px",
              fontWeight: "700",
              letterSpacing: "0.5px",
              cursor: "pointer",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "8px",
              boxShadow: "0 4px 20px rgba(245, 158, 11, 0.3)",
              marginBottom: "12px",
            }}
          >
            <ShieldCheck size={16} />
            <span>
              {isLoading
                ? "Validating Root Credentials..."
                : `Authenticate as Super Admin ${selectedAdmin}`}
            </span>
          </button>
        </form>

        {/* Return to Dashboard */}
        <button
          type="button"
          onClick={() => navigate("/dashboard")}
          style={{
            width: "100%",
            background: "transparent",
            border: "1px solid rgba(255, 255, 255, 0.1)",
            color: "#94a3b8",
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
