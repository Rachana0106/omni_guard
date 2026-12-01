import { useState, useEffect, useRef } from "react";
import { Lock, KeyRound, Eye, EyeOff, AlertTriangle, X, RefreshCw } from "lucide-react";

export default function PasswordVerificationModal({
  isOpen,
  onClose,
  onConfirm,
  actionTitle = "Sensitive Action",
  featureName = "Security Control",
  targetState = "enable",
  isLoading = false,
  error = null,
}) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const inputRef = useRef(null);

  useEffect(() => {
    if (!isOpen) return;
    const timer = setTimeout(() => {
      setPassword("");
      setShowPassword(false);
      if (inputRef.current) inputRef.current.focus();
    }, 10);
    return () => clearTimeout(timer);
  }, [isOpen]);

  if (!isOpen) return null;

  const handleSubmit = (e) => {
    if (e) e.preventDefault();
    if (!password.trim() || isLoading) return;
    onConfirm(password);
  };

  const handleKeyDown = (e) => {
    if (e.key === "Escape" && !isLoading) {
      onClose();
    }
  };

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(0, 0, 0, 0.78)",
        backdropFilter: "blur(6px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 9999,
        padding: "16px",
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && !isLoading) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div
        style={{
          backgroundColor: "var(--bg-card)",
          border: "1px solid rgba(214, 45, 45, 0.35)",
          borderRadius: "14px",
          width: "100%",
          maxWidth: "460px",
          boxShadow: "0 20px 50px rgba(0, 0, 0, 0.35), 0 0 25px rgba(214, 45, 45, 0.12)",
          overflow: "hidden",
          animation: "fadeInScale 0.2s ease-out",
        }}
      >
        {/* Header */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "18px 22px",
            borderBottom: "1px solid rgba(255, 255, 255, 0.08)",
            background: "linear-gradient(180deg, rgba(214, 45, 45, 0.12) 0%, rgba(17, 19, 25, 0) 100%)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <div
              style={{
                width: "36px",
                height: "36px",
                borderRadius: "8px",
                backgroundColor: "rgba(214, 45, 45, 0.2)",
                border: "1px solid rgba(214, 45, 45, 0.4)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#ff4444",
              }}
            >
              <Lock size={18} />
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: "15px", fontWeight: "700", color: "#f5f5f5" }}>
                Reauthentication Challenge
              </h3>
              <small style={{ color: "#a7abb3", fontSize: "11px" }}>
                Identity verification for sensitive control transition
              </small>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isLoading}
            style={{
              background: "none",
              border: "none",
              color: "#6f737c",
              cursor: isLoading ? "not-allowed" : "pointer",
              padding: "4px",
              display: "flex",
            }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Content Body */}
        <form onSubmit={handleSubmit} style={{ padding: "20px 22px" }}>
          <div
            style={{
              backgroundColor: "rgba(255, 255, 255, 0.03)",
              border: "1px solid rgba(255, 255, 255, 0.07)",
              borderRadius: "8px",
              padding: "12px 14px",
              marginBottom: "16px",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "4px" }}>
              <span style={{ fontSize: "11px", color: "#a7abb3", textTransform: "uppercase", letterSpacing: "0.5px" }}>
                Requested Action
              </span>
              <span
                style={{
                  fontSize: "11px",
                  fontWeight: "700",
                  color: targetState === "enable" ? "#39d353" : "#ff4444",
                  textTransform: "uppercase",
                }}
              >
                {targetState === "enable" ? "Activate / Enable" : "Decommission / Disable"}
              </span>
            </div>
            <strong style={{ fontSize: "13px", color: "#ffffff", display: "block" }}>
              {featureName} ({actionTitle})
            </strong>
          </div>

          <p style={{ margin: "0 0 16px 0", fontSize: "12px", color: "#a7abb3", lineHeight: "1.5" }}>
            This action modifies runtime security policies and network routing. Please re-enter your current operator
            passphrase to authorize this state change.
          </p>

          {/* Password Input */}
          <div style={{ marginBottom: "16px" }}>
            <label
              htmlFor="reauth-password-input"
              style={{
                display: "block",
                fontSize: "11.5px",
                fontWeight: "600",
                color: "#dcdcdc",
                marginBottom: "6px",
              }}
            >
              Account Master Password
            </label>
            <div
              style={{
                position: "relative",
                display: "flex",
                alignItems: "center",
              }}
            >
              <input
                id="reauth-password-input"
                ref={inputRef}
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter current login password..."
                disabled={isLoading}
                style={{
                  width: "100%",
                  backgroundColor: "var(--bg-main)",
                  border: error ? "1px solid #ff4444" : "1px solid var(--border)",
                  borderRadius: "8px",
                  padding: "10px 40px 10px 12px",
                  color: "var(--text-primary)",
                  fontSize: "13px",
                  outline: "none",
                  transition: "border-color 0.2s",
                }}
                onFocus={(e) => {
                  if (!error) e.target.style.borderColor = "#d62d2d";
                }}
                onBlur={(e) => {
                  if (!error) e.target.style.borderColor = "var(--border)";
                }}
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                style={{
                  position: "absolute",
                  right: "10px",
                  background: "none",
                  border: "none",
                  color: "#6f737c",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                }}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          {/* Error Message Banner */}
          {error && (
            <div
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: "8px",
                backgroundColor: "rgba(255, 59, 59, 0.12)",
                border: "1px solid rgba(255, 59, 59, 0.35)",
                borderRadius: "8px",
                padding: "10px 12px",
                marginBottom: "16px",
                color: "#fca5a5",
                fontSize: "12px",
                lineHeight: "1.4",
              }}
            >
              <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: "2px" }} />
              <span>{error}</span>
            </div>
          )}

          {/* Action Buttons */}
          <div style={{ display: "flex", gap: "10px", justifyContent: "flex-end" }}>
            <button
              type="button"
              onClick={onClose}
              disabled={isLoading}
              style={{
                backgroundColor: "transparent",
                border: "1px solid #292c33",
                borderRadius: "8px",
                color: "#a7abb3",
                padding: "8px 16px",
                fontSize: "12.5px",
                fontWeight: "600",
                cursor: isLoading ? "not-allowed" : "pointer",
                transition: "all 0.2s",
              }}
              onMouseEnter={(e) => {
                if (!isLoading) e.target.style.backgroundColor = "rgba(255,255,255,0.05)";
              }}
              onMouseLeave={(e) => {
                if (!isLoading) e.target.style.backgroundColor = "transparent";
              }}
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!password.trim() || isLoading}
              style={{
                backgroundColor: !password.trim() || isLoading ? "#4a1818" : "#d62d2d",
                border: "none",
                borderRadius: "8px",
                color: "#ffffff",
                padding: "8px 20px",
                fontSize: "12.5px",
                fontWeight: "700",
                cursor: !password.trim() || isLoading ? "not-allowed" : "pointer",
                display: "flex",
                alignItems: "center",
                gap: "6px",
                boxShadow: !password.trim() || isLoading ? "none" : "0 4px 14px rgba(214, 45, 45, 0.4)",
                transition: "all 0.2s",
              }}
            >
              {isLoading ? (
                <>
                  <RefreshCw size={14} className="spin-icon" />
                  <span>Verifying...</span>
                </>
              ) : (
                <>
                  <KeyRound size={14} />
                  <span>Verify & Execute</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
