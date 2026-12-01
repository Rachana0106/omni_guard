import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router";
import { API_BASE } from "../services/api";

// Deduplicate single-use OAuth code exchange across React StrictMode double-mounts
const pendingOAuthExchanges = new Map();

function exchangeOAuthCodeOnce(code) {
  if (pendingOAuthExchanges.has(code)) {
    return pendingOAuthExchanges.get(code);
  }
  const promise = (async () => {
    const res = await fetch(`${API_BASE}/auth/google/exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.access_token || !data.user) {
      throw new Error(
        data.detail || "Google authentication code is invalid or expired. Please sign in again."
      );
    }
    return data;
  })();
  pendingOAuthExchanges.set(code, promise);
  return promise;
}

function AuthTransition() {
  const navigate = useNavigate();

  const [progress, setProgress] = useState(0);
  const [verified, setVerified] = useState(false);
  const [ready, setReady] = useState(false);
  const [authError, setAuthError] = useState("");

  useEffect(() => {
    let active = true;
    let progressTimer = null;
    let verifiedTimer = null;
    let readyTimer = null;
    let navigateTimer = null;

    const startTransition = () => {
      if (!active) return;
      progressTimer = setInterval(() => {
        setProgress((prev) => {
          if (prev >= 100) {
            clearInterval(progressTimer);
            return 100;
          }
          return prev + 5;
        });
      }, 70);

      verifiedTimer = setTimeout(() => {
        setVerified(true);
      }, 700);

      readyTimer = setTimeout(() => {
        setReady(true);
      }, 1800);

      navigateTimer = setTimeout(() => {
        navigate("/dashboard", { replace: true });
      }, 2600);
    };

    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const oauthError = params.get("oauth_error");

    if (oauthError) {
      window.history.replaceState({}, "", "/auth-success");
      Promise.resolve().then(() => {
        if (active) setAuthError(oauthError);
      });
      return () => {
        active = false;
      };
    }

    if (code) {
      exchangeOAuthCodeOnce(code)
        .then((data) => {
          localStorage.setItem("omniUser", JSON.stringify(data.user));
          localStorage.setItem("omniLoggedIn", "true");
          localStorage.setItem("omniToken", data.access_token);
          localStorage.removeItem("omniDemoActive");
          localStorage.removeItem("omniDemoExpiresAt");
          window.dispatchEvent(new Event("omni-auth-changed"));
          window.history.replaceState({}, "", "/auth-success");
          if (active) startTransition();
        })
        .catch((err) => {
          window.history.replaceState({}, "", "/auth-success");
          if (!active) return;
          if (localStorage.getItem("omniToken") && localStorage.getItem("omniLoggedIn") === "true") {
            startTransition();
            return;
          }
          setAuthError(
            err.message || "Google authentication failed or expired. Please sign in again."
          );
        });
    } else if (localStorage.getItem("omniToken") && localStorage.getItem("omniLoggedIn") === "true") {
      startTransition();
    } else {
      Promise.resolve().then(() => {
        if (active) setAuthError("Authentication failed or session code missing. Please sign in again.");
      });
    }

    return () => {
      active = false;
      if (progressTimer) clearInterval(progressTimer);
      if (verifiedTimer) clearTimeout(verifiedTimer);
      if (readyTimer) clearTimeout(readyTimer);
      if (navigateTimer) clearTimeout(navigateTimer);
    };
  }, [navigate]);

  return (
    <main className="auth-transition-page">
      <div className="transition-grid"></div>
      <div className="transition-red-glow"></div>

      <div className="transition-container">
        <div className="transition-logo-wrapper">
          <div className="scan-ring scan-ring-one"></div>
          <div className="scan-ring scan-ring-two"></div>

          <div className="scan-line"></div>

          <img
            src="/omni-logo.png"
            alt="OMNI-GUARD"
            className="transition-logo"
          />
        </div>

        <div className="transition-brand">OMNI-GUARD</div>

        <p className="transition-subtitle">Unified Threat Protection System</p>

        {authError ? (
          <div
            role="alert"
            style={{
              marginTop: "20px",
              padding: "16px 20px",
              borderRadius: "12px",
              border: "1px solid rgba(239, 68, 68, 0.45)",
              background: "rgba(239, 68, 68, 0.12)",
              color: "#fecaca",
              textAlign: "center",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: "8px", fontWeight: 700, marginBottom: "8px" }}>
              <AlertTriangle size={18} />
              <span>AUTHENTICATION FAILED</span>
            </div>
            <p style={{ margin: "0 0 14px 0", fontSize: "14px", lineHeight: 1.5 }}>{authError}</p>
            <button
              type="button"
              onClick={() => navigate("/?oauth_error=" + encodeURIComponent(authError), { replace: true })}
              style={{
                padding: "8px 18px",
                borderRadius: "8px",
                border: "none",
                background: "#ef4444",
                color: "#ffffff",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Return to Sign In
            </button>
          </div>
        ) : (
          <>
            <div className={`verified-message ${verified ? "show" : ""}`}>
              <CheckCircle2 size={18} />
              IDENTITY VERIFIED
            </div>

        <div className="initializing-section">
          <div className="initializing-header">
            <span>Initializing OMNI Security Core</span>

            <span>{progress}%</span>
          </div>

          <div className="progress-track">
            <div
              className="progress-bar"
              style={{
                width: `${progress}%`,
              }}
            ></div>
          </div>
        </div>

        <div className="module-status-list">
          <ModuleStatus name="WEB PROTECTION" active={progress >= 25} />

          <ModuleStatus name="FILE PROTECTION" active={progress >= 50} />

          <ModuleStatus name="VOICE PROTECTION" active={progress >= 70} />

          <ModuleStatus name="ENDPOINT MONITOR" active={progress >= 90} />
        </div>

            <div className={`system-ready ${ready ? "show" : ""}`}>
              <ShieldCheck size={18} />
              SYSTEM READY
            </div>
          </>
        )}
      </div>
    </main>
  );
}

function ModuleStatus({ name, active }) {
  return (
    <div className="transition-module">
      <span>{name}</span>

      <span className={active ? "module-online" : "module-loading"}>
        {active ? "ONLINE" : "INITIALIZING"}
      </span>
    </div>
  );
}

export default AuthTransition;
