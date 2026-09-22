import { useEffect, useState } from "react";
import { CheckCircle2, ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router";

function AuthTransition() {
  const navigate = useNavigate();

  const [progress, setProgress] = useState(0);
  const [verified, setVerified] = useState(false);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    // Check if this is a social login callback (Google / Microsoft)
    const params = new URLSearchParams(window.location.search);
    const name = params.get("name");
    const email = params.get("email");
    const provider = params.get("provider");
    const role = params.get("role") || "Security Analyst";
    const isAdmin = params.get("is_admin") === "true";

    if (name && email && provider) {
      const user = {
        name,
        email,
        provider,
        role,
        is_admin: isAdmin,
      };

      localStorage.setItem("omniUser", JSON.stringify(user));
      localStorage.setItem("omniLoggedIn", "true");

      // Clear any previous demo flags
      localStorage.removeItem("omniDemoActive");
      localStorage.removeItem("omniDemoExpiresAt");
    }


    const progressTimer = setInterval(() => {
      setProgress((prev) => {
        if (prev >= 100) {
          clearInterval(progressTimer);
          return 100;
        }

        return prev + 5;
      });
    }, 70);

    const verifiedTimer = setTimeout(() => {
      setVerified(true);
    }, 700);

    const readyTimer = setTimeout(() => {
      setReady(true);
    }, 1800);

    const navigateTimer = setTimeout(() => {
      navigate("/dashboard");
    }, 2600);

    return () => {
      clearInterval(progressTimer);
      clearTimeout(verifiedTimer);
      clearTimeout(readyTimer);
      clearTimeout(navigateTimer);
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
