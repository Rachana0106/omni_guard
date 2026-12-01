import { useState, useMemo, useEffect } from "react";
import { useNavigate } from "react-router";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  KeyRound,
  Lock,
  Mail,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Eye,
  EyeOff,
  Sparkles,
  Check,
} from "lucide-react";
import "./ForgotPassword.css";
import { API_BASE } from "../services/api";

export default function ForgotPassword() {
  const navigate = useNavigate();

  // Wizard Steps: 1: Enter Email, 2: Enter Token, 3: Set Password, 4: Success
  const [step, setStep] = useState(1);

  // Form Fields
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // UI Feedback States
  const [isLoading, setIsLoading] = useState(false);
  const [statusMessage, setStatusMessage] = useState(null); // { type: 'error' | 'success' | 'info', text: '' }
  const [devCode, setDevCode] = useState(null);
  const [resendCooldown, setResendCooldown] = useState(0);

  // Resend Timer Countdown
  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = setInterval(() => {
      setResendCooldown((prev) => prev - 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [resendCooldown]);

  // Real-time password requirements verification
  const passwordChecks = useMemo(() => {
    const pwd = newPassword || "";
    const emailHandle = email ? email.split("@")[0].toLowerCase() : "";
    const pwdLower = pwd.toLowerCase();
    const hasEmail = emailHandle.length >= 3 && pwdLower.includes(emailHandle);

    return {
      length: pwd.length >= 8,
      uppercase: /[A-Z]/.test(pwd),
      lowercase: /[a-z]/.test(pwd),
      number: /[0-9]/.test(pwd),
      special: /[^A-Za-z0-9]/.test(pwd),
      noEmail: !hasEmail,
    };
  }, [newPassword, email]);

  const isPasswordValid =
    passwordChecks.length &&
    passwordChecks.uppercase &&
    passwordChecks.lowercase &&
    passwordChecks.number &&
    passwordChecks.special &&
    passwordChecks.noEmail;

  // Strength score
  const passStrength = useMemo(() => {
    if (!newPassword) return { score: 0, label: "None", color: "var(--text-secondary)" };
    let points = 0;
    if (passwordChecks.length) points++;
    if (newPassword.length >= 12) points++;
    if (passwordChecks.uppercase) points++;
    if (passwordChecks.number) points++;
    if (passwordChecks.special) points++;

    if (points <= 2) return { score: 25, label: "Weak", color: "#ef4444" };
    if (points === 3) return { score: 55, label: "Moderate", color: "#f59e0b" };
    if (points === 4) return { score: 80, label: "Strong", color: "#10b981" };
    return { score: 100, label: "Military Grade", color: "#38bdf8" };
  }, [newPassword, passwordChecks]);

  // Step 1: Request Password Reset Code
  const handleRequestCode = async (e) => {
    if (e) e.preventDefault();
    setStatusMessage(null);

    const cleanEmail = email.trim().toLowerCase();
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

    if (!cleanEmail || !emailRegex.test(cleanEmail)) {
      setStatusMessage({
        type: "error",
        text: "Please enter a valid operator email address (e.g. name@domain.com).",
      });
      return;
    }

    setIsLoading(true);

    try {
      const res = await fetch(`${API_BASE}/auth/forgot-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: cleanEmail }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.detail || "Account recovery request rejected.");
      }

      // Capture dev code if provided for testing
      if (data.dev_code) {
        setDevCode(data.dev_code);
      }

      setStatusMessage({
        type: "success",
        text: "A 6-digit verification code has been dispatched.",
      });
      setStep(2);
      setResendCooldown(45);
    } catch (err) {
      setStatusMessage({ type: "error", text: err.message });
    } finally {
      setIsLoading(false);
    }
  };

  // Step 2: Validate Token against Backend & Move to Passphrase Setup
  const handleVerifyToken = async (e) => {
    e.preventDefault();
    if (isLoading) return;
    setStatusMessage(null);

    const cleanToken = token.trim();
    if (!cleanToken) {
      setStatusMessage({
        type: "error",
        text: "Please enter the 6-digit security code received in your inbox.",
      });
      return;
    }

    setIsLoading(true);
    try {
      const res = await fetch(`${API_BASE}/auth/verify-reset-code`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          token: cleanToken,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Invalid or expired verification code.");
      }
      setStep(3);
    } catch (err) {
      setStatusMessage({
        type: "error",
        text: err.message || "Unable to verify code. Please try again.",
      });
    } finally {
      setIsLoading(false);
    }
  };

  // Step 3: Confirm and Set New Password
  const handleResetPassword = async (e) => {
    e.preventDefault();
    setStatusMessage(null);

    if (!isPasswordValid) {
      setStatusMessage({
        type: "error",
        text: "Please satisfy all password security requirements before updating.",
      });
      return;
    }

    if (newPassword !== confirmPassword) {
      setStatusMessage({
        type: "error",
        text: "Passphrase confirmation does not match the new passphrase.",
      });
      return;
    }

    setIsLoading(true);

    try {
      const res = await fetch(
        `${API_BASE}/auth/reset-password-confirm`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: email.trim().toLowerCase(),
            token: token.trim(),
            new_password: newPassword,
          }),
        },
      );

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.detail || "Verification failed. Check your security code.");
      }

      // Proceed to Step 4 (Success Screen)
      setStep(4);
    } catch (err) {
      setStatusMessage({ type: "error", text: err.message });
      // If code was invalid, offer to jump back to code step
      if (err.message.toLowerCase().includes("code") || err.message.toLowerCase().includes("token")) {
        setStep(2);
      }
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="forgot-page">
      {/* BACKGROUND ACCENTS */}
      <div className="forgot-bg-glow glow-1" />
      <div className="forgot-bg-glow glow-2" />
      <div className="cyber-grid-overlay" />

      <div className="forgot-container">
        {/* TOP BRANDING BAR */}
        <div className="forgot-header-nav">
          <div className="brand-logo" onClick={() => navigate("/")}>
            <Shield className="brand-icon" size={24} />
            <div className="brand-text">
              <span className="brand-title">OMNI-GUARD</span>
              <span className="brand-sub">IDENTITY RECOVERY VAULT</span>
            </div>
          </div>

          <button
            type="button"
            className="btn-back-login"
            onClick={() => navigate("/")}
          >
            <ArrowLeft size={15} />
            <span>Back to Sign In</span>
          </button>
        </div>

        {/* MAIN WIZARD CARD */}
        <div className="forgot-card">
          {/* STEP PROGRESS INDICATOR */}
          {step < 4 && (
            <div className="wizard-progress-bar">
              <div className={`step-item ${step >= 1 ? "active" : ""} ${step > 1 ? "completed" : ""}`}>
                <div className="step-circle">
                  {step > 1 ? <Check size={14} /> : 1}
                </div>
                <span>Identify</span>
              </div>
              <div className={`step-connector ${step >= 2 ? "active" : ""}`} />
              <div className={`step-item ${step >= 2 ? "active" : ""} ${step > 2 ? "completed" : ""}`}>
                <div className="step-circle">
                  {step > 2 ? <Check size={14} /> : 2}
                </div>
                <span>Verify Code</span>
              </div>
              <div className={`step-connector ${step >= 3 ? "active" : ""}`} />
              <div className={`step-item ${step >= 3 ? "active" : ""}`}>
                <div className="step-circle">3</div>
                <span>New Passphrase</span>
              </div>
            </div>
          )}

          {/* STATUS ALERT BANNER */}
          {statusMessage && (
            <div className={`forgot-alert-banner ${statusMessage.type}`}>
              {statusMessage.type === "success" ? (
                <CheckCircle2 size={16} />
              ) : (
                <AlertTriangle size={16} />
              )}
              <span>{statusMessage.text}</span>
              {statusMessage.showCreateAccount && (
                <button
                  type="button"
                  onClick={() =>
                    navigate(`/?tab=signup&email=${encodeURIComponent(email.trim().toLowerCase())}`)
                  }
                  style={{
                    marginLeft: "auto",
                    background: "rgba(56, 189, 248, 0.18)",
                    border: "1px solid rgba(56, 189, 248, 0.45)",
                    color: "#38bdf8",
                    borderRadius: "6px",
                    padding: "4px 10px",
                    fontSize: "12px",
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  Create Account
                </button>
              )}
            </div>
          )}

          {/* STEP 1: IDENTIFY OPERATOR ACCOUNT */}
          {step === 1 && (
            <div className="wizard-step-content">
              <div className="step-header">
                <div className="icon-wrapper key-icon">
                  <KeyRound size={26} />
                </div>
                <h2>Recover Operator Access</h2>
                <p>
                  Enter your registered defense node email address. We will verify your account and dispatch a cryptographic security code.
                </p>
              </div>

              <form onSubmit={handleRequestCode} className="forgot-form">
                <div className="form-group">
                  <label htmlFor="recovery-email">Operator Email Address *</label>
                  <div className="input-with-icon">
                    <Mail size={16} className="field-icon" />
                    <input
                      id="recovery-email"
                      type="email"
                      placeholder="e.g. operator@domain.com"
                      value={email}
                      onChange={(e) => {
                        setEmail(e.target.value);
                        if (statusMessage) setStatusMessage(null);
                      }}
                      required
                      autoFocus
                    />
                  </div>
                  <small className="field-hint">
                    Enter the exact email used during operator signup or Google Single Sign-On.
                  </small>
                </div>

                <button
                  type="submit"
                  className="btn-submit-wizard"
                  disabled={isLoading}
                >
                  {isLoading ? (
                    <>
                      <RefreshCw size={15} className="spin-icon" />
                      Dispatching Security Code...
                    </>
                  ) : (
                    <>
                      Dispatch Verification Code
                      <ArrowRight size={15} />
                    </>
                  )}
                </button>
              </form>

              <div className="security-notice-box">
                <ShieldCheck size={18} className="text-green" />
                <div>
                  <strong>Protected Telemetry:</strong>
                  <p>
                    A single-use 6-digit recovery code will be dispatched to your inbox. The token self-terminates after 15 minutes.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: VERIFY SECURITY CODE */}
          {step === 2 && (
            <div className="wizard-step-content">
              <div className="step-header">
                <div className="icon-wrapper shield-icon">
                  <ShieldAlert size={26} />
                </div>
                <h2>Enter Security Code</h2>
                <p>
                  Enter the 6-digit verification code sent to your registered email address.
                </p>
                <div style={{ marginTop: "6px" }}>
                  <button
                    type="button"
                    className="btn-edit-email"
                    onClick={() => {
                      setStep(1);
                      setStatusMessage(null);
                    }}
                    title="Change email address"
                  >
                    Use a different email
                  </button>
                </div>
              </div>

              {/* DEV AUTOFILL HELPER (IF IN LOCAL DEV OR SMTP STANDBY) */}
              {devCode && (
                <div className="dev-code-banner">
                  <Sparkles size={16} className="text-cyan" />
                  <div className="dev-code-text">
                    <strong>Local Environment Code:</strong>
                    <span>Your verification code is <code>{devCode}</code></span>
                  </div>
                  <button
                    type="button"
                    className="btn-autofill-code"
                    onClick={() => setToken(devCode)}
                  >
                    Autofill
                  </button>
                </div>
              )}

              <form onSubmit={handleVerifyToken} className="forgot-form">
                <div className="form-group">
                  <label htmlFor="security-token">6-Digit Verification Code *</label>
                  <div className="input-with-icon">
                    <KeyRound size={16} className="field-icon" />
                    <input
                      id="security-token"
                      type="text"
                      className="token-input"
                      placeholder={token ? "" : "e.g. 849201 or OG-98214-SEC"}
                      value={token}
                      onChange={(e) => setToken(e.target.value.toUpperCase())}
                      required
                      autoFocus
                    />
                  </div>
                  <small className="field-hint">
                    Check your email inbox and spam folder for the OMNI-GUARD dispatch.
                  </small>
                </div>

                <div className="resend-row">
                  <span>Didn&apos;t receive the security code?</span>
                  <button
                    type="button"
                    className="btn-resend"
                    disabled={resendCooldown > 0 || isLoading}
                    onClick={() => handleRequestCode(null)}
                  >
                    {resendCooldown > 0
                      ? `Resend in ${resendCooldown}s`
                      : "Resend Code"}
                  </button>
                </div>

                <button
                  type="submit"
                  className="btn-submit-wizard"
                  disabled={!token.trim()}
                >
                  Verify Code & Continue
                  <ArrowRight size={15} />
                </button>
              </form>
            </div>
          )}

          {/* STEP 3: CONFIGURE NEW MASTER PASSPHRASE */}
          {step === 3 && (
            <div className="wizard-step-content">
              <div className="step-header">
                <div className="icon-wrapper lock-icon">
                  <Lock size={26} />
                </div>
                <h2>Set New Master Passphrase</h2>
                <p>
                  Establish a secure passphrase to safeguard your operator console against unauthorized intrusion.
                </p>
              </div>

              <form onSubmit={handleResetPassword} className="forgot-form">
                <div className="form-group">
                  <label htmlFor="new-passphrase">New Master Passphrase *</label>
                  <div className="password-input-box">
                    <Lock size={16} className="field-icon" />
                    <input
                      id="new-passphrase"
                      type={showPassword ? "text" : "password"}
                      placeholder={newPassword ? "" : "8+ characters with uppercase, number & symbol"}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      required
                      autoFocus
                    />
                    <button
                      type="button"
                      className="pwd-toggle-btn"
                      onClick={() => setShowPassword(!showPassword)}
                    >
                      {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>

                  {newPassword && (
                    <div className="strength-meter-wrapper">
                      <div className="strength-track">
                        <div
                          className="strength-fill"
                          style={{
                            width: `${passStrength.score}%`,
                            background: passStrength.color,
                          }}
                        />
                      </div>
                      <small style={{ color: passStrength.color }}>
                        Entropy: {passStrength.label}
                      </small>
                    </div>
                  )}

                  <div className="requirements-checklist">
                    <span className={`req-chip ${passwordChecks.length ? "passed" : "pending"}`}>
                      ✓ 8+ chars
                    </span>
                    <span className={`req-chip ${passwordChecks.uppercase ? "passed" : "pending"}`}>
                      ✓ 1 uppercase
                    </span>
                    <span className={`req-chip ${passwordChecks.lowercase ? "passed" : "pending"}`}>
                      ✓ 1 lowercase
                    </span>
                    <span className={`req-chip ${passwordChecks.number ? "passed" : "pending"}`}>
                      ✓ 1 number
                    </span>
                    <span className={`req-chip ${passwordChecks.special ? "passed" : "pending"}`}>
                      ✓ 1 symbol
                    </span>
                    <span className={`req-chip ${passwordChecks.noEmail ? "passed" : "pending"}`}>
                      ✓ No email handle
                    </span>
                  </div>
                </div>

                <div className="form-group">
                  <label htmlFor="confirm-passphrase">Confirm New Passphrase *</label>
                  <div className="password-input-box">
                    <Lock size={16} className="field-icon" />
                    <input
                      id="confirm-passphrase"
                      type={showConfirmPassword ? "text" : "password"}
                      placeholder={confirmPassword ? "" : "Re-enter matching passphrase"}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      required
                    />
                    <button
                      type="button"
                      className="pwd-toggle-btn"
                      onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                    >
                      {showConfirmPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>

                  {confirmPassword && (
                    <div className="match-indicator">
                      {newPassword === confirmPassword ? (
                        <span className="match-text text-green">
                          <CheckCircle2 size={13} /> Passphrases match
                        </span>
                      ) : (
                        <span className="match-text text-red">
                          <AlertTriangle size={13} /> Passphrases do not match
                        </span>
                      )}
                    </div>
                  )}
                </div>

                <button
                  type="submit"
                  className="btn-submit-wizard"
                  disabled={isLoading || !isPasswordValid || newPassword !== confirmPassword}
                >
                  {isLoading ? (
                    <>
                      <RefreshCw size={15} className="spin-icon" />
                      Rotating Cryptographic Hash...
                    </>
                  ) : (
                    <>
                      <Lock size={15} />
                      Rotate & Save Passphrase
                    </>
                  )}
                </button>
              </form>
            </div>
          )}

          {/* STEP 4: SUCCESS CONFIRMATION */}
          {step === 4 && (
            <div className="wizard-step-content success-view">
              <div className="success-icon-wrapper">
                <CheckCircle2 size={48} className="text-green" />
              </div>

              <h2>Passphrase Successfully Rotated!</h2>
              <p>
                Your master cryptographic access key has been updated and synchronized across the OMNI-GUARD security network.
              </p>

              <div className="success-node-summary">
                <div className="summary-row">
                  <span>Authentication Status:</span>
                  <span className="badge-active">Ready for Sign In</span>
                </div>
                <div className="summary-row">
                  <span>Security Algorithm:</span>
                  <span>Argon2id + SHA-256</span>
                </div>
              </div>

              <button
                type="button"
                className="btn-submit-wizard btn-proceed-login"
                onClick={() => navigate("/")}
              >
                Proceed to Secure Sign In
                <ArrowRight size={16} />
              </button>
            </div>
          )}
        </div>

        {/* FOOTER */}
        <div className="forgot-footer">
          <span>OMNI-GUARD Defense Node • Version 2.8.4 Enterprise</span>
        </div>
      </div>
    </div>
  );
}
