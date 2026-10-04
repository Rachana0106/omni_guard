import { useState, useMemo, useEffect } from "react";
import { useNavigate } from "react-router";
import {
  Lock,
  Mail,
  User as UserIcon,
  Eye,
  EyeOff,
  AlertCircle,
  ShieldCheck,
  CheckCircle2,
  RefreshCw,
  ArrowLeft,
} from "lucide-react";

export default function Login() {
  const navigate = useNavigate();

  // Tab State: "login" | "signup"
  const [activeTab, setActiveTab] = useState("login");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);

  // Form Fields - strictly empty defaults
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  // Status & Validation
  const [errors, setErrors] = useState({});
  const [serverError, setServerError] = useState("");
  const [loading, setLoading] = useState(false);

  // Email Verification States
  const [verifyingEmail, setVerifyingEmail] = useState(false);
  const [verificationCode, setVerificationCode] = useState("");
  const [verificationUserEmail, setVerificationUserEmail] = useState("");
  const [verificationDevCode, setVerificationDevCode] = useState(null);
  const [verificationCooldown, setVerificationCooldown] = useState(0);
  const [verificationSuccessMessage, setVerificationSuccessMessage] = useState("");
  const [verificationError, setVerificationError] = useState("");
  const [verificationLoading, setVerificationLoading] = useState(false);

  // Verification Resend Countdown Timer
  useEffect(() => {
    if (verificationCooldown <= 0) return;
    const timer = setInterval(() => {
      setVerificationCooldown((prev) => prev - 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [verificationCooldown]);

  // Trigger floating avatar on desktop with greeting announcement
  const launchDesktopSentinel = async (userName) => {
    try {
      await fetch("http://localhost:8000/api/agent/launch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_name: userName || "Operator" }),
      });
    } catch {
      // Background process caught gracefully
    }
  };

  // Dynamic Password Validation Checks
  const passwordChecks = useMemo(() => {
    return {
      length: password.length >= 8,
      uppercase: /[A-Z]/.test(password),
      number: /[0-9]/.test(password),
      special: /[!@#$%^&*(),.?":{}|<>_-]/.test(password),
    };
  }, [password]);

  const strengthPercentage = useMemo(() => {
    if (!password) return 0;
    let score = 0;
    if (passwordChecks.length) score += 25;
    if (passwordChecks.uppercase) score += 25;
    if (passwordChecks.number) score += 25;
    if (passwordChecks.special) score += 25;
    return score;
  }, [password, passwordChecks]);

  const isPasswordMatch = useMemo(() => {
    if (!confirmPassword) return null;
    return password === confirmPassword;
  }, [password, confirmPassword]);

  const validate = () => {
    const errs = {};
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

    if (!email.trim()) {
      errs.email = "Email address is required.";
    } else if (!emailRegex.test(email.trim())) {
      errs.email =
        "Please enter a valid email address (e.g. name@domain.edu.in).";
    }

    if (!password) {
      errs.password = "Password is required.";
    }

    if (activeTab === "signup") {
      const trimmedName = name.trim();
      const nameRegex = /^[A-Za-z]+(?:[ '-][A-Za-z]+)+$/;

      if (!trimmedName) {
        errs.name = "Full name is required.";
      } else if (/^\d+$/.test(trimmedName)) {
        errs.name = "Name cannot contain numbers only.";
      } else if (trimmedName.length < 3) {
        errs.name = "Name must be at least 3 characters.";
      } else if (!nameRegex.test(trimmedName)) {
        errs.name =
          "Enter a valid full name with letters only (e.g. Harsh Makwana).";
      }

      if (password.length < 8) {
        errs.password = "Password must be at least 8 characters.";
      } else if (
        !passwordChecks.uppercase ||
        !passwordChecks.number ||
        !passwordChecks.special
      ) {
        errs.password = "Password does not meet required complexity.";
      }

      if (password !== confirmPassword) {
        errs.confirmPassword = "Passwords do not match.";
      }
    }

    setErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setServerError("");

    if (!validate()) return;
    setLoading(true);

    const endpoint = activeTab === "signup" ? "/auth/signup" : "/auth/login";
    const payload =
      activeTab === "signup"
        ? { name: name.trim(), email: email.trim().toLowerCase(), password }
        : { email: email.trim().toLowerCase(), password };

    try {
      const res = await fetch(`http://localhost:8000${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json();
      if (!res.ok)
        throw new Error(data.detail || "Authentication request failed.");

      // Check if email verification is required
      if (data.requires_verification || data.status === "pending_verification") {
        setVerifyingEmail(true);
        setVerificationUserEmail(data.email || email.trim().toLowerCase());
        setVerificationDevCode(data.dev_code || null);
        setVerificationSuccessMessage(
          data.message || "A 6-digit verification code has been dispatched to your email."
        );
        setVerificationCode("");
        setVerificationError("");
        setVerificationCooldown(60);
        return;
      }

      const activeUser = data.user || {
        name: name.trim() || "Operator",
        email: email.trim(),
      };
      localStorage.setItem("omniLoggedIn", "true");
      localStorage.setItem("omniUser", JSON.stringify(activeUser));
      if (data.access_token) {
        localStorage.setItem("omniToken", data.access_token);
      }

      // Trigger OMNI Agent with user voice greeting
      await launchDesktopSentinel(activeUser.name);
      navigate("/dashboard");
    } catch (err) {
      setServerError(
        err.message || "Failed to communicate with authentication gateway.",
      );
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyEmail = async (e) => {
    if (e) e.preventDefault();
    setVerificationError("");

    const cleanCode = verificationCode.trim();
    if (!cleanCode) {
      setVerificationError("Please enter the 6-digit verification code.");
      return;
    }

    setVerificationLoading(true);
    try {
      const res = await fetch("http://localhost:8000/auth/verify-email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: verificationUserEmail.trim().toLowerCase(),
          code: cleanCode,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Verification failed. Please check the code.");
      }

      const activeUser = data.user || {
        name: name.trim() || "Operator",
        email: verificationUserEmail.trim(),
      };
      localStorage.setItem("omniLoggedIn", "true");
      localStorage.setItem("omniUser", JSON.stringify(activeUser));
      if (data.access_token) {
        localStorage.setItem("omniToken", data.access_token);
      }

      await launchDesktopSentinel(activeUser.name);
      navigate("/dashboard");
    } catch (err) {
      setVerificationError(err.message || "Failed to verify email code.");
    } finally {
      setVerificationLoading(false);
    }
  };

  const handleResendVerificationCode = async () => {
    if (verificationCooldown > 0) return;
    setVerificationError("");
    setVerificationSuccessMessage("");

    try {
      const res = await fetch("http://localhost:8000/auth/resend-verification", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: verificationUserEmail.trim().toLowerCase(),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Failed to resend code.");
      }

      if (data.dev_code) {
        setVerificationDevCode(data.dev_code);
      }
      setVerificationSuccessMessage(
        data.message || "A fresh 6-digit code has been dispatched to your email."
      );
      setVerificationCooldown(60);
    } catch (err) {
      setVerificationError(err.message || "Failed to resend code.");
    }
  };

  const handleGoogleLogin = () => {
    launchDesktopSentinel("Google Operator");
    window.location.href = "http://localhost:8000/auth/google/login";
  };

  const handleDemoLogin = async () => {
    setLoading(true);
    setServerError("");
    try {
      const res = await fetch("http://localhost:8000/auth/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      });
      const data = await res.json();
      const demoUser = data.user || {
        name: "Demo Operator",
        email: "demo@omni-guard.local",
        role: "Security Analyst",
      };
      localStorage.setItem("omniLoggedIn", "true");
      localStorage.setItem("omniUser", JSON.stringify(demoUser));
      if (data.access_token) {
        localStorage.setItem("omniToken", data.access_token);
      }
      localStorage.setItem("omniDemoActive", "true");
      // 2 hour demo expiry
      localStorage.setItem("omniDemoExpiresAt", String(Date.now() + 2 * 60 * 60 * 1000));

      await launchDesktopSentinel(demoUser.name);
      navigate("/dashboard");
    } catch {
      // Fallback
      const demoUser = {
        name: "Demo Operator",
        email: "demo@omni-guard.local",
      };
      localStorage.setItem("omniLoggedIn", "true");
      localStorage.setItem("omniUser", JSON.stringify(demoUser));
      navigate("/dashboard");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-page">
      <div className="cyber-grid"></div>
      <div className="red-glow red-glow-left"></div>
      <div className="red-glow red-glow-right"></div>

      <div className="auth-layout">
        {/* LEFT PANEL */}
        <section className="brand-panel">
          <div className="brand-content">
            <div className="logo-wrapper">
              <div className="logo-ring"></div>
              <img
                src="/omni-logo.png"
                alt="OMNI-GUARD"
                className="omni-logo"
              />
            </div>

            <p className="brand-tagline">
              AUTONOMOUS UNIFIED THREAT PROTECTION
            </p>
            <p className="brand-description">
              Real-time endpoint telemetrics, heuristic behavioral detection,
              and automated AI desktop sentinel monitoring.
            </p>

            <div className="system-status">
              <span className="status-dot"></span>
              ALL DEFENSE ENGINES ARMED
            </div>
          </div>
        </section>

        {/* RIGHT PANEL */}
        <section className="auth-panel">
          <div className="auth-card">
            <div className="mobile-logo">
              <img src="/omni-logo.png" alt="OMNI-GUARD" />
            </div>

            <div className="auth-brand">
              <span>●</span> OMNI-GUARD GATEWAY
            </div>

            {verifyingEmail ? (
              <div className="verification-container">
                <div className="verification-header">
                  <div className="verification-badge">
                    <ShieldCheck size={28} />
                  </div>
                  <h2 className="verification-title">Verify Your Email</h2>
                  <p className="verification-subtitle">
                    We sent a 6-digit security verification code to{" "}
                    <span className="verification-email-highlight">
                      {verificationUserEmail}
                    </span>
                    . Enter the code below to activate your account.
                  </p>
                </div>

                {verificationSuccessMessage && (
                  <div className="verification-success-banner">
                    <CheckCircle2 size={16} />
                    <span>{verificationSuccessMessage}</span>
                  </div>
                )}

                {verificationDevCode && (
                  <div className="verification-dev-banner">
                    <span>Dev Verification Code:</span>
                    <span className="verification-dev-code">
                      {verificationDevCode}
                    </span>
                  </div>
                )}

                {verificationError && (
                  <div className="auth-error-banner">
                    <AlertCircle size={16} />
                    <span>{verificationError}</span>
                  </div>
                )}

                <form onSubmit={handleVerifyEmail}>
                  <div className="verification-otp-group">
                    <input
                      type="text"
                      maxLength={6}
                      inputMode="numeric"
                      autoFocus
                      className="verification-otp-input"
                      placeholder={verificationCode ? "" : "------"}
                      value={verificationCode}
                      onChange={(e) => {
                        const val = e.target.value.replace(
                          /[^0-9a-zA-Z-]/g,
                          "",
                        );
                        setVerificationCode(val);
                      }}
                    />
                  </div>

                  <div className="verification-resend-row">
                    <span>Didn't receive the code?</span>
                    <button
                      type="button"
                      className="resend-btn"
                      disabled={verificationCooldown > 0}
                      onClick={handleResendVerificationCode}
                    >
                      <RefreshCw size={13} />
                      {verificationCooldown > 0
                        ? `Resend in ${verificationCooldown}s`
                        : "Resend Code"}
                    </button>
                  </div>

                  <button
                    type="submit"
                    className="main-auth-button"
                    disabled={verificationLoading}
                  >
                    {verificationLoading
                      ? "VERIFYING CODE..."
                      : "VERIFY & ACTIVATE ACCOUNT"}
                  </button>

                  <button
                    type="button"
                    className="back-to-auth-btn"
                    onClick={() => {
                      setVerifyingEmail(false);
                      setVerificationError("");
                      setVerificationSuccessMessage("");
                    }}
                  >
                    <ArrowLeft size={14} /> Back to Sign In
                  </button>
                </form>
              </div>
            ) : (
              <>
                <h1>{activeTab === "login" ? "Sign In" : "Create Account"}</h1>
                <p className="auth-subtitle">
                  {activeTab === "login"
                    ? "Enter your credentials to access your console."
                    : "Create an account to start protecting your devices."}
                </p>

                {serverError && (
                  <div className="auth-error-banner">
                    <AlertCircle size={16} />
                    <span>{serverError}</span>
                  </div>
                )}

                {/* TAB SELECTOR */}
                <div className="auth-tabs">
                  <button
                    type="button"
                    className={`auth-tab ${activeTab === "login" ? "active" : ""}`}
                    onClick={() => {
                      setActiveTab("login");
                      setErrors({});
                      setServerError("");
                    }}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    className={`auth-tab ${activeTab === "signup" ? "active" : ""}`}
                    onClick={() => {
                      setActiveTab("signup");
                      setErrors({});
                      setServerError("");
                    }}
                  >
                    Create Account
                  </button>
                </div>

                {/* FORM */}
                <form onSubmit={handleSubmit} noValidate autoComplete="off">
                  {activeTab === "signup" && (
                    <div className="form-group">
                      <label>Full Name</label>
                      <div className="password-box">
                        <UserIcon size={16} className="input-icon" />
                        <input
                          type="text"
                          name="operator_fullname"
                          autoComplete="off"
                          className={errors.name ? "input-error" : ""}
                          placeholder={name ? "" : "Your name"}
                          value={name}
                          onChange={(e) => setName(e.target.value)}
                        />
                      </div>
                      {errors.name && (
                        <span className="field-error-text">{errors.name}</span>
                      )}
                    </div>
                  )}

                  <div className="form-group">
                    <label>Email Address</label>
                    <div className="password-box">
                      <Mail size={16} className="input-icon" />
                      <input
                        type="email"
                        name="operator_email_field"
                        autoComplete="off"
                        className={errors.email ? "input-error" : ""}
                        placeholder={email ? "" : "name@example.edu.in"}
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                      />
                    </div>
                    {errors.email && (
                      <span className="field-error-text">{errors.email}</span>
                    )}
                  </div>

                  <div className="form-group">
                    <label>Password</label>
                    <div className="password-box">
                      <Lock size={16} className="input-icon" />
                      <input
                        type={showPassword ? "text" : "password"}
                        name="operator_security_key"
                        autoComplete="new-password"
                        className={errors.password ? "input-error" : ""}
                        placeholder={password ? "" : "••••••••••••"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                      <button
                        type="button"
                        className="password-toggle"
                        onClick={() => setShowPassword(!showPassword)}
                      >
                        {showPassword ? (
                          <EyeOff size={16} />
                        ) : (
                          <Eye size={16} />
                        )}
                      </button>
                    </div>
                    {errors.password && (
                      <span className="field-error-text">
                        {errors.password}
                      </span>
                    )}

                    {/* DYNAMIC PROGRESS BAR ON SIGNUP */}
                    {activeTab === "signup" && password.length > 0 && (
                      <div className="modern-strength-box">
                        <div className="strength-meta">
                          <span>Password Strength</span>
                          <span>{strengthPercentage}%</span>
                        </div>
                        <div className="modern-meter-track">
                          <div
                            className="modern-meter-fill"
                            style={{
                              width: `${strengthPercentage}%`,
                              backgroundColor:
                                strengthPercentage <= 25
                                  ? "#ef4444"
                                  : strengthPercentage <= 50
                                    ? "#f59e0b"
                                    : strengthPercentage <= 75
                                      ? "#3b82f6"
                                      : "#10b981",
                            }}
                          ></div>
                        </div>
                        <div className="dynamic-requirements">
                          <span
                            className={`req-item ${passwordChecks.length ? "passed" : "pending"}`}
                          >
                            ✓ 8+ chars
                          </span>
                          <span
                            className={`req-item ${passwordChecks.uppercase ? "passed" : "pending"}`}
                          >
                            ✓ 1 uppercase
                          </span>
                          <span
                            className={`req-item ${passwordChecks.number ? "passed" : "pending"}`}
                          >
                            ✓ 1 number
                          </span>
                          <span
                            className={`req-item ${passwordChecks.special ? "passed" : "pending"}`}
                          >
                            ✓ 1 special
                          </span>
                        </div>
                      </div>
                    )}
                  </div>

                  {activeTab === "signup" && (
                    <div className="form-group">
                      <label>Confirm Password</label>
                      <div className="password-box">
                        <Lock size={16} className="input-icon" />
                        <input
                          type={showConfirmPassword ? "text" : "password"}
                          name="operator_confirm_key"
                          autoComplete="new-password"
                          className={errors.confirmPassword ? "input-error" : ""}
                          placeholder={confirmPassword ? "" : "••••••••••••"}
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                        />
                        <button
                          type="button"
                          className="password-toggle"
                          onClick={() =>
                            setShowConfirmPassword(!showConfirmPassword)
                          }
                        >
                          {showConfirmPassword ? (
                            <EyeOff size={16} />
                          ) : (
                            <Eye size={16} />
                          )}
                        </button>
                      </div>
                      {isPasswordMatch !== null && (
                        <div
                          className={`password-match ${isPasswordMatch ? "valid" : "invalid"}`}
                        >
                          {isPasswordMatch
                            ? "✓ Passwords match"
                            : "✗ Passwords do not match"}
                        </div>
                      )}
                      {errors.confirmPassword && (
                        <span className="field-error-text">
                          {errors.confirmPassword}
                        </span>
                      )}
                    </div>
                  )}

                  {activeTab === "login" && (
                    <div className="login-options-clean">
                      <label className="remember-checkbox-label">
                        <input
                          type="checkbox"
                          checked={rememberMe}
                          onChange={(e) => setRememberMe(e.target.checked)}
                        />
                        Remember Me
                      </label>

                      <button
                        type="button"
                        className="forgot-password"
                        onClick={() => navigate("/forgot-password")}
                      >
                        Forgot Password?
                      </button>
                    </div>
                  )}

                  <button
                    type="submit"
                    className="main-auth-button"
                    disabled={loading}
                  >
                    {loading
                      ? "VERIFYING..."
                      : activeTab === "login"
                        ? "SIGN IN"
                        : "CREATE ACCOUNT"}
                  </button>
                </form>

                <div className="divider">
                  <span></span>
                  <p>OR CONTINUE WITH</p>
                  <span></span>
                </div>

                <div className="social-login-centered">
                  <button
                    type="button"
                    className="google-btn-centered"
                    onClick={handleGoogleLogin}
                  >
                    <img
                      src="https://www.gstatic.com/firebasejs/ui/2.0.0/images/auth/google.svg"
                      alt="Google"
                      style={{ width: "16px", height: "16px" }}
                    />
                    Continue with Google
                  </button>
                </div>

                <div className="demo-divider">DEMO ACCESS</div>
                <button
                  type="button"
                  className="demo-account-button"
                  onClick={handleDemoLogin}
                >
                  Quick Demo Access
                </button>
                <p className="demo-account-note">
                  Explore with sandbox security alerts, simulated devices, and
                  active protection.
                </p>

                <div className="switch-account">
                  {activeTab === "login"
                    ? "Don't have an account?"
                    : "Already have an account?"}
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab(activeTab === "login" ? "signup" : "login");
                      setErrors({});
                      setServerError("");
                    }}
                  >
                    {activeTab === "login" ? "Create Account" : "Sign In"}
                  </button>
                </div>
              </>
            )}
          </div>
        </section>
      </div>

    </div>
  );
}
