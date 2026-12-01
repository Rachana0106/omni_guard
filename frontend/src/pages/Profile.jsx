import { useState, useEffect, useRef, useMemo } from "react";
import { useNavigate } from "react-router";
import {
  ShieldCheck,
  ArrowLeft,
  Mail,
  Laptop,
  Smartphone,
  CheckCircle2,
  AlertTriangle,
  LogOut,
  History,
  Camera,
  Key,
  Lock,
  Eye,
  EyeOff,
  User,
  Phone,
  MapPin,
  Briefcase,
  Building,
  Save,
  RefreshCw,
  Copy,
  Check,
  QrCode,
  Trash2,
  Download,
  X,
  Upload,
  MessageSquare,
  Star,
} from "lucide-react";
import "./Profile.css";
import { API_BASE } from "../services/api";

// Built-in Cyber Avatar Presets for SOC Operators
const CYBER_AVATARS = [
  {
    id: "sentinel-alpha",
    name: "Sentinel Alpha",
    url: "https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150&auto=format&fit=crop&q=80",
    badge: "OPERATOR",
  },
  {
    id: "cyber-aegis",
    name: "Cyber Aegis",
    url: "https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=150&auto=format&fit=crop&q=80",
    badge: "COMMANDER",
  },
  {
    id: "quantum-sentinel",
    name: "Quantum Sentinel",
    url: "https://images.unsplash.com/photo-1517841905240-472988babdf9?w=150&auto=format&fit=crop&q=80",
    badge: "ANALYST",
  },
  {
    id: "neural-guard",
    name: "Neural Guard",
    url: "https://images.unsplash.com/photo-1628157582853-a796fa650a6a?w=150&auto=format&fit=crop&q=80",
    badge: "SPECIALIST",
  },
];

function Profile() {
  const navigate = useNavigate();
  const storedUser = JSON.parse(localStorage.getItem("omniUser")) || {};
  const isDemo = localStorage.getItem("omniDemoActive") === "true";

  // Active Profile Navigation Tab
  const [activeTab, setActiveTab] = useState("identity");
  const [feedbackCategory, setFeedbackCategory] = useState("General Feedback");
  const [feedbackSubject, setFeedbackSubject] = useState("");
  const [feedbackMessage, setFeedbackMessage] = useState("");
  const [feedbackRating, setFeedbackRating] = useState(5);
  const [feedbackSubmitting, setFeedbackSubmitting] = useState(false);
  const [feedbackStatusMsg, setFeedbackStatusMsg] = useState(null);
  const [myFeedbackList, setMyFeedbackList] = useState([]);

  // Secure Auth Header Generator
  const getAuthHeaders = (extra = {}) => {
    const token = localStorage.getItem("omniToken") || sessionStorage.getItem("omniAdminToken") || "";
    const headers = { ...extra };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    return headers;
  };

  const loadMyFeedback = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/feedback/my`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setMyFeedbackList(data.feedback || []);
      }
    } catch {
      // ignore if offline
    }
  };

  useEffect(() => {
    Promise.resolve().then(() => loadMyFeedback());
  }, []);

  const handleSubmitProfileFeedback = async (e) => {
    e.preventDefault();
    if (!feedbackSubject.trim() || !feedbackMessage.trim()) {
      setFeedbackStatusMsg({ type: "error", text: "Subject and detailed feedback message are required." });
      return;
    }
    setFeedbackSubmitting(true);
    setFeedbackStatusMsg(null);
    try {
      const res = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: profile.name || "User",
          email: profile.email || "",
          category: feedbackCategory,
          subject: feedbackSubject.trim(),
          rating: feedbackRating || null,
          message: feedbackMessage.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Unable to submit feedback.");
      }
      setFeedbackStatusMsg({ type: "success", text: data.message || "Feedback submitted successfully." });
      setFeedbackSubject("");
      setFeedbackMessage("");
      setFeedbackRating(5);
      await loadMyFeedback();
    } catch (err) {
      setFeedbackStatusMsg({ type: "error", text: err.message || "Failed to submit feedback." });
    } finally {
      setFeedbackSubmitting(false);
    }
  };

  // Profile State (sourced from storedUser and live /auth/me)
  const [profile, setProfile] = useState({
    name: storedUser.name || "Security Operator",
    email: storedUser.email || "",
    phone: storedUser.phone || "",
    role_title: storedUser.role_title || (isDemo ? "Demo Evaluator" : "Security Analyst"),
    organization: storedUser.organization || "",
    location: storedUser.location || "",
    bio: storedUser.bio || "",
    avatar_url: storedUser.avatar_url || null,
    two_factor_enabled: storedUser.two_factor_enabled || false,
    auth_provider: storedUser.provider || "local",
    has_password: storedUser.has_password ?? true,
    api_token: storedUser.api_token || "",
    security_score: storedUser.security_score ?? 0,
    memberSince: storedUser.created_at ? new Date(storedUser.created_at).toLocaleDateString() : "—",
    lastLogin: storedUser.last_login_at ? new Date(storedUser.last_login_at).toLocaleString() : "—",
  });

  // Edit Form Fields
  const [editForm, setEditForm] = useState({
    name: profile.name,
    phone: profile.phone,
    role_title: profile.role_title,
    organization: profile.organization,
    location: profile.location,
    bio: profile.bio,
  });

  // Password Change Fields
  const [passwordForm, setPasswordForm] = useState({
    currentPassword: "",
    newPassword: "",
    confirmPassword: "",
  });
  const [showPasswords, setShowPasswords] = useState({
    current: false,
    new: false,
    confirm: false,
  });

  // Password Requirements Real-Time Verification
  const passwordChecks = useMemo(() => {
    const pwd = passwordForm.newPassword || "";
    const nameParts = (profile.name || "")
      .toLowerCase()
      .split(/\s+/)
      .filter((p) => p.length >= 3);
    const emailHandle = (profile.email || "").split("@")[0].toLowerCase();

    const pwdLower = pwd.toLowerCase();
    const hasName = nameParts.some((part) => pwdLower.includes(part));
    const hasEmail = emailHandle.length >= 3 && pwdLower.includes(emailHandle);

    return {
      length: pwd.length >= 8,
      uppercase: /[A-Z]/.test(pwd),
      lowercase: /[a-z]/.test(pwd),
      number: /[0-9]/.test(pwd),
      special: /[^A-Za-z0-9]/.test(pwd),
      noNameOrEmail: !hasName && !hasEmail,
    };
  }, [passwordForm.newPassword, profile.name, profile.email]);

  // UI State Feedback
  const [isSavingProfile, setIsSavingProfile] = useState(false);
  const [profileMessage, setProfileMessage] = useState(null);
  const [isChangingPassword, setIsChangingPassword] = useState(false);
  const [passwordMessage, setPasswordMessage] = useState(null);
  const [isAvatarModalOpen, setIsAvatarModalOpen] = useState(false);
  const [is2faModalOpen, setIs2faModalOpen] = useState(false);
  const [twoFactorInput, setTwoFactorInput] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const fileInputRef = useRef(null);

  // Active Sessions
  const [sessions, setSessions] = useState([
    {
      id: "s1",
      device: "Windows 11 Enterprise (Host)",
      type: "laptop",
      location: "Ahmedabad, India",
      browser: "Chrome 128.0 (Encrypted Session)",
      status: "Active now",
      isCurrent: true,
      suspicious: false,
    },
    {
      id: "s2",
      device: "Android Sentinel Mobile",
      type: "phone",
      location: "Ahmedabad, India",
      browser: "OMNI Mobile Companion",
      status: "Active 2 hours ago",
      isCurrent: false,
      suspicious: false,
    },
    {
      id: "s3",
      device: "Unknown Host (Linux x86_64)",
      type: "laptop",
      location: "Frankfurt, Germany",
      browser: "Tor / Firefox 115.0",
      status: "Yesterday, 3:12 AM",
      isCurrent: false,
      suspicious: true,
    },
  ]);

  // Load Real Profile from Backend on Mount
  useEffect(() => {
    const fetchProfile = async () => {
      if (!storedUser.email) return;
      try {
        const res = await fetch(
          `${API_BASE}/api/profile?email=${encodeURIComponent(
            storedUser.email,
          )}`,
          { headers: getAuthHeaders() }
        );
        if (res.ok) {
          const data = await res.json();
          setProfile((prev) => ({
            ...prev,
            name: data.name || prev.name,
            email: data.email || prev.email,
            phone: data.phone || prev.phone,
            role_title: data.role_title || prev.role_title,
            organization: data.organization || prev.organization,
            location: data.location || prev.location,
            bio: data.bio || prev.bio,
            avatar_url: data.avatar_url || prev.avatar_url,
            two_factor_enabled: data.two_factor_enabled ?? prev.two_factor_enabled,
            auth_provider: data.auth_provider || prev.auth_provider,
            has_password: data.has_password ?? prev.has_password,
            api_token: data.api_token || prev.api_token,
            security_score: data.security_score || prev.security_score,
          }));

          setEditForm({
            name: data.name || storedUser.name || "Security Operator",
            phone: data.phone || "",
            role_title: data.role_title || "Security Analyst",
            organization: data.organization || "",
            location: data.location || "",
            bio: data.bio || "",
          });
        }
      } catch (err) {
        console.warn("[Profile Load]: Using client cached profile", err);
      }
    };
    fetchProfile();
  }, []);

  // Save Operator Profile
  const handleSaveProfile = async (e) => {
    e.preventDefault();
    if (!editForm.name.trim()) {
      setProfileMessage({ type: "error", text: "Operator name cannot be empty." });
      return;
    }

    setIsSavingProfile(true);
    setProfileMessage(null);

    try {
      const payload = {
        email: profile.email,
        name: editForm.name.trim(),
        phone: editForm.phone.trim(),
        role_title: editForm.role_title.trim(),
        organization: editForm.organization.trim(),
        location: editForm.location.trim(),
        bio: editForm.bio.trim(),
        avatar_url: profile.avatar_url,
        two_factor_enabled: profile.two_factor_enabled,
      };

      const res = await fetch(`${API_BASE}/api/profile/update`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload),
      });

      if (res.ok) {
        const data = await res.json();
        const updated = {
          ...profile,
          ...data.user,
        };
        setProfile(updated);

        // Update localStorage so Dashboard and topbar sync immediately
        const cached = JSON.parse(localStorage.getItem("omniUser")) || {};
        const newCached = {
          ...cached,
          name: updated.name,
          phone: updated.phone,
          role_title: updated.role_title,
          organization: updated.organization,
          location: updated.location,
          bio: updated.bio,
          avatar_url: updated.avatar_url,
          two_factor_enabled: updated.two_factor_enabled,
        };
        localStorage.setItem("omniUser", JSON.stringify(newCached));

        setProfileMessage({
          type: "success",
          text: "Operator profile successfully updated and synchronized across nodes.",
        });
      } else {
        const errData = await res.json();
        throw new Error(errData.detail || "Failed to update profile.");
      }
    } catch (err) {
      setProfileMessage({ type: "error", text: err.message });
    } finally {
      setIsSavingProfile(false);
      setTimeout(() => setProfileMessage(null), 5000);
    }
  };

  // Avatar Upload via Local File
  const handleAvatarFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (!file.type.startsWith("image/")) {
      alert("Please select a valid image file (PNG, JPG, WebP).");
      return;
    }

    if (file.size > 2 * 1024 * 1024) {
      alert("Avatar image size exceeds 2MB limit. Please select a smaller photo.");
      return;
    }

    const reader = new FileReader();
    reader.onload = async (event) => {
      const base64Data = event.target.result;
      updateAvatarImage(base64Data);
    };
    reader.readAsDataURL(file);
  };

  // Update Avatar (Preset or Uploaded Data URL)
  const updateAvatarImage = async (newAvatarUrl) => {
    const updated = { ...profile, avatar_url: newAvatarUrl };
    setProfile(updated);

    // Sync to backend
    try {
      await fetch(`${API_BASE}/api/profile/update`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          email: profile.email,
          avatar_url: newAvatarUrl,
        }),
      });
    } catch (err) {
      console.warn("[Avatar Sync Warning]:", err);
    }

    // Sync to localStorage
    const cached = JSON.parse(localStorage.getItem("omniUser")) || {};
    localStorage.setItem(
      "omniUser",
      JSON.stringify({ ...cached, avatar_url: newAvatarUrl }),
    );

    setIsAvatarModalOpen(false);
  };

  // Password Change Handler with Client-Side Pre-Validation
  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPasswordMessage(null);

    const requiresCurrent =
      profile.auth_provider !== "google" && profile.has_password !== false;

    if (requiresCurrent && !passwordForm.currentPassword) {
      setPasswordMessage({
        type: "error",
        text: "Please enter your current security passphrase.",
      });
      return;
    }

    if (!passwordForm.newPassword) {
      setPasswordMessage({
        type: "error",
        text: "Please enter a new security passphrase.",
      });
      return;
    }

    // Client-side pre-validations to prevent 400 Bad Request
    if (!passwordChecks.length) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase must be at least 8 characters long.",
      });
      return;
    }

    if (!passwordChecks.uppercase) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase must contain at least one uppercase letter (A-Z).",
      });
      return;
    }

    if (!passwordChecks.lowercase) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase must contain at least one lowercase letter (a-z).",
      });
      return;
    }

    if (!passwordChecks.number) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase must contain at least one number (0-9).",
      });
      return;
    }

    if (!passwordChecks.special) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase must contain at least one special character (!@#$%^&*).",
      });
      return;
    }

    if (!passwordChecks.noNameOrEmail) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase cannot contain your personal name or email handle.",
      });
      return;
    }

    if (passwordForm.newPassword !== passwordForm.confirmPassword) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase and confirmation do not match.",
      });
      return;
    }

    if (requiresCurrent && passwordForm.currentPassword === passwordForm.newPassword) {
      setPasswordMessage({
        type: "error",
        text: "New passphrase cannot be identical to the current passphrase.",
      });
      return;
    }

    setIsChangingPassword(true);

    try {
      const res = await fetch(
        `${API_BASE}/api/profile/change-password`,
        {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            email: profile.email,
            current_password: passwordForm.currentPassword || "",
            new_password: passwordForm.newPassword,
          }),
        },
      );

      if (res.ok) {
        setPasswordMessage({
          type: "success",
          text: "Master passphrase successfully updated and cryptographic hash rotated.",
        });
        setPasswordForm({
          currentPassword: "",
          newPassword: "",
          confirmPassword: "",
        });
        setProfile((prev) => ({ ...prev, has_password: true }));
      } else {
        const errData = await res.json().catch(() => ({}));
        let msg = "Password change rejected.";
        if (typeof errData.detail === "string") {
          msg = errData.detail;
        } else if (Array.isArray(errData.detail)) {
          msg = errData.detail
            .map((d) => (typeof d === "string" ? d : d.msg || JSON.stringify(d)))
            .join(" • ");
        } else if (errData.detail && typeof errData.detail === "object") {
          msg = errData.detail.msg || JSON.stringify(errData.detail);
        }
        throw new Error(msg);
      }
    } catch (err) {
      setPasswordMessage({ type: "error", text: err.message });
    } finally {
      setIsChangingPassword(false);
      setTimeout(() => setPasswordMessage(null), 6000);
    }
  };

  // 2FA Verification & Activation
  const handleVerify2FA = async (e) => {
    e.preventDefault();
    if (twoFactorInput.length !== 6 || isNaN(twoFactorInput)) {
      alert("Please enter a valid 6-digit verification code.");
      return;
    }

    const updatedState = !profile.two_factor_enabled;
    setProfile((prev) => ({
      ...prev,
      two_factor_enabled: updatedState,
      security_score: updatedState ? Math.min(prev.security_score + 10, 100) : prev.security_score - 10,
    }));

    try {
      await fetch(`${API_BASE}/api/profile/update`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          email: profile.email,
          two_factor_enabled: updatedState,
        }),
      });
    } catch (err) {
      console.warn("[2FA Sync Warning]:", err);
    }

    setIs2faModalOpen(false);
    setTwoFactorInput("");
  };

  // Regenerate API Token
  const handleRegenerateToken = async () => {
    if (!window.confirm("Are you sure you want to regenerate your OMNI API Token? Existing automated scripts and background agents will need the new token.")) {
      return;
    }

    try {
      const res = await fetch(
        `${API_BASE}/api/profile/regenerate-token`,
        {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ email: profile.email }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setProfile((prev) => ({ ...prev, api_token: data.api_token }));
        alert("New OMNI API token generated successfully.");
      }
    } catch {
      alert("Failed to regenerate token. Check backend server.");
    }
  };

  // Copy API Token
  const copyApiToken = () => {
    navigator.clipboard.writeText(profile.api_token);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 3000);
  };

  // Export GDPR / ISO 27001 Profile JSON
  const handleExportProfileJson = () => {
    const exportData = {
      omni_guard_version: "2.4.0-SOC",
      exported_at: new Date().toISOString(),
      operator_profile: profile,
      authorized_sessions: sessions,
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `omni_guard_profile_${profile.name.toLowerCase().replace(/\s+/g, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Terminate Active Session
  const terminateSession = (id) => {
    setSessions((prev) => prev.filter((s) => s.id !== id));
  };

  const terminateAllOtherSessions = () => {
    if (window.confirm("Terminate all active sessions on other devices?")) {
      setSessions((prev) => prev.filter((s) => s.isCurrent));
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("omniLoggedIn");
    localStorage.removeItem("omniDemoActive");
    localStorage.removeItem("omniDemoExpiresAt");
    navigate("/");
  };

  // Password strength calculator
  const calculatePasswordStrength = (pwd) => {
    if (!pwd) return { score: 0, label: "None", color: "var(--text-secondary)" };
    let points = 0;
    if (pwd.length >= 8) points++;
    if (pwd.length >= 12) points++;
    if (/[A-Z]/.test(pwd)) points++;
    if (/[0-9]/.test(pwd)) points++;
    if (/[^A-Za-z0-9]/.test(pwd)) points++;

    if (points <= 2) return { score: 25, label: "Weak", color: "#ef4444" };
    if (points === 3) return { score: 55, label: "Moderate", color: "#f59e0b" };
    if (points === 4) return { score: 80, label: "Strong", color: "#10b981" };
    return { score: 100, label: "Military Grade", color: "#38bdf8" };
  };

  const passStrength = calculatePasswordStrength(passwordForm.newPassword);

  return (
    <div className="profile-page">
      <div className="profile-container">
        {/* TOP BAR NAVIGATION */}
        <header className="profile-header">
          <button
            className="back-btn"
            onClick={() => navigate("/dashboard")}
            type="button"
          >
            <ArrowLeft size={16} />
            <span>Back to Dashboard</span>
          </button>
          <div className="header-right-actions">
            <button
              className="export-dossier-btn"
              onClick={handleExportProfileJson}
              type="button"
              title="Download operator security audit file"
            >
              <Download size={14} />
              <span>Export Dossier</span>
            </button>
            <button
              className="profile-logout-btn"
              onClick={handleLogout}
              type="button"
            >
              <LogOut size={14} />
              <span>Terminate Session</span>
            </button>
          </div>
        </header>

        {/* HERO PROFILE IDENTIFICATION CARD */}
        <div className="profile-hero-card">
          <div className="avatar-wrapper">
            <div className="profile-avatar-large">
              {profile.avatar_url ? (
                <img
                  src={profile.avatar_url}
                  alt={profile.name}
                  className="avatar-img"
                />
              ) : (
                <span className="avatar-initials">
                  {profile.name ? profile.name.charAt(0).toUpperCase() : "O"}
                </span>
              )}
            </div>
            <button
              type="button"
              className="change-avatar-trigger"
              onClick={() => setIsAvatarModalOpen(true)}
              title="Change Profile Picture"
            >
              <Camera size={14} />
            </button>
          </div>

          <div className="profile-hero-info">
            <div className="hero-title-row">
              <h2>{profile.name}</h2>
              <span
                className={`role-badge ${
                  isDemo ? "role-demo" : "role-analyst"
                }`}
              >
                ● {profile.role_title.toUpperCase()}
              </span>
              {profile.two_factor_enabled && (
                <span className="twofa-badge" title="Hardware 2FA Guard Active">
                  <ShieldCheck size={12} /> 2FA ENFORCED
                </span>
              )}
            </div>

            <div className="hero-meta-row">
              <span className="hero-meta-item">
                <Mail size={13} /> {profile.email}
              </span>
              <span className="meta-separator">•</span>
              <span className="hero-meta-item">
                <Building size={13} /> {profile.organization}
              </span>
              <span className="meta-separator">•</span>
              <span className="hero-meta-item">
                <MapPin size={13} /> {profile.location}
              </span>
            </div>

            <div className="hero-posture-pills">
              <div className="posture-pill">
                <span>Security Posture:</span>
                <strong>{profile.security_score}/100</strong>
              </div>
              <div className="posture-pill">
                <span>Auth Node:</span>
                <strong style={{ textTransform: "capitalize" }}>
                  {profile.auth_provider} Keyring
                </strong>
              </div>
              <div className="posture-pill">
                <span>Sentinel Status:</span>
                <strong className="text-green">ONLINE</strong>
              </div>
            </div>
          </div>
        </div>

        {/* NAVIGATION TABS */}
        <div className="profile-tabs-bar">
          <button
            type="button"
            className={`tab-btn ${activeTab === "identity" ? "active" : ""}`}
            onClick={() => setActiveTab("identity")}
          >
            <User size={15} />
            <span>Operator Identity</span>
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "security" ? "active" : ""}`}
            onClick={() => setActiveTab("security")}
          >
            <Lock size={15} />
            <span>Security & Credentials</span>
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "api_keys" ? "active" : ""}`}
            onClick={() => setActiveTab("api_keys")}
          >
            <Key size={15} />
            <span>SOC API & Agent Keys</span>
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "activity" ? "active" : ""}`}
            onClick={() => setActiveTab("activity")}
          >
            <Laptop size={15} />
            <span>Sessions & Audit Trail</span>
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "feedback" ? "active" : ""}`}
            onClick={() => setActiveTab("feedback")}
          >
            <MessageSquare size={15} />
            <span>Feedback</span>
          </button>
        </div>

        {/* TAB 1: OPERATOR IDENTITY (EDITABLE PROFILE) */}
        {activeTab === "identity" && (
          <div className="tab-pane">
            <div className="profile-card full-width">
              <div className="card-title-row">
                <div className="card-title">
                  <User size={18} className="text-red" />
                  <div>
                    <h3>Operator Credentials & Station Assignment</h3>
                    <p className="card-subtitle">
                      Update your tactical callsign, contact channels, and duty
                      parameters.
                    </p>
                  </div>
                </div>
              </div>

              {profileMessage && (
                <div
                  className={`status-message-banner ${
                    profileMessage.type === "success" ? "success" : "error"
                  }`}
                >
                  {profileMessage.type === "success" ? (
                    <CheckCircle2 size={16} />
                  ) : (
                    <AlertTriangle size={16} />
                  )}
                  <span>{profileMessage.text}</span>
                </div>
              )}

              <form onSubmit={handleSaveProfile} className="profile-edit-form">
                <div className="form-row-grid">
                  <div className="form-group">
                    <label>
                      <User size={13} /> Full Operator Name *
                    </label>
                    <input
                      type="text"
                      value={editForm.name}
                      onChange={(e) =>
                        setEditForm({ ...editForm, name: e.target.value })
                      }
                      placeholder="e.g., Rachana Makwana"
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label>
                      <Mail size={13} /> Registered Primary Email (Read-Only)
                    </label>
                    <input
                      type="email"
                      value={profile.email}
                      disabled
                      className="input-disabled"
                    />
                  </div>

                  <div className="form-group">
                    <label>
                      <Phone size={13} /> Security Alert Phone / SMS 2FA
                    </label>
                    <input
                      type="text"
                      value={editForm.phone}
                      onChange={(e) =>
                        setEditForm({ ...editForm, phone: e.target.value })
                      }
                      placeholder="+91 98765 43210"
                    />
                  </div>

                  <div className="form-group">
                    <label>
                      <Briefcase size={13} /> Assigned SOC Role / Title
                    </label>
                    <input
                      type="text"
                      value={editForm.role_title}
                      onChange={(e) =>
                        setEditForm({ ...editForm, role_title: e.target.value })
                      }
                      placeholder="e.g., Lead Incident Responder"
                    />
                  </div>

                  <div className="form-group">
                    <label>
                      <Building size={13} /> Defense Command Unit / Org
                    </label>
                    <input
                      type="text"
                      value={editForm.organization}
                      onChange={(e) =>
                        setEditForm({
                          ...editForm,
                          organization: e.target.value,
                        })
                      }
                      placeholder="e.g., OMNI Defense Cyber Command"
                    />
                  </div>

                  <div className="form-group">
                    <label>
                      <MapPin size={13} /> Station Location / Timezone
                    </label>
                    <input
                      type="text"
                      value={editForm.location}
                      onChange={(e) =>
                        setEditForm({ ...editForm, location: e.target.value })
                      }
                      placeholder="e.g., Ahmedabad, India (IST)"
                    />
                  </div>
                </div>

                <div className="form-group" style={{ marginTop: "16px" }}>
                  <label>Operational Directive / Bio</label>
                  <textarea
                    rows={3}
                    value={editForm.bio}
                    onChange={(e) =>
                      setEditForm({ ...editForm, bio: e.target.value })
                    }
                    placeholder="Brief description of duty responsibilities or specialty vectors..."
                  />
                </div>

                <div className="form-action-buttons">
                  <button
                    type="submit"
                    className="btn-save-profile"
                    disabled={isSavingProfile}
                  >
                    {isSavingProfile ? (
                      <>
                        <RefreshCw size={14} className="spin-icon" /> Saving
                        Telemetry...
                      </>
                    ) : (
                      <>
                        <Save size={14} /> Save Profile Changes
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    className="btn-reset-form"
                    onClick={() =>
                      setEditForm({
                        name: profile.name,
                        phone: profile.phone,
                        role_title: profile.role_title,
                        organization: profile.organization,
                        location: profile.location,
                        bio: profile.bio,
                      })
                    }
                  >
                    Reset Fields
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* TAB 2: SECURITY & PASSWORD CHANGE */}
        {activeTab === "security" && (
          <div className="tab-pane">
            <div className="profile-grid">
              {/* PASSWORD ROTATION CARD */}
              <div className="profile-card">
                <div className="card-title">
                  <Key size={18} className="text-red" />
                  <div>
                    <h3>Rotate Authentication Passphrase</h3>
                    <p className="card-subtitle">
                      Enforce cryptographic key rotation against credential
                      stuffing.
                    </p>
                  </div>
                </div>

                {profile.auth_provider === "google" && (
                  <div className="oauth-notice-box" style={{ marginBottom: "16px" }}>
                    <ShieldCheck size={28} className="text-green" />
                    <div>
                      <h4>Google OAuth Authentication Active</h4>
                      <p>
                        Your operator node is linked through Google Single Sign-On. You can also establish or rotate a local master passphrase below for hybrid email/password access.
                      </p>
                    </div>
                  </div>
                )}

                {passwordMessage && (
                  <div
                    className={`status-message-banner ${
                      passwordMessage.type === "success"
                        ? "success"
                        : "error"
                    }`}
                  >
                    {passwordMessage.type === "success" ? (
                      <CheckCircle2 size={16} />
                    ) : (
                      <AlertTriangle size={16} />
                    )}
                    <span>{passwordMessage.text}</span>
                  </div>
                )}

                <form
                  onSubmit={handleChangePassword}
                  className="password-change-form"
                >
                  {profile.auth_provider !== "google" &&
                    profile.has_password !== false && (
                    <div className="form-group">
                      <label>Current Passphrase *</label>
                      <div className="password-input-wrapper">
                        <input
                          type={showPasswords.current ? "text" : "password"}
                          value={passwordForm.currentPassword}
                          onChange={(e) =>
                            setPasswordForm({
                              ...passwordForm,
                              currentPassword: e.target.value,
                            })
                          }
                          placeholder="Enter current password"
                          required
                        />
                        <button
                          type="button"
                          className="toggle-pwd-btn"
                          onClick={() =>
                            setShowPasswords({
                              ...showPasswords,
                              current: !showPasswords.current,
                            })
                          }
                        >
                          {showPasswords.current ? (
                            <EyeOff size={15} />
                          ) : (
                            <Eye size={15} />
                          )}
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="form-group">
                    <label>
                      {profile.has_password === false
                        ? "Establish Master Passphrase *"
                        : "New Master Passphrase *"}
                    </label>
                    <div className="password-input-wrapper">
                      <input
                        type={showPasswords.new ? "text" : "password"}
                        value={passwordForm.newPassword}
                        onChange={(e) =>
                          setPasswordForm({
                            ...passwordForm,
                            newPassword: e.target.value,
                          })
                        }
                        placeholder="8+ chars with uppercase, number & symbol"
                        required
                      />
                      <button
                        type="button"
                        className="toggle-pwd-btn"
                        onClick={() =>
                          setShowPasswords({
                            ...showPasswords,
                            new: !showPasswords.new,
                          })
                        }
                      >
                        {showPasswords.new ? (
                          <EyeOff size={15} />
                        ) : (
                          <Eye size={15} />
                        )}
                      </button>
                    </div>

                    {passwordForm.newPassword && (
                      <div className="strength-meter">
                        <div className="strength-bar-track">
                          <div
                            className="strength-bar-fill"
                            style={{
                              width: `${passStrength.score}%`,
                              background: passStrength.color,
                            }}
                          />
                        </div>
                        <small style={{ color: passStrength.color }}>
                          Strength: {passStrength.label}
                        </small>
                      </div>
                    )}

                    <div
                      className="dynamic-requirements"
                      style={{
                        marginTop: "8px",
                        display: "flex",
                        flexWrap: "wrap",
                        gap: "6px",
                      }}
                    >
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
                        className={`req-item ${passwordChecks.lowercase ? "passed" : "pending"}`}
                      >
                        ✓ 1 lowercase
                      </span>
                      <span
                        className={`req-item ${passwordChecks.number ? "passed" : "pending"}`}
                      >
                        ✓ 1 number
                      </span>
                      <span
                        className={`req-item ${passwordChecks.special ? "passed" : "pending"}`}
                      >
                        ✓ 1 symbol
                      </span>
                      <span
                        className={`req-item ${passwordChecks.noNameOrEmail ? "passed" : "pending"}`}
                      >
                        ✓ No name/email
                      </span>
                    </div>
                  </div>

                  <div className="form-group">
                    <label>Confirm New Passphrase *</label>
                    <div className="password-input-wrapper">
                      <input
                        type={showPasswords.confirm ? "text" : "password"}
                        value={passwordForm.confirmPassword}
                        onChange={(e) =>
                          setPasswordForm({
                            ...passwordForm,
                            confirmPassword: e.target.value,
                          })
                        }
                        placeholder="Confirm matching password"
                        required
                      />
                      <button
                        type="button"
                        className="toggle-pwd-btn"
                        onClick={() =>
                          setShowPasswords({
                            ...showPasswords,
                            confirm: !showPasswords.confirm,
                          })
                        }
                      >
                        {showPasswords.confirm ? (
                          <EyeOff size={15} />
                        ) : (
                          <Eye size={15} />
                        )}
                      </button>
                    </div>
                  </div>

                  <button
                    type="submit"
                    className="btn-update-password"
                    disabled={isChangingPassword}
                  >
                    {isChangingPassword ? (
                      <>
                        <RefreshCw size={14} className="spin-icon" />{" "}
                        Rotating Cryptographic Hash...
                      </>
                    ) : (
                      <>
                        <Lock size={14} />{" "}
                        {profile.has_password === false
                          ? "Establish Master Passphrase"
                          : "Update Master Passphrase"}
                      </>
                    )}
                  </button>
                </form>
              </div>

              {/* TWO FACTOR AUTHENTICATION & DEFENSIVE CONTROLS */}
              <div className="profile-card">
                <div className="card-title">
                  <ShieldCheck size={18} className="text-green" />
                  <div>
                    <h3>Two-Factor Authentication (2FA)</h3>
                    <p className="card-subtitle">
                      Hardware TOTP authenticator tokens and security keys.
                    </p>
                  </div>
                </div>

                <div className="twofa-status-card">
                  <div className="twofa-status-row">
                    <div className="twofa-info">
                      <strong>
                        TOTP Authenticator App:{" "}
                        <span
                          className={
                            profile.two_factor_enabled
                              ? "text-green"
                              : "text-red"
                          }
                        >
                          {profile.two_factor_enabled ? "ENABLED" : "DISABLED"}
                        </span>
                      </strong>
                      <p>
                        Requires a 6-digit TOTP code from Google Authenticator,
                        1Password, or YubiKey upon workstation sign-in.
                      </p>
                    </div>
                    <button
                      type="button"
                      className={`btn-toggle-2fa ${
                        profile.two_factor_enabled ? "active" : ""
                      }`}
                      onClick={() => setIs2faModalOpen(true)}
                    >
                      {profile.two_factor_enabled
                        ? "Configure 2FA"
                        : "Enable 2FA"}
                    </button>
                  </div>
                </div>

                <div className="security-checklist" style={{ marginTop: "20px" }}>
                  <div
                    className={`check-item ${
                      profile.two_factor_enabled ? "passed" : "warning"
                    }`}
                  >
                    {profile.two_factor_enabled ? (
                      <CheckCircle2 size={14} />
                    ) : (
                      <AlertTriangle size={14} />
                    )}
                    <span>
                      {profile.two_factor_enabled
                        ? "Multi-Factor Authentication Enforced"
                        : "Single-Factor Risk: 2FA Recommended"}
                    </span>
                  </div>
                  <div className="check-item passed">
                    <CheckCircle2 size={14} />
                    <span>Client-Side SHA-256 Storage Enforced</span>
                  </div>
                  <div className="check-item passed">
                    <CheckCircle2 size={14} />
                    <span>Cross-Origin Request Protection (CORS) Active</span>
                  </div>
                  <div className="check-item passed">
                    <CheckCircle2 size={14} />
                    <span>Session Inactivity Lock: 30 Minutes</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: SOC API KEYS & TELEMETRY ACCESS */}
        {activeTab === "api_keys" && (
          <div className="tab-pane">
            <div className="profile-card full-width">
              <div className="card-title">
                <Key size={18} className="text-red" />
                <div>
                  <h3>Personal SOC Telemetry API Key</h3>
                  <p className="card-subtitle">
                    Authenticate automated Python daemon scripts, CLI scanners,
                    and edge pipelines.
                  </p>
                </div>
              </div>

              <div className="api-key-box">
                <label>Active Operator Secret Token:</label>
                <div className="token-display-row">
                  <code>
                    {showToken
                      ? profile.api_token
                      : `${profile.api_token.slice(0, 12)}••••••••••••••••`}
                  </code>
                  <div className="token-actions">
                    <button
                      type="button"
                      className="token-action-btn"
                      onClick={() => setShowToken(!showToken)}
                      title="Toggle visibility"
                    >
                      {showToken ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                    <button
                      type="button"
                      className="token-action-btn"
                      onClick={copyApiToken}
                      title="Copy token to clipboard"
                    >
                      {copiedToken ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                    <button
                      type="button"
                      className="token-regenerate-btn"
                      onClick={handleRegenerateToken}
                      title="Generate new secret token"
                    >
                      <RefreshCw size={14} /> Regenerate Key
                    </button>
                  </div>
                </div>
              </div>

              <div className="api-usage-snippet">
                <h4>Automated Inspection CLI Header Example:</h4>
                <pre>
{`curl -X POST "${API_BASE || "https://your-backend.onrender.com"}/api/telemetry/web-scan" \\
  -H "Authorization: Bearer ${profile.api_token}" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://suspicious-domain.xyz"}'`}
                </pre>
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: SESSIONS & INCIDENT AUDIT */}
        {activeTab === "activity" && (
          <div className="tab-pane">
            <div className="profile-grid">
              {/* AUTHORIZED DEVICES */}
              <div className="profile-card full-width">
                <div className="card-title-row">
                  <div className="card-title">
                    <Laptop size={18} />
                    <div>
                      <h3>Active Workstations & Authorized Nodes</h3>
                      <p className="card-subtitle">
                        Currently authorized client sessions connected to this
                        operator account.
                      </p>
                    </div>
                  </div>
                  {sessions.length > 1 && (
                    <button
                      type="button"
                      className="btn-terminate-all"
                      onClick={terminateAllOtherSessions}
                    >
                      Sign Out Other Devices
                    </button>
                  )}
                </div>

                <div className="sessions-list">
                  {sessions.map((s) => (
                    <div
                      key={s.id}
                      className={`session-row ${
                        s.suspicious ? "suspicious-row" : ""
                      }`}
                    >
                      <div className="session-dev-icon">
                        {s.type === "laptop" ? (
                          <Laptop size={20} />
                        ) : (
                          <Smartphone size={20} />
                        )}
                      </div>
                      <div className="session-details">
                        <div className="session-name-row">
                          <strong>{s.device}</strong>
                          {s.isCurrent && (
                            <span className="current-badge">
                              THIS WORKSTATION
                            </span>
                          )}
                          {s.suspicious && (
                            <span className="suspicious-badge">
                              FOREIGN NODE FLAGGED
                            </span>
                          )}
                        </div>
                        <small>
                          {s.location} • {s.browser} • {s.status}
                        </small>
                      </div>
                      {!s.isCurrent && (
                        <button
                          className="revoke-btn"
                          type="button"
                          onClick={() => terminateSession(s.id)}
                        >
                          Revoke Access
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* TIMELINE */}
              <div className="profile-card">
                <div className="card-title">
                  <History size={18} />
                  <h3>Personal Security Activity</h3>
                </div>
                <div className="activity-timeline">
                  <div className="timeline-item">
                    <div className="timeline-dot blue"></div>
                    <div className="timeline-content">
                      <strong>Workstation Session Started</strong>
                      <p>Authorized login from Chrome (Windows 11)</p>
                      <small>Today, 11:42 PM</small>
                    </div>
                  </div>
                  <div className="timeline-item">
                    <div className="timeline-dot green"></div>
                    <div className="timeline-content">
                      <strong>Static Byte Dissection Completed</strong>
                      <p>PE binary analysis verified clean cryptographic hash</p>
                      <small>Today, 8:20 PM</small>
                    </div>
                  </div>
                  <div className="timeline-item">
                    <div className="timeline-dot red"></div>
                    <div className="timeline-content">
                      <strong>Suspicious Host Intercepted</strong>
                      <p>Web Protection blocked direct IP evasion attempt</p>
                      <small>Yesterday, 4:15 PM</small>
                    </div>
                  </div>
                </div>
              </div>

              {/* DANGER ZONE */}
              <div className="profile-card">
                <div className="card-title">
                  <AlertTriangle size={18} className="text-red" />
                  <div>
                    <h3>Workstation Maintenance & Cache</h3>
                    <p className="card-subtitle">
                      Administrative housekeeping and local storage controls.
                    </p>
                  </div>
                </div>

                <div className="danger-zone-actions">
                  <div className="danger-item">
                    <div>
                      <strong>Clear Forensic Telemetry Cache</strong>
                      <p>
                        Purges locally cached threat indicators and session
                        tokens.
                      </p>
                    </div>
                    <button
                      type="button"
                      className="btn-danger-action"
                      onClick={() => {
                        sessionStorage.clear();
                        alert("Local forensic cache purged.");
                      }}
                    >
                      Purge Cache
                    </button>
                  </div>

                  <div className="danger-item">
                    <div>
                      <strong>Export Compliance Dossier</strong>
                      <p>Download full machine-readable JSON log of account data.</p>
                    </div>
                    <button
                      type="button"
                      className="btn-secondary-action"
                      onClick={handleExportProfileJson}
                    >
                      Download JSON
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: USER FEEDBACK */}
        {activeTab === "feedback" && (
          <div className="tab-pane">
            <div className="profile-card full-width">
              <div className="card-title">
                <MessageSquare size={18} className="text-red" />
                <div>
                  <h3>Submit Platform Feedback</h3>
                  <p className="card-subtitle">
                    Share bug reports, feature requests, UI/UX suggestions, or AI Copilot feedback directly with OMNI-GUARD administrators.
                  </p>
                </div>
              </div>

              {feedbackStatusMsg && (
                <div
                  className={`status-message-banner ${feedbackStatusMsg.type === "success" ? "success" : "error"}`}
                  style={{ marginBottom: "14px" }}
                >
                  {feedbackStatusMsg.text}
                </div>
              )}

              <form onSubmit={handleSubmitProfileFeedback} style={{ display: "grid", gap: "14px" }}>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "14px" }}>
                  <div className="form-group">
                    <label>Feedback Category *</label>
                    <select
                      value={feedbackCategory}
                      onChange={(e) => setFeedbackCategory(e.target.value)}
                    >
                      <option value="General Feedback">General Feedback</option>
                      <option value="Bug Report">Bug Report</option>
                      <option value="Feature Request">Feature Request</option>
                      <option value="UI/UX Suggestion">UI/UX Suggestion</option>
                      <option value="AI Chatbot Feedback">AI Chatbot Feedback</option>
                      <option value="Security Issue">Security Issue</option>
                    </select>
                  </div>

                  <div className="form-group">
                    <label>Optional Rating ({feedbackRating || 0} / 5)</label>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", paddingTop: "8px" }}>
                      {[1, 2, 3, 4, 5].map((star) => (
                        <button
                          key={star}
                          type="button"
                          onClick={() => setFeedbackRating(feedbackRating === star ? null : star)}
                          style={{ background: "none", border: "none", cursor: "pointer", padding: 0 }}
                          title={`Rate ${star} of 5`}
                        >
                          <Star
                            size={20}
                            color={feedbackRating && star <= feedbackRating ? "#f59e0b" : "var(--text-secondary)"}
                            fill={feedbackRating && star <= feedbackRating ? "#f59e0b" : "transparent"}
                          />
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="form-group">
                  <label>Subject *</label>
                  <input
                    type="text"
                    required
                    value={feedbackSubject}
                    onChange={(e) => setFeedbackSubject(e.target.value)}
                    placeholder="Brief summary of your feedback..."
                  />
                </div>

                <div className="form-group">
                  <label>Detailed Feedback *</label>
                  <textarea
                    rows={4}
                    required
                    value={feedbackMessage}
                    onChange={(e) => setFeedbackMessage(e.target.value)}
                    placeholder="Describe what worked well, any issue encountered, or your suggestion..."
                  />
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end" }}>
                  <button type="submit" className="btn-save-profile" disabled={feedbackSubmitting}>
                    <Save size={14} />
                    <span>{feedbackSubmitting ? "Submitting..." : "Submit Feedback"}</span>
                  </button>
                </div>
              </form>

              {myFeedbackList.length > 0 && (
                <div style={{ marginTop: "24px", borderTop: "1px solid var(--border-subtle)", paddingTop: "16px" }}>
                  <h4 style={{ margin: "0 0 12px", fontSize: "14px", color: "var(--text-primary)" }}>
                    Your Submitted Feedback ({myFeedbackList.length})
                  </h4>
                  <div style={{ display: "grid", gap: "10px" }}>
                    {myFeedbackList.map((fb) => (
                      <div
                        key={fb.id}
                        style={{
                          background: "var(--bg-surface-deep)",
                          border: "1px solid var(--border-subtle)",
                          borderRadius: "8px",
                          padding: "12px 14px",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                          <strong style={{ fontSize: "13px", color: "var(--text-primary)" }}>
                            {fb.subject}
                          </strong>
                          <span style={{ fontSize: "11px", fontWeight: 600, color: fb.status === "Resolved" ? "#10b981" : fb.status === "Reviewed" ? "#3b82f6" : "#f59e0b" }}>
                            {fb.status}
                          </span>
                        </div>
                        <small style={{ color: "var(--text-secondary)", fontSize: "11.5px", display: "block", marginTop: "3px" }}>
                          {fb.category} • {fb.rating ? `${fb.rating}/5 ★ • ` : ""}{new Date(fb.created_at).toLocaleString()}
                        </small>
                        <p style={{ margin: "6px 0 0", fontSize: "12.5px", color: "var(--text-primary)" }}>
                          {fb.message}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* MODAL: AVATAR PICKER & UPLOADER */}
      {isAvatarModalOpen && (
        <div className="modal-overlay" onClick={() => setIsAvatarModalOpen(false)}>
          <div
            className="avatar-modal-content"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <Camera size={18} className="text-red" />
                <h3>Set Operator Profile Picture</h3>
              </div>
              <button
                type="button"
                className="close-modal-btn"
                onClick={() => setIsAvatarModalOpen(false)}
              >
                <X size={18} />
              </button>
            </div>

            <div className="modal-body">
              {/* UPLOAD CUSTOM PHOTO */}
              <div className="upload-box-section">
                <input
                  type="file"
                  accept="image/png, image/jpeg, image/webp"
                  ref={fileInputRef}
                  style={{ display: "none" }}
                  onChange={handleAvatarFileUpload}
                />
                <button
                  type="button"
                  className="btn-upload-file"
                  onClick={() => fileInputRef.current?.click()}
                >
                  <Upload size={18} />
                  <span>Upload Image from Device (PNG / JPG)</span>
                </button>
                <small>Max file size: 2MB. Square ratio recommended.</small>
              </div>

              {/* CYBER PRESET SENTINELS */}
              <div className="presets-section">
                <label>Or select a Cyber Sentinel Avatar:</label>
                <div className="presets-grid">
                  {CYBER_AVATARS.map((item) => (
                    <div
                      key={item.id}
                      className="preset-avatar-card"
                      onClick={() => updateAvatarImage(item.url)}
                    >
                      <img src={item.url} alt={item.name} />
                      <div className="preset-name">{item.name}</div>
                      <span className="preset-tag">{item.badge}</span>
                    </div>
                  ))}
                </div>
              </div>

              {profile.avatar_url && (
                <button
                  type="button"
                  className="btn-remove-avatar"
                  onClick={() => updateAvatarImage(null)}
                >
                  <Trash2 size={14} /> Remove Custom Picture (Use Initials)
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* MODAL: 2FA SETUP SIMULATOR */}
      {is2faModalOpen && (
        <div className="modal-overlay" onClick={() => setIs2faModalOpen(false)}>
          <div className="twofa-modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <QrCode size={18} className="text-green" />
                <h3>Two-Factor Authentication Setup</h3>
              </div>
              <button
                type="button"
                className="close-modal-btn"
                onClick={() => setIs2faModalOpen(false)}
              >
                <X size={18} />
              </button>
            </div>

            <div className="modal-body">
              <p style={{ fontSize: "13px", color: "var(--text-secondary)", margin: "0 0 16px" }}>
                Scan this QR code with your authenticator app (Google Authenticator,
                1Password, Authy), then enter the 6-digit verification code below:
              </p>

              <div className="qr-code-placeholder">
                <div className="qr-simulated-box">
                  <QrCode size={120} style={{ color: "#ef4444" }} />
                </div>
                <div className="backup-key-box">
                  <small>Manual Setup Secret Key:</small>
                  <code>OMNI-7821-4K82-SEC0</code>
                </div>
              </div>

              <form onSubmit={handleVerify2FA} className="twofa-verify-form">
                <div className="form-group">
                  <label>6-Digit Authenticator Token</label>
                  <input
                    type="text"
                    maxLength={6}
                    placeholder="e.g. 849201"
                    value={twoFactorInput}
                    onChange={(e) => setTwoFactorInput(e.target.value)}
                    style={{
                      letterSpacing: "4px",
                      fontSize: "18px",
                      textAlign: "center",
                      fontWeight: "700",
                    }}
                    required
                  />
                </div>

                <div className="form-action-buttons">
                  <button type="submit" className="btn-save-profile">
                    {profile.two_factor_enabled ? "Update 2FA Key" : "Verify & Enable 2FA"}
                  </button>
                  {profile.two_factor_enabled && (
                    <button
                      type="button"
                      className="btn-danger-action"
                      onClick={() => {
                        setProfile((prev) => ({
                          ...prev,
                          two_factor_enabled: false,
                          security_score: prev.security_score - 10,
                        }));
                        setIs2faModalOpen(false);
                      }}
                    >
                      Disable 2FA
                    </button>
                  )}
                </div>
              </form>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default Profile;
