import { useState } from "react";
import { useNavigate } from "react-router";
import { API_BASE } from "../services/api";
import {
  ArrowLeft,
  Send,
  MessageSquare,
  Star,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
} from "lucide-react";

export default function Feedback() {
  const navigate = useNavigate();

  // Pre-fill user data if available from login
  const storedUser = JSON.parse(localStorage.getItem("omniUser") || "{}");
  const [name, setName] = useState(storedUser.name || "");
  const [email, setEmail] = useState(storedUser.email || "");

  const [category, setCategory] = useState("Feature Suggestion");
  const [rating, setRating] = useState(5);
  const [message, setMessage] = useState("");

  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState({ type: "", text: "" });

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!message.trim()) {
      setStatus({ type: "error", text: "Please enter your feedback message." });
      return;
    }

    setLoading(true);
    setStatus({ type: "", text: "" });

    try {
      const res = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim() || "Anonymous Operator",
          email: email.trim() || "No email provided",
          category,
          rating,
          message: message.trim(),
        }),
      });

      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to submit feedback.");

      setStatus({
        type: "success",
        text: "Feedback transmitted! Our engineering team has received your report.",
      });
      setMessage("");
    } catch (err) {
      setStatus({
        type: "error",
        text: err.message || "Could not reach the feedback server.",
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="profile-page">
      <div className="profile-container" style={{ maxWidth: "720px" }}>
        {/* Header navigation */}
        <div className="profile-header">
          <button className="back-btn" onClick={() => navigate("/dashboard")}>
            <ArrowLeft size={16} />
            <span>Return to Dashboard</span>
          </button>
          <div className="brand-badge">
            <ShieldCheck size={20} color="#ff4444" />
            <span
              style={{
                fontSize: "12px",
                color: "#ff4444",
                fontWeight: "700",
                letterSpacing: "1px",
              }}
            >
              OMNI-DISPATCH
            </span>
          </div>
        </div>

        {/* Main Card */}
        <div className="profile-card" style={{ padding: "32px" }}>
          <div className="card-title" style={{ marginBottom: "8px" }}>
            <MessageSquare size={22} color="#ff4444" />
            <h2 style={{ fontSize: "18px", margin: 0 }}>
              System Feedback & Incident Reports
            </h2>
          </div>
          <p
            style={{ color: "#8c919b", fontSize: "12px", marginBottom: "24px" }}
          >
            Direct transmission channel to OMNI-GUARD development. All
            submissions are dispatched directly to engineering via secure relay.
          </p>

          {status.text && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "10px",
                padding: "12px 16px",
                borderRadius: "8px",
                fontSize: "12px",
                marginBottom: "20px",
                background:
                  status.type === "success"
                    ? "rgba(57, 211, 83, 0.12)"
                    : "rgba(239, 68, 68, 0.12)",
                border: `1px solid ${status.type === "success" ? "rgba(57, 211, 83, 0.3)" : "rgba(239, 68, 68, 0.3)"}`,
                color: status.type === "success" ? "#39d353" : "#f87171",
              }}
            >
              {status.type === "success" ? (
                <CheckCircle2 size={16} />
              ) : (
                <AlertCircle size={16} />
              )}
              <span>{status.text}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "16px",
                marginBottom: "16px",
              }}
            >
              <div className="profile-field-group">
                <label>Operator Name</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Your Name"
                />
              </div>

              <div className="profile-field-group">
                <label>Operator Email</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="your.email@example.com"
                />
              </div>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "16px",
                marginBottom: "16px",
              }}
            >
              <div className="profile-field-group">
                <label>Category</label>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  style={{
                    width: "100%",
                    background: "var(--bg-main)",
                    border: "1px solid var(--border)",
                    color: "var(--text-primary)",
                    padding: "10px 12px",
                    borderRadius: "6px",
                    fontSize: "13px",
                    outline: "none",
                  }}
                >
                  <option value="Feature Suggestion">Feature Suggestion</option>
                  <option value="Threat Detection Issue">
                    Threat Detection / False Positive
                  </option>
                  <option value="Bug / Performance Anomaly">
                    Bug / Performance Anomaly
                  </option>
                  <option value="General UX Feedback">
                    General UX Feedback
                  </option>
                </select>
              </div>

              <div className="profile-field-group">
                <label>Experience Rating ({rating} / 5)</label>
                <div style={{ display: "flex", gap: "8px", paddingTop: "8px" }}>
                  {[1, 2, 3, 4, 5].map((star) => (
                    <button
                      key={star}
                      type="button"
                      onClick={() => setRating(star)}
                      style={{
                        background: "none",
                        border: "none",
                        cursor: "pointer",
                        padding: 0,
                      }}
                    >
                      <Star
                        size={22}
                        color={star <= rating ? "#ff4444" : "#444851"}
                        fill={star <= rating ? "#ff4444" : "transparent"}
                      />
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div
              className="profile-field-group"
              style={{ marginBottom: "24px" }}
            >
              <label>Detailed Message</label>
              <textarea
                rows={5}
                required
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Explain what happened, propose a defense capability, or leave system feedback..."
                style={{
                  width: "100%",
                  background: "var(--bg-main)",
                  border: "1px solid var(--border)",
                  color: "var(--text-primary)",
                  padding: "12px",
                  borderRadius: "6px",
                  fontSize: "13px",
                  outline: "none",
                  resize: "vertical",
                }}
              />
            </div>

            <button
              type="submit"
              className="main-auth-button"
              disabled={loading}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: "8px",
              }}
            >
              <Send size={15} />
              <span>
                {loading ? "TRANSMITTING TO DISPATCH..." : "DISPATCH FEEDBACK"}
              </span>
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
