import { useRef, useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import {
  Sparkles,
  Send,
  Mic,
  MicOff,
  Volume2,
  VolumeX,
  Trash2,
  X,
  Maximize2,
  Cpu,
  Terminal,
  Activity,
  AlertCircle,
} from "lucide-react";
import { useCopilot } from "../context/CopilotContext";
import "./OmniCopilotDrawer.css";

// Helper to format bot responses nicely with code blocks and bold text
function FormattedMessage({ text }) {
  if (!text) return null;

  // Split by code blocks ```
  const parts = text.split(/(```[\s\S]*?```)/g);

  return (
    <div className="formatted-msg">
      {parts.map((part, i) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const lines = part.slice(3, -3).trim().split("\n");
          const lang = lines[0]?.match(/^[a-zA-Z0-9_-]+$/) ? lines[0] : "";
          const code = lang ? lines.slice(1).join("\n") : lines.join("\n");

          return (
            <div
              key={i}
              style={{
                margin: "8px 0",
                borderRadius: "6px",
                overflow: "hidden",
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-surface-deep)",
              }}
            >
              {lang && (
                <div
                  style={{
                    padding: "3px 8px",
                    fontSize: "10px",
                    color: "var(--text-secondary)",
                    background: "var(--bg-surface)",
                    borderBottom: "1px solid var(--border-subtle)",
                    fontFamily: "monospace",
                  }}
                >
                  {lang}
                </div>
              )}
              <pre
                className="copilot-code-pre"
                style={{
                  margin: 0,
                  padding: "8px 10px",
                  fontSize: "11px",
                  fontFamily: "Consolas, Monaco, monospace",
                  color: "#38bdf8",
                  overflowX: "auto",
                  lineHeight: "1.4",
                }}
              >
                <code>{code}</code>
              </pre>
            </div>
          );
        }

        // Standard text: parse bold **text** and bullet lines
        const lines = part.split("\n");
        return (
          <div key={i}>
            {lines.map((line, lineIdx) => {
              if (!line.trim()) return <div key={lineIdx} style={{ height: "4px" }} />;

              const formattedLine = line.split(/(\*\*.*?\*\*)/g).map((seg, sIdx) => {
                if (seg.startsWith("**") && seg.endsWith("**")) {
                  return <strong key={sIdx} style={{ color: "var(--text-primary)", fontWeight: "700" }}>{seg.slice(2, -2)}</strong>;
                }
                return seg;
              });

              const isBullet = line.trim().startsWith("- ") || line.trim().startsWith("• ");
              return (
                <p
                  key={lineIdx}
                  style={{
                    margin: "2px 0",
                    paddingLeft: isBullet ? "12px" : "0",
                    position: "relative",
                  }}
                >
                  {formattedLine}
                </p>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}

export default function OmniCopilotDrawer() {
  const navigate = useNavigate();
  const location = useLocation();
  const checkAuthState = () =>
    localStorage.getItem("omniLoggedIn") === "true" &&
    Boolean(localStorage.getItem("omniToken"));
  const [isLoggedIn, setIsLoggedIn] = useState(checkAuthState);

  useEffect(() => {
    const syncAuth = () => setIsLoggedIn(checkAuthState());
    window.addEventListener("omni-auth-changed", syncAuth);
    window.addEventListener("storage", syncAuth);
    return () => {
      window.removeEventListener("omni-auth-changed", syncAuth);
      window.removeEventListener("storage", syncAuth);
    };
  }, []);
  const {
    messages,
    input,
    setInput,
    isThinking,
    isOpen,
    openCopilot,
    closeCopilot,
    sendMessage,
    clearHistory,
    activePageContext,
    providerStatus,
    isVoiceEnabled,
    setIsVoiceEnabled,
    isListening,
    toggleVoiceListening,
  } = useCopilot();

  const messagesEndRef = useRef(null);

  useEffect(() => {
    if (isOpen) {
      messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, isThinking, isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e) => {
      if (e.key === "Escape") closeCopilot();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, closeCopilot]);

  // Determine dynamic prompt suggestions based on page & live scan results
  const getContextualPrompts = () => {
    const page = activePageContext?.page || "Dashboard";
    const result = activePageContext?.currentResult;

    if (page === "Web Protection") {
      if (result) {
        return [
          "Explain this safety score and threat tags",
          "What is the homoglyph or phishing indicator?",
          "Provide defensive mitigation steps",
          "Debug this URL security scan",
        ];
      }
      return [
        "How does OMNI detect malicious homoglyphs?",
        "What threat feeds are checked?",
        "Scan paypaI-security.com for threats",
      ];
    }

    if (page === "File Protection") {
      if (result) {
        return [
          "Explain this file entropy & heuristic score",
          "Is this file safe to execute?",
          "Explain detected YARA and IOC signatures",
        ];
      }
      return [
        "What file formats can OMNI dissect?",
        "Explain high entropy in executables",
        "How does sandbox quarantine work?",
      ];
    }

    if (page === "Voice Protection") {
      if (result) {
        return [
          "Explain this audio deepfake probability",
          "Analyze caller risk indicators",
          "What spectral features were anomalies?",
        ];
      }
      return [
        "How does OMNI detect synthetic voice clones?",
        "Lookup spoofing reputation for +1-800-555-0199",
      ];
    }

    if (page === "Endpoint Monitor") {
      return [
        "Explain high CPU processes on this host",
        "Run telemetry health diagnostics",
        "Are any processes showing rootkit behavior?",
      ];
    }

    if (page === "Threat Center") {
      return [
        "Summarize top CVE vulnerabilities",
        "Which threats require immediate patching?",
        "Explain zero-day remediation strategy",
      ];
    }

    if (page === "Admin Panel") {
      return [
        "Check system health and database integrity",
        "Explain admin privileges and roles",
        "Show active telemetry pipelines",
      ];
    }

    // Default dashboard / general prompts
    return [
      "Summarize current security posture",
      "Explain OMNI-GUARD architecture",
      "Audit active defenses and endpoints",
      "Debug technical issue or error",
    ];
  };

  const chips = getContextualPrompts();

  // Show the floating AI Copilot widget on all authenticated pages except public routes and full-page /copilot
  const HIDDEN_COPILOT_ROUTES = new Set(["/", "/forgot-password", "/auth-success", "/copilot"]);
  if (!isLoggedIn || HIDDEN_COPILOT_ROUTES.has(location.pathname)) {
    return null;
  }

  // If closed: show the sleek launcher pill
  if (!isOpen) {
    return (
      <button
        type="button"
        className="omni-copilot-launcher"
        onClick={() => openCopilot()}
        aria-label="Open OMNI COPILOT"
        aria-expanded={false}
        title="Open OMNI COPILOT (Synced with your workspace)"
      >
        <div className="launcher-icon-wrap">
          <Sparkles size={17} color="#fff" />
          <span
            className={`status-pulse-dot ${
              providerStatus.mode === "online" ? "online" : "offline"
            }`}
          />
        </div>
        <span>OMNI COPILOT</span>
        {activePageContext?.page && (
          <span className="page-badge">{activePageContext.page}</span>
        )}
      </button>
    );
  }

  const activeResultSummary = activePageContext?.currentResult
    ? activePageContext.currentResult.url ||
      activePageContext.currentResult.filename ||
      activePageContext.currentResult.caller_number ||
      activePageContext.currentResult.name ||
      "Scan Inspected"
    : null;

  return (
    <div className="omni-copilot-container" role="dialog" aria-label="OMNI Copilot">
      {/* Header */}
      <div className="copilot-header">
        <div className="copilot-brand">
          <div className="copilot-avatar-wrap">
            <img
              src="/avatar_clean.png"
              alt="Sentinel"
              className="copilot-avatar-img"
              onError={(e) => {
                e.target.style.display = "none";
              }}
            />
            <Sparkles size={16} color="#ff4444" style={{ position: "absolute" }} />
          </div>
          <div className="copilot-title-group">
            <h4>
              OMNI <span className="title-glow">COPILOT</span>
            </h4>
            <div className="copilot-subtitle">
              <span>{activePageContext?.page || "Workspace"}</span>
              <span>•</span>
              <span
                className={`provider-chip ${
                  providerStatus.mode === "online" ? "online" : "offline"
                }`}
              >
                {providerStatus.mode === "online"
                  ? "Groq Online"
                  : providerStatus.mode === "local"
                  ? "Ollama Local"
                  : "OMNI Offline Brain"}
              </span>
            </div>
          </div>
        </div>

        {/* Header Controls */}
        <div className="copilot-actions">
          <button
            type="button"
            className={`copilot-icon-btn ${isVoiceEnabled ? "active" : ""}`}
            onClick={() => setIsVoiceEnabled(!isVoiceEnabled)}
            title={isVoiceEnabled ? "Mute Voice Output (TTS)" : "Enable Voice Output (TTS)"}
          >
            {isVoiceEnabled ? <Volume2 size={16} /> : <VolumeX size={16} />}
          </button>

          <button
            type="button"
            className="copilot-icon-btn"
            onClick={() => {
              closeCopilot();
              navigate("/copilot");
            }}
            title="Expand to Full Copilot Page"
          >
            <Maximize2 size={15} />
          </button>

          <button
            type="button"
            className="copilot-icon-btn"
            onClick={clearHistory}
            title="Clear Chat History"
          >
            <Trash2 size={15} />
          </button>

          <button
            type="button"
            className="copilot-icon-btn"
            onClick={closeCopilot}
            title="Close Copilot Drawer"
          >
            <X size={17} />
          </button>
        </div>
      </div>

      {/* Context Awareness Banner */}
      <div className="copilot-context-banner">
        <div className="context-label">
          {activeResultSummary ? (
            <>
              <AlertCircle size={13} color="#ff4444" />
              <span>Target:</span>
              <strong style={{ color: "var(--text-primary)" }}>{activeResultSummary}</strong>
            </>
          ) : (
            <>
              <Activity size={13} color="#4ade80" />
              <span>Monitoring:</span>
              <strong style={{ color: "var(--text-primary)" }}>{activePageContext?.page || "General SOC"}</strong>
            </>
          )}
        </div>
        {activeResultSummary && (
          <button
            type="button"
            className="context-action-btn"
            onClick={() =>
              sendMessage("Break down the exact risk score, anomalies, and findings for this target.")
            }
          >
            Deep Dissect
          </button>
        )}
      </div>

      {/* Message Feed */}
      <div className="copilot-messages-list">
        {messages.map((m) => (
          <div key={m.id} className={`copilot-msg-row ${m.sender}`}>
            {m.sender === "omni" && (
              <div className="msg-avatar">
                <img
                  src="/avatar_clean.png"
                  alt="OMNI"
                  onError={(e) => {
                    e.target.style.display = "none";
                  }}
                />
                <Cpu size={14} color="#ff4444" />
              </div>
            )}

            <div className="msg-bubble">
              <div className="msg-meta-header">
                <span className="msg-sender-name">
                  {m.sender === "user" ? "Operator" : "OMNI Sentinel"}
                </span>
                {m.mode && <span className="msg-mode-tag">{m.mode}</span>}
              </div>

              <FormattedMessage text={m.text} />

              {/* Tool Execution Badge if Copilot executed a diagnostic tool */}
              {m.toolsUsed && m.toolsUsed.length > 0 && (
                <div className="tool-execution-badge">
                  <Terminal size={12} />
                  <span>Tools executed: {m.toolsUsed.join(", ")}</span>
                </div>
              )}

              <div className="msg-timestamp">{m.time}</div>
            </div>
          </div>
        ))}

        {isThinking && (
          <div className="copilot-thinking-box">
            <div className="thinking-pulse-ring" />
            <span>OMNI Copilot is evaluating threat vectors...</span>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Dynamic Contextual Action Prompt Chips */}
      <div className="copilot-chips-tray">
        {chips.map((chip, idx) => (
          <button
            key={idx}
            type="button"
            className="copilot-chip-btn"
            onClick={() => sendMessage(chip)}
            disabled={isThinking}
          >
            <Sparkles size={11} color="#ff4444" />
            <span>{chip}</span>
          </button>
        ))}
      </div>

      {/* Input Box */}
      <form
        className="copilot-input-form"
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage();
        }}
      >
        <input
          type="text"
          className="copilot-input-field"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={
            isListening ? "Listening... Speak your query" : "Ask OMNI or command defenses..."
          }
          disabled={isThinking}
        />

        <button
          type="button"
          className={`copilot-mic-btn ${isListening ? "listening" : ""}`}
          onClick={toggleVoiceListening}
          title={isListening ? "Listening... click to stop" : "Hold/Click to speak"}
        >
          {isListening ? <MicOff size={16} /> : <Mic size={16} />}
        </button>

        <button
          type="submit"
          className="copilot-send-btn"
          disabled={!input.trim() || isThinking}
          title="Send message (Enter)"
        >
          <Send size={15} />
        </button>
      </form>

      <div className="copilot-footer-hint">
        <span>Grounded in OMNI telemetry • Voice input enabled • Enter to send</span>
      </div>
    </div>
  );
}
