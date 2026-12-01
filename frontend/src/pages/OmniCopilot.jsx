import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import {
  Sparkles,
  Send,
  Mic,
  MicOff,
  Volume2,
  VolumeX,
  Trash2,
  ArrowLeft,
  Cpu,
  Terminal,
  Code2,
  Zap,
  Globe2,
  FileSearch,
  Mic2,
  Monitor,
  Copy,
  Check,
} from "lucide-react";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";
import { useTheme } from "../context/ThemeContext";

// Markdown / Code Block Renderer
function MessageContent({ text }) {
  const [copiedIdx, setCopiedIdx] = useState(null);

  if (!text) return null;

  const handleCopy = (codeText, idx) => {
    navigator.clipboard.writeText(codeText);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 2000);
  };

  const parts = text.split(/(```[\s\S]*?```)/g);

  return (
    <div style={{ lineHeight: "1.6", fontSize: "13.5px" }}>
      {parts.map((part, i) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const lines = part.slice(3, -3).trim().split("\n");
          const lang = lines[0]?.match(/^[a-zA-Z0-9_-]+$/) ? lines[0] : "";
          const code = lang ? lines.slice(1).join("\n") : lines.join("\n");

          return (
            <div
              key={i}
              style={{
                margin: "12px 0",
                borderRadius: "8px",
                overflow: "hidden",
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-surface-deep)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "5px 12px",
                  fontSize: "11px",
                  color: "var(--text-secondary)",
                  background: "var(--bg-surface)",
                  borderBottom: "1px solid var(--border-subtle)",
                  fontFamily: "monospace",
                }}
              >
                <span>{lang || "code"}</span>
                <button
                  type="button"
                  onClick={() => handleCopy(code, i)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "4px",
                    background: "transparent",
                    border: "none",
                    color: copiedIdx === i ? "#39d353" : "#9ca3af",
                    cursor: "pointer",
                    fontSize: "11px",
                  }}
                >
                  {copiedIdx === i ? <Check size={12} /> : <Copy size={12} />}
                  {copiedIdx === i ? "Copied" : "Copy"}
                </button>
              </div>
              <pre
                style={{
                  margin: 0,
                  padding: "12px 14px",
                  fontSize: "12px",
                  fontFamily: "Consolas, Monaco, monospace",
                  color: "#38bdf8",
                  overflowX: "auto",
                  lineHeight: "1.5",
                }}
              >
                <code>{code}</code>
              </pre>
            </div>
          );
        }

        const lines = part.split("\n");
        return (
          <div key={i}>
            {lines.map((line, lineIdx) => {
              if (!line.trim()) return <div key={lineIdx} style={{ height: "6px" }} />;

              const formattedLine = line.split(/(\*\*.*?\*\*)/g).map((seg, sIdx) => {
                if (seg.startsWith("**") && seg.endsWith("**")) {
                  return (
                    <strong key={sIdx} style={{ color: "var(--text-primary)", fontWeight: "700" }}>
                      {seg.slice(2, -2)}
                    </strong>
                  );
                }
                return seg;
              });

              const isBullet = line.trim().startsWith("- ") || line.trim().startsWith("• ");
              return (
                <p
                  key={lineIdx}
                  style={{
                    margin: "4px 0",
                    paddingLeft: isBullet ? "14px" : "0",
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

export default function OmniCopilot() {
  const navigate = useNavigate();
  const {
    messages,
    input,
    setInput,
    isThinking,
    sendMessage,
    clearHistory,
    providerStatus,
    isVoiceEnabled,
    setIsVoiceEnabled,
    isListening,
    toggleVoiceListening,
  } = useCopilot();

  const messagesEndRef = useRef(null);
  const { isLight } = useTheme();

  // Register page context for the central intelligence engine
  usePageCopilotContext({
    page: "OMNI Copilot Console",
    route: "/copilot",
    purpose: "Full SOC AI Analyst and Automated Security Diagnostic Console",
    availableActions: [
      "Diagnose security telemetry",
      "Explain scan reports",
      "Run automated security tools",
      "Debug technical codebase issues",
    ],
  });

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isThinking]);

  const quickPrompts = [
    { label: "Audit Architecture", query: "Explain the complete OMNI-GUARD multi-layered defense architecture." },
    { label: "Homoglyph Scan", query: "How does the URL scanner detect IDN homoglyphs and typosquatting?" },
    { label: "File Entropy Check", query: "Explain Shannon entropy in PE/ELF binaries and how it detects packers." },
    { label: "Voice Deepfake Tech", query: "How does OMNI analyze spectral features and MFCCs to detect voice clones?" },
    { label: "Run Telemetry Tool", query: "Check current system telemetry and psutil endpoint metrics." },
    { label: "Code Debugger", query: "I encountered a 400 Bad Request error on /api/scan/url. Walk me through the diagnosis and fix." },
  ];

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100vh",
        backgroundColor: "var(--bg-surface-deep)",
        color: "#f5f5f5",
        fontFamily: "Inter, Arial, sans-serif",
        overflow: "hidden",
      }}
    >
      {/* Top Header */}
      <header
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "12px 24px",
          backgroundColor: "var(--bg-surface-subtle)",
          borderBottom: "1px solid rgba(214, 45, 45, 0.25)",
          boxShadow: "0 4px 20px rgba(0,0,0,0.5)",
          zIndex: 10,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
          <button
            type="button"
            onClick={() => navigate("/dashboard")}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              padding: "7px 14px",
              backgroundColor: "rgba(255,255,255,0.06)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "8px",
              color: "#dcdcdc",
              cursor: "pointer",
              fontSize: "12px",
              fontWeight: "600",
              transition: "0.2s",
            }}
          >
            <ArrowLeft size={16} />
            <span>Dashboard</span>
          </button>

          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div
              style={{
                width: "36px",
                height: "36px",
                borderRadius: "50%",
                border: "2px solid #d62d2d",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                backgroundColor: "var(--bg-surface)",
                boxShadow: "0 0 12px rgba(214,45,45,0.4)",
              }}
            >
              <Sparkles size={18} color="#ff4444" />
            </div>
            <div>
              <h1
                style={{
                  margin: 0,
                  fontSize: "17px",
                  fontWeight: "700",
                  letterSpacing: "0.8px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <span>OMNI</span>
                <span style={{ color: "#ff4444" }}>COPILOT</span>
                <span
                  style={{
                    fontSize: "10px",
                    fontWeight: "600",
                    color: "var(--text-secondary)",
                    padding: "2px 8px",
                    background: "var(--bg-surface-deep)",
                    borderRadius: "12px",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  SOC Intelligence
                </span>
              </h1>
              <p style={{ margin: 0, fontSize: "11px", color: "var(--text-secondary)" }}>
                Unified Multi-Layered Threat Defense & Diagnostic Engine
              </p>
            </div>
          </div>
        </div>

        {/* Status Indicators & Top Controls */}
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              padding: "6px 14px",
              borderRadius: "20px",
              backgroundColor:
                providerStatus.mode === "online"
                  ? "rgba(57, 211, 83, 0.1)"
                  : "rgba(245, 165, 36, 0.1)",
              border: `1px solid ${
                providerStatus.mode === "online"
                  ? "rgba(57, 211, 83, 0.3)"
                  : "rgba(245, 165, 36, 0.3)"
              }`,
              fontSize: "12px",
              fontWeight: "600",
              color: providerStatus.mode === "online" ? "#39d353" : "#f5a524",
            }}
          >
            <span
              style={{
                width: "8px",
                height: "8px",
                borderRadius: "50%",
                backgroundColor: providerStatus.mode === "online" ? "#39d353" : "#f5a524",
                boxShadow: `0 0 8px ${
                  providerStatus.mode === "online" ? "#39d353" : "#f5a524"
                }`,
              }}
            />
            <span>
              {providerStatus.mode === "online"
                ? `Groq Online (${providerStatus.active_model})`
                : providerStatus.mode === "local"
                ? `Ollama Local (${providerStatus.active_model})`
                : "OMNI Offline Grounded Engine"}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setIsVoiceEnabled(!isVoiceEnabled)}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              padding: "7px 12px",
              borderRadius: "8px",
              backgroundColor: isVoiceEnabled
                ? "rgba(214, 45, 45, 0.2)"
                : "rgba(255, 255, 255, 0.05)",
              border: isVoiceEnabled
                ? "1px solid rgba(214, 45, 45, 0.4)"
                : "1px solid rgba(255, 255, 255, 0.1)",
              color: isVoiceEnabled ? "#ff6666" : "#a7abb3",
              fontSize: "12px",
              cursor: "pointer",
            }}
            title="Toggle Text-to-Speech playback"
          >
            {isVoiceEnabled ? <Volume2 size={16} /> : <VolumeX size={16} />}
            <span>{isVoiceEnabled ? "TTS On" : "TTS Off"}</span>
          </button>

          <button
            type="button"
            onClick={clearHistory}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              padding: "7px 12px",
              borderRadius: "8px",
              backgroundColor: "rgba(255, 255, 255, 0.05)",
              border: "1px solid rgba(255, 255, 255, 0.1)",
              color: "#a7abb3",
              fontSize: "12px",
              cursor: "pointer",
            }}
            title="Clear conversation history"
          >
            <Trash2 size={15} />
            <span>Clear</span>
          </button>
        </div>
      </header>

      {/* Main Workspace Layout: Side Telemetry Panel + Central Chat */}
      <div style={{ display: "flex", flex: 1, overflow: "hidden" }}>
        {/* Left Side: System Telemetry & Capabilities */}
        <aside
          style={{
            width: "320px",
            backgroundColor: "var(--bg-surface-subtle)",
            borderRight: "1px solid var(--border-subtle)",
            padding: "20px",
            display: "flex",
            flexDirection: "column",
            gap: "20px",
            overflowY: "auto",
          }}
        >
          <div>
            <h3
              style={{
                fontSize: "12px",
                textTransform: "uppercase",
                letterSpacing: "1.2px",
                color: "#ff6666",
                margin: "0 0 12px 0",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Zap size={14} />
              Grounded Capabilities
            </h3>

            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "8px 12px",
                  borderRadius: "8px",
                  backgroundColor: "rgba(23, 25, 33, 0.8)",
                  border: "1px solid rgba(255, 255, 255, 0.06)",
                  fontSize: "12px",
                }}
              >
                <Globe2 size={16} color="#38bdf8" />
                <div>
                  <div style={{ fontWeight: "600", color: "#f3f4f6" }}>Web & Homoglyphs</div>
                  <div style={{ fontSize: "10.5px", color: "#9ca3af" }}>Phishing, Shannon Entropy, TLD</div>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "8px 12px",
                  borderRadius: "8px",
                  backgroundColor: "rgba(23, 25, 33, 0.8)",
                  border: "1px solid rgba(255, 255, 255, 0.06)",
                  fontSize: "12px",
                }}
              >
                <FileSearch size={16} color="#a855f7" />
                <div>
                  <div style={{ fontWeight: "600", color: "#f3f4f6" }}>Binary Dissection</div>
                  <div style={{ fontSize: "10.5px", color: "#9ca3af" }}>PE/ELF Heuristics, Quarantine</div>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "8px 12px",
                  borderRadius: "8px",
                  backgroundColor: "rgba(23, 25, 33, 0.8)",
                  border: "1px solid rgba(255, 255, 255, 0.06)",
                  fontSize: "12px",
                }}
              >
                <Mic2 size={16} color="#f43f5e" />
                <div>
                  <div style={{ fontWeight: "600", color: "#f3f4f6" }}>Voice & Caller Defense</div>
                  <div style={{ fontSize: "10.5px", color: "#9ca3af" }}>Deepfake AI audio, Spoof lookup</div>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "8px 12px",
                  borderRadius: "8px",
                  backgroundColor: "rgba(23, 25, 33, 0.8)",
                  border: "1px solid rgba(255, 255, 255, 0.06)",
                  fontSize: "12px",
                }}
              >
                <Monitor size={16} color="#34d399" />
                <div>
                  <div style={{ fontWeight: "600", color: "#f3f4f6" }}>Host Telemetry</div>
                  <div style={{ fontSize: "10.5px", color: "#9ca3af" }}>CPU, RAM, PID anomaly scans</div>
                </div>
              </div>
            </div>
          </div>

          {/* Safe Tool Registry */}
          <div>
            <h3
              style={{
                fontSize: "12px",
                textTransform: "uppercase",
                letterSpacing: "1.2px",
                color: "#ff6666",
                margin: "0 0 12px 0",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Terminal size={14} />
              Automated Tools
            </h3>

            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {[
                { name: "tool_scan_url", desc: "Live domain heuristic audit" },
                { name: "tool_endpoint_telemetry", desc: "psutil hardware and rootkit check" },
                { name: "tool_lookup_caller", desc: "Telecom spoof & reputation query" },
                { name: "tool_project_architecture", desc: "OMNI stack introspection" },
              ].map((tool, idx) => (
                <div
                  key={idx}
                  style={{
                    padding: "7px 10px",
                    borderRadius: "6px",
                    backgroundColor: "rgba(6, 182, 212, 0.05)",
                    border: "1px solid rgba(6, 182, 212, 0.2)",
                    fontSize: "11px",
                  }}
                >
                  <div style={{ fontFamily: "monospace", color: "#22d3ee", fontWeight: "600" }}>
                    {tool.name}
                  </div>
                  <div style={{ color: "#9ca3af", fontSize: "10px" }}>{tool.desc}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Quick Shortcuts */}
          <div>
            <h3
              style={{
                fontSize: "12px",
                textTransform: "uppercase",
                letterSpacing: "1.2px",
                color: "#ff6666",
                margin: "0 0 10px 0",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Code2 size={14} />
              Quick Security Audit
            </h3>
            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {quickPrompts.slice(0, 4).map((p, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => sendMessage(p.query)}
                  style={{
                    textAlign: "left",
                    padding: "8px 10px",
                    borderRadius: "6px",
                    backgroundColor: "rgba(255, 255, 255, 0.04)",
                    border: "1px solid var(--border-subtle)",
                    color: "#d1d5db",
                    fontSize: "11.5px",
                    cursor: "pointer",
                    transition: "0.2s",
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
        </aside>

        {/* Right Side: Conversation Feed & Controls */}
        <main
          style={{
            flex: 1,
            display: "flex",
            flexDirection: "column",
            backgroundColor: "var(--bg-surface-deep)",
          }}
        >
          {/* Conversation List */}
          <div
            style={{
              flex: 1,
              padding: "24px 32px",
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: "18px",
            }}
          >
            {messages.map((m) => (
              <div
                key={m.id}
                style={{
                  display: "flex",
                  gap: "12px",
                  alignSelf: m.sender === "user" ? "flex-end" : "flex-start",
                  maxWidth: "80%",
                }}
              >
                {m.sender === "omni" && (
                  <div
                    style={{
                      width: "32px",
                      height: "32px",
                      borderRadius: "50%",
                      border: "1.5px solid #d62d2d",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      backgroundColor: "var(--bg-surface)",
                      flexShrink: 0,
                    }}
                  >
                    <Cpu size={16} color="#ff4444" />
                  </div>
                )}

                <div
                  className={`copilot-page-bubble ${m.sender === "user" ? "user-bubble" : "ai-bubble"}`}
                  style={{
                    backgroundColor:
                      m.sender === "user"
                        ? (isLight ? "#EFF6FF" : "#310d12")
                        : (isLight ? "#FFFFFF" : "rgba(23, 25, 33, 0.95)"),
                    border:
                      m.sender === "user"
                        ? (isLight ? "1px solid #BFDBFE" : "1px solid rgba(214, 45, 45, 0.5)")
                        : "1px solid var(--border-subtle)",
                    borderRadius: "12px",
                    padding: "14px 18px",
                    boxShadow: isLight ? "0 2px 10px rgba(15, 23, 42, 0.05)" : "0 4px 16px rgba(0,0,0,0.3)",
                    color: "var(--text-primary)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      marginBottom: "6px",
                      fontSize: "11px",
                      color: "#9ca3af",
                      gap: "12px",
                    }}
                  >
                    <span style={{ fontWeight: "700", color: "#ff6666" }}>
                      {m.sender === "user" ? "Operator" : "OMNI Sentinel Intelligence"}
                    </span>
                    {m.mode && (
                      <span
                        style={{
                          backgroundColor: "rgba(214, 45, 45, 0.15)",
                          border: "1px solid rgba(214, 45, 45, 0.3)",
                          color: "#ff9999",
                          padding: "1px 6px",
                          borderRadius: "4px",
                          fontSize: "10px",
                        }}
                      >
                        {m.mode}
                      </span>
                    )}
                  </div>

                  <MessageContent text={m.text} />

                  {m.toolsUsed && m.toolsUsed.length > 0 && (
                    <div
                      style={{
                        marginTop: "8px",
                        padding: "4px 8px",
                        borderRadius: "6px",
                        backgroundColor: "rgba(6, 182, 212, 0.1)",
                        border: "1px solid rgba(6, 182, 212, 0.3)",
                        color: "#22d3ee",
                        fontSize: "11px",
                        fontFamily: "monospace",
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                      }}
                    >
                      <Terminal size={12} />
                      <span>Diagnostics executed: {m.toolsUsed.join(", ")}</span>
                    </div>
                  )}

                  <div
                    style={{
                      fontSize: "10px",
                      color: "#6b7280",
                      textAlign: "right",
                      marginTop: "6px",
                    }}
                  >
                    {m.time}
                  </div>
                </div>
              </div>
            ))}

            {isThinking && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "12px 18px",
                  borderRadius: "10px",
                  backgroundColor: "rgba(214, 45, 45, 0.08)",
                  border: "1px solid rgba(214, 45, 45, 0.25)",
                  color: "#ff6666",
                  fontSize: "13px",
                  alignSelf: "flex-start",
                }}
              >
                <div
                  style={{
                    width: "10px",
                    height: "10px",
                    borderRadius: "50%",
                    backgroundColor: "#ff4444",
                    boxShadow: "0 0 10px #ff4444",
                  }}
                />
                <span>OMNI Copilot is correlating indicators and executing diagnostics...</span>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>

          {/* Quick Action Prompt Chips */}
          <div
            style={{
              display: "flex",
              gap: "8px",
              padding: "10px 32px",
              backgroundColor: "var(--bg-surface-subtle)",
              borderTop: "1px solid rgba(255, 255, 255, 0.06)",
              overflowX: "auto",
            }}
          >
            {quickPrompts.map((p, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => sendMessage(p.query)}
                disabled={isThinking}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  backgroundColor: "rgba(23, 25, 33, 0.9)",
                  border: "1px solid rgba(214, 45, 45, 0.3)",
                  color: "var(--text-primary)",
                  fontSize: "12px",
                  padding: "6px 14px",
                  borderRadius: "20px",
                  cursor: "pointer",
                  whiteSpace: "nowrap",
                }}
              >
                <Sparkles size={12} color="#ff4444" />
                <span>{p.label}</span>
              </button>
            ))}
          </div>

          {/* Prompt Input Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
              padding: "16px 32px",
              backgroundColor: "var(--bg-surface-subtle)",
              borderTop: "1px solid rgba(214, 45, 45, 0.25)",
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                isListening
                  ? "Listening to voice input... speak clearly into microphone"
                  : "Ask OMNI Copilot anything, command threat audits, or debug code issues..."
              }
              disabled={isThinking}
              style={{
                flex: 1,
                backgroundColor: "var(--bg-surface-deep)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "10px",
                padding: "12px 16px",
                color: "var(--text-primary)",
                fontSize: "13.5px",
                outline: "none",
              }}
            />

            <button
              type="button"
              onClick={toggleVoiceListening}
              style={{
                width: "44px",
                height: "44px",
                borderRadius: "10px",
                backgroundColor: isListening
                  ? "rgba(214, 45, 45, 0.3)"
                  : "var(--bg-surface-deep)",
                border: isListening
                  ? "1px solid #ff4444"
                  : "1px solid var(--border-subtle)",
                color: isListening ? "#ff4444" : "var(--text-secondary)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                cursor: "pointer",
              }}
              title={isListening ? "Listening... click to stop" : "Voice input (Microphone)"}
            >
              {isListening ? <MicOff size={18} /> : <Mic size={18} />}
            </button>

            <button
              type="submit"
              disabled={!input.trim() || isThinking}
              style={{
                height: "44px",
                padding: "0 20px",
                borderRadius: "10px",
                backgroundColor: "#d62d2d",
                border: "none",
                color: "#fff",
                fontWeight: "700",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "8px",
                cursor: !input.trim() || isThinking ? "not-allowed" : "pointer",
                opacity: !input.trim() || isThinking ? 0.5 : 1,
              }}
            >
              <span>Transmit</span>
              <Send size={15} />
            </button>
          </form>
        </main>
      </div>
    </div>
  );
}
