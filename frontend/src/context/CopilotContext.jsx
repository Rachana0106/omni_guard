import { createContext, useContext, useState, useEffect, useRef } from "react";
import { API_BASE } from "../services/api";

const CopilotContext = createContext(null);


const DEFAULT_WELCOME = {
  id: "welcome-1",
  sender: "omni",
  text: "OMNI COPILOT online. I am synchronized with your active defense workspace. Ask me to analyze live scan findings, explain risk metrics, guide your inspection, or debug technical issues.",
  time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  mode: "System",
  intent: "GREETING",
};

export function CopilotProvider({ children }) {
  // Stored User (safe parse)
  const storedUser = (() => {
    try {
      return JSON.parse(localStorage.getItem("omniUser") || "{}") || {};
    } catch {
      return {};
    }
  })();

  // Load persisted history from localStorage or start fresh
  const [messages, setMessages] = useState(() => {
    try {
      const saved = localStorage.getItem("omniCopilotMessages");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch { /* ignore storage errors */ }
    return [DEFAULT_WELCOME];
  });

  const [input, setInput] = useState("");
  const [isThinking, setIsThinking] = useState(false);
  const [isOpen, setIsOpen] = useState(false);
  const inFlightRef = useRef(false);
  const lastSendRef = useRef({ text: "", ts: 0 });

  // Active Page Context registered by whatever page is currently mounted
  const [activePageContext, setActivePageContext] = useState({
    page: "Dashboard",
    route: "/dashboard",
    purpose: "SOC posture monitoring and threat overview",
    availableActions: ["Inspect vectors", "View recent incidents"],
    currentInput: null,
    currentResult: null,
    errors: [],
  });

  // AI Provider Status
  const [providerStatus, setProviderStatus] = useState({
    mode: "online",
    active_model: "openai/gpt-oss-20b",
    groq_online: true,
  });

  // Voice Interaction State (Speech Recognition & TTS)
  const [isVoiceEnabled, setIsVoiceEnabled] = useState(false);
  const [isListening, setIsListening] = useState(false);
  const speechRecognitionRef = useRef(null);

  // Sync messages to localStorage
  useEffect(() => {
    try {
      // Keep only last 25 messages in storage to stay lightweight
      localStorage.setItem("omniCopilotMessages", JSON.stringify(messages.slice(-25)));
    } catch { /* ignore storage errors */ }
  }, [messages]);

  // Query Backend Copilot Status on mount
  useEffect(() => {
    fetch(`${API_BASE}/api/copilot/status`)
      .then((res) => res.json())
      .then((data) => setProviderStatus(data))
      .catch(() => {
        setProviderStatus({ mode: "offline", active_model: "OMNI Local Brain", groq_online: false });
      });
  }, []);

  // Web Speech Synthesis (Text-to-Speech)
  const speakText = (text) => {
    if (!isVoiceEnabled || !window.speechSynthesis) return;
    try {
      window.speechSynthesis.cancel();
      const clean = text.replace(/[*#_`]/g, "").slice(0, 300);
      const utterance = new SpeechSynthesisUtterance(clean);
      utterance.rate = 1.05;
      utterance.pitch = 1.0;
      window.speechSynthesis.speak(utterance);
    } catch { /* ignore storage errors */ }
  };

  // Web Speech Recognition (Microphone input)
  useEffect(() => {
    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SpeechRecognition) {
      const rec = new SpeechRecognition();
      rec.continuous = false;
      rec.interimResults = false;
      rec.lang = "en-US";

      rec.onresult = (e) => {
        const transcript = e.results[0][0].transcript;
        setInput((prev) => (prev ? `${prev} ${transcript}` : transcript));
        setIsListening(false);
      };

      rec.onerror = () => setIsListening(false);
      rec.onend = () => setIsListening(false);
      speechRecognitionRef.current = rec;
    }
  }, []);

  const toggleVoiceListening = () => {
    if (!speechRecognitionRef.current) {
      alert("Speech recognition is not supported in this browser. Please type your query.");
      return;
    }
    if (isListening) {
      speechRecognitionRef.current.stop();
      setIsListening(false);
    } else {
      speechRecognitionRef.current.start();
      setIsListening(true);
    }
  };

  // Dispatch message to OMNI Copilot
  const sendMessage = async (textOverride = null) => {
    const query = (textOverride || input).trim();
    if (!query || isThinking || inFlightRef.current) return;

    // Prevent accidental rapid duplicate submissions of the same prompt
    const now = Date.now();
    if (lastSendRef.current.text === query && now - lastSendRef.current.ts < 1500) {
      return;
    }
    lastSendRef.current = { text: query, ts: now };
    inFlightRef.current = true;

    const priorHistory = messages.slice(-10).map((m) => ({
      sender: m.sender,
      text: m.text,
    }));

    const userMessage = {
      id: `msg-${now}-${Math.random().toString(36).slice(2, 6)}`,
      sender: "user",
      text: query,
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    setMessages((prev) => [...prev, userMessage]);
    if (!textOverride) setInput("");
    setIsThinking(true);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 22000);

    try {
      const token = localStorage.getItem("omniToken") || sessionStorage.getItem("omniAdminToken") || "";
      const headers = { "Content-Type": "application/json" };
      if (token) headers["Authorization"] = `Bearer ${token}`;

      const res = await fetch(`${API_BASE}/api/chat`, {
        method: "POST",
        headers,
        signal: controller.signal,
        body: JSON.stringify({
          message: query,
          history: priorHistory,
          page_context: activePageContext,
          user_info: {
            name: storedUser.name || "Operator",
            role: storedUser.role || "User",
            email: storedUser.email,
          },
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `AI service returned HTTP ${res.status}`);
      }

      const data = await res.json();
      if (!data?.reply) {
        throw new Error("Empty response received from AI service.");
      }

      const omniReply = {
        id: `reply-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        sender: "omni",
        text: data.reply,
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: data.mode || "OMNI-Brain",
        intent: data.intent || "GENERAL",
        providerError: data.provider_error || null,
        toolsUsed: data.tools_used,
        contextSnapshot: data.context_snapshot,
      };

      setMessages((prev) => [...prev, omniReply]);
      speakText(omniReply.text);
    } catch (err) {
      const reason = err?.name === "AbortError"
        ? "Request timed out after 22 seconds. Please try again."
        : (err?.message || "Unable to reach the OMNI Copilot backend.");
      const errorReply = {
        id: `err-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        sender: "omni",
        isError: true,
        text: `**AI Request Failed**: ${reason}`,
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: "Error",
      };
      setMessages((prev) => [...prev, errorReply]);
    } finally {
      clearTimeout(timer);
      inFlightRef.current = false;
      setIsThinking(false);
    }
  };

  const openCopilot = (initialPrompt = null) => {
    setIsOpen(true);
    if (initialPrompt) {
      sendMessage(initialPrompt);
    }
  };

  const closeCopilot = () => setIsOpen(false);

  const clearHistory = () => {
    setMessages([DEFAULT_WELCOME]);
    localStorage.removeItem("omniCopilotMessages");
    if (window.speechSynthesis) window.speechSynthesis.cancel();
  };

  const setPageContext = (newContext) => {
    setActivePageContext((prev) => ({
      ...prev,
      ...newContext,
    }));
  };

  return (
    <CopilotContext.Provider
      value={{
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
        setPageContext,
        providerStatus,
        isVoiceEnabled,
        setIsVoiceEnabled,
        isListening,
        toggleVoiceListening,
      }}
    >
      {children}
    </CopilotContext.Provider>
  );
}

// Hook to access Copilot
export function useCopilot() {
  const context = useContext(CopilotContext);
  if (!context) {
    throw new Error("useCopilot must be used within a CopilotProvider");
  }
  return context;
}

// Hook for pages to easily register their live state
export function usePageCopilotContext(pageData) {
  const { setPageContext } = useCopilot();

  useEffect(() => {
    if (pageData) {
      setPageContext(pageData);
    }
  }, [
    pageData?.page,
    pageData?.route,
    pageData?.currentInput,
    JSON.stringify(pageData?.currentResult || {}),
    JSON.stringify(pageData?.errors || []),
  ]);
}
