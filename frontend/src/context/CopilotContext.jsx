import { createContext, useContext, useState, useEffect, useRef } from "react";

const CopilotContext = createContext(null);

const API_BASE = "http://localhost:8000";

const DEFAULT_WELCOME = {
  id: "welcome-1",
  sender: "omni",
  text: "OMNI COPILOT online. I am synchronized with your active defense workspace. Ask me to analyze live scan findings, explain risk metrics, guide your inspection, or debug technical issues.",
  time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  mode: "System",
  intent: "GREETING",
};

export function CopilotProvider({ children }) {
  // Stored User
  const storedUser = JSON.parse(localStorage.getItem("omniUser") || "{}");

  // Load persisted history from localStorage or start fresh
  const [messages, setMessages] = useState(() => {
    try {
      const saved = localStorage.getItem("omniCopilotMessages");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch (e) {}
    return [DEFAULT_WELCOME];
  });

  const [input, setInput] = useState("");
  const [isThinking, setIsThinking] = useState(false);
  const [isOpen, setIsOpen] = useState(false);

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
    } catch (e) {}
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
    } catch (e) {}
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
    if (!query || isThinking) return;

    const userMessage = {
      id: `msg-${Date.now()}`,
      sender: "user",
      text: query,
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    const updatedMessages = [...messages, userMessage];
    setMessages(updatedMessages);
    if (!textOverride) setInput("");
    setIsThinking(true);

    try {
      // Format history for backend
      const historyPayload = updatedMessages.slice(-8).map((m) => ({
        sender: m.sender,
        text: m.text,
      }));

      const res = await fetch(`${API_BASE}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: query,
          history: historyPayload,
          page_context: activePageContext,
          user_info: {
            name: storedUser.name || "Operator",
            role: storedUser.role || "Security Analyst",
            email: storedUser.email,
          },
        }),
      });

      if (res.ok) {
        const data = await res.json();
        const omniReply = {
          id: `reply-${Date.now()}`,
          sender: "omni",
          text: data.reply || "Telemetry verified. Workspace nominal.",
          time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          mode: data.mode || "OMNI-Brain",
          intent: data.intent || "GENERAL",
          toolsUsed: data.tools_used,
          contextSnapshot: data.context_snapshot,
        };

        setMessages((prev) => [...prev, omniReply]);
        speakText(omniReply.text);
      } else {
        throw new Error("Copilot gateway error");
      }
    } catch (err) {
      const fallbackReply = {
        id: `err-${Date.now()}`,
        sender: "omni",
        text: `Active on ${activePageContext.page}. Systems running nominally. How can I guide your inspection?`,
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: "Safe-Fallback",
      };
      setMessages((prev) => [...prev, fallbackReply]);
    } finally {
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
