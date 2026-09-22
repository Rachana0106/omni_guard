import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import {
  Mic2,
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  PhoneCall,
  PhoneOff,
  Radio,
  MapPin,
  Building2,
  Clock,
  Sparkles,
  Bot,
  X,
  Send,
  RefreshCw,
  AlertTriangle,
  UploadCloud,
  FileAudio,
  CheckCircle,
  Lock,
  Pause,
  Play,
  Trash2,
  Download,
  FileText,
  Search,
  ExternalLink,
  Info,
  Smartphone,
  Check,
  Eye,
  AlertCircle
} from "lucide-react";
import "./VoiceProtection.css";
import { useCopilot, usePageCopilotContext } from "../context/CopilotContext";

const API_BASE = "http://localhost:8000";

function VoiceProtection() {
  const navigate = useNavigate();

  // Active Module Tab: "upload" | "mic" | "live" | "history" | "intel"
  const [activeTab, setActiveTab] = useState("upload");

  // Shared User Session Info
  const storedUser = JSON.parse(localStorage.getItem("omniUser") || "{}");
  const userId = storedUser.id || null;

  // Shared Global Notifications & Errors
  const [errorMessage, setErrorMessage] = useState(null);
  const [actionMessage, setActionMessage] = useState(null);

  // =========================================================================
  // MODULE 1: AUDIO UPLOAD STUDIO
  // =========================================================================
  const [uploadTitle, setUploadTitle] = useState("");
  const [uploadCallerId, setUploadCallerId] = useState("");
  const [uploadLanguage, setUploadLanguage] = useState("en-IN");
  const [uploadedFile, setUploadedFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadScanResult, setUploadScanResult] = useState(null);
  const fileInputRef = useRef(null);

  const handleFileDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setUploadedFile(e.dataTransfer.files[0]);
    }
  };

  const handleAudioUploadSubmit = async () => {
    if (!uploadedFile) {
      setErrorMessage("Please select or drop an audio file first.");
      return;
    }

    setIsUploading(true);
    setErrorMessage(null);

    const formData = new FormData();
    formData.append("file", uploadedFile);
    formData.append("title", uploadTitle.trim() || uploadedFile.name);
    formData.append("source_type", "upload");
    formData.append("caller_id", uploadCallerId.trim() || "Unknown");
    formData.append("language", uploadLanguage);
    if (userId) formData.append("user_id", userId);

    try {
      const res = await fetch(`${API_BASE}/api/voice/upload`, {
        method: "POST",
        body: formData,
      });

      if (res.ok) {
        const data = await res.json();
        setUploadScanResult(data);
        setActionMessage(`Forensic ingestion complete for "${data.title}"!`);
        setTimeout(() => setActionMessage(null), 5000);
        fetchConversations();
      } else {
        const err = await res.json();
        throw new Error(err.detail || "Audio ingestion failed on server.");
      }
    } catch (err) {
      setErrorMessage(err.message || "Failed to upload audio file.");
    } finally {
      setIsUploading(false);
    }
  };

  // =========================================================================
  // MODULE 2: MICROPHONE RECORDING STUDIO
  // =========================================================================
  const [isRecording, setIsRecording] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [recordDuration, setRecordDuration] = useState(0);
  const [recordedAudioBlob, setRecordedAudioBlob] = useState(null);
  const [recordedAudioUrl, setRecordedAudioUrl] = useState(null);
  const [micTitle, setMicTitle] = useState("");
  const [micCallerId, setMicCallerId] = useState("");
  const [isSubmittingMic, setIsSubmittingMic] = useState(false);
  const [micConsentGiven, setMicConsentGiven] = useState(false);

  const mediaRecorderRef = useRef(null);
  const audioChunksRef = useRef([]);
  const recordTimerRef = useRef(null);
  const canvasRef = useRef(null);
  const animationFrameRef = useRef(null);
  const audioContextRef = useRef(null);
  const analyserRef = useRef(null);

  // Format seconds to mm:ss
  const formatTime = (secs) => {
    const m = Math.floor(secs / 60).toString().padStart(2, "0");
    const s = (secs % 60).toString().padStart(2, "0");
    return `${m}:${s}`;
  };

  const startWaveformVisualizer = (stream) => {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      const ctx = new AudioCtx();
      audioContextRef.current = ctx;
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 64;
      analyserRef.current = analyser;

      const source = ctx.createMediaStreamSource(stream);
      source.connect(analyser);

      const canvas = canvasRef.current;
      if (!canvas) return;
      const canvasCtx = canvas.getContext("2d");
      const bufferLength = analyser.frequencyBinCount;
      const dataArray = new Uint8Array(bufferLength);

      const draw = () => {
        animationFrameRef.current = requestAnimationFrame(draw);
        analyser.getByteFrequencyData(dataArray);

        canvasCtx.fillStyle = "#11141b";
        canvasCtx.fillRect(0, 0, canvas.width, canvas.height);

        const barWidth = (canvas.width / bufferLength) * 2.5;
        let barHeight;
        let x = 0;

        for (let i = 0; i < bufferLength; i++) {
          barHeight = (dataArray[i] / 255) * canvas.height * 0.85;
          canvasCtx.fillStyle = `rgb(${Math.min(255, barHeight * 3 + 180)}, 45, 45)`;
          canvasCtx.fillRect(x, canvas.height - barHeight, barWidth, barHeight);
          x += barWidth + 2;
        }
      };
      draw();
    } catch (e) {
      console.warn("Waveform visualizer not supported in this environment:", e);
    }
  };

  const stopWaveformVisualizer = () => {
    if (animationFrameRef.current) cancelAnimationFrame(animationFrameRef.current);
    if (audioContextRef.current && audioContextRef.current.state !== "closed") {
      audioContextRef.current.close().catch(() => {});
    }
  };

  const startMicRecording = async () => {
    setErrorMessage(null);
    if (!micConsentGiven) {
      setErrorMessage("Please accept the microphone recording consent disclosure below to begin.");
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      audioChunksRef.current = [];
      const recorder = new MediaRecorder(stream);
      mediaRecorderRef.current = recorder;

      recorder.ondataavailable = (e) => {
        if (e.data.size > 0) audioChunksRef.current.push(e.data);
      };

      recorder.onstop = () => {
        const audioBlob = new Blob(audioChunksRef.current, { type: "audio/wav" });
        setRecordedAudioBlob(audioBlob);
        setRecordedAudioUrl(URL.createObjectURL(audioBlob));
        stopWaveformVisualizer();
        stream.getTracks().forEach((track) => track.stop());
      };

      recorder.start(250);
      setIsRecording(true);
      setIsPaused(false);
      setRecordDuration(0);

      recordTimerRef.current = setInterval(() => {
        setRecordDuration((prev) => prev + 1);
      }, 1000);

      startWaveformVisualizer(stream);

      // Record consent on server
      fetch(`${API_BASE}/api/voice/consent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          consent_type: "microphone_recording",
          user_id: userId,
          status: "granted",
        }),
      }).catch(() => {});
    } catch (err) {
      setErrorMessage(
        "Microphone access denied or audio device not found. Please permit microphone access in your browser."
      );
    }
  };

  const pauseMicRecording = () => {
    if (mediaRecorderRef.current && isRecording && !isPaused) {
      mediaRecorderRef.current.pause();
      setIsPaused(true);
      clearInterval(recordTimerRef.current);
    }
  };

  const resumeMicRecording = () => {
    if (mediaRecorderRef.current && isRecording && isPaused) {
      mediaRecorderRef.current.resume();
      setIsPaused(false);
      recordTimerRef.current = setInterval(() => {
        setRecordDuration((prev) => prev + 1);
      }, 1000);
    }
  };

  const stopMicRecording = () => {
    if (mediaRecorderRef.current && isRecording) {
      mediaRecorderRef.current.stop();
      setIsRecording(false);
      setIsPaused(false);
      clearInterval(recordTimerRef.current);
    }
  };

  const discardMicRecording = () => {
    setRecordedAudioBlob(null);
    setRecordedAudioUrl(null);
    setRecordDuration(0);
    setIsRecording(false);
    setIsPaused(false);
    clearInterval(recordTimerRef.current);
    stopWaveformVisualizer();
  };

  const submitMicRecordingForAnalysis = async () => {
    if (!recordedAudioBlob) return;
    setIsSubmittingMic(true);
    setErrorMessage(null);

    const formData = new FormData();
    const filename = `mic_capture_${Date.now()}.wav`;
    formData.append("file", recordedAudioBlob, filename);
    formData.append("title", micTitle.trim() || "Microphone Studio Recording");
    formData.append("source_type", "microphone");
    formData.append("caller_id", micCallerId.trim() || "User Microphone");
    formData.append("language", "en-IN");
    if (userId) formData.append("user_id", userId);

    try {
      const res = await fetch(`${API_BASE}/api/voice/upload`, {
        method: "POST",
        body: formData,
      });

      if (res.ok) {
        const data = await res.json();
        setUploadScanResult(data);
        discardMicRecording();
        setActiveTab("upload");
        setActionMessage("Microphone recording dissected and logged to forensic database!");
        setTimeout(() => setActionMessage(null), 5000);
        fetchConversations();
      } else {
        const err = await res.json();
        throw new Error(err.detail || "Server failed to analyze microphone recording.");
      }
    } catch (err) {
      setErrorMessage(err.message || "Failed to submit recording.");
    } finally {
      setIsSubmittingMic(false);
    }
  };

  // =========================================================================
  // MODULE 3: LIVE INTERCEPTOR & STREAM WARNINGS
  // =========================================================================
  const [liveCallerNumber, setLiveCallerNumber] = useState("");
  const [liveTranscript, setLiveTranscript] = useState("");
  const [isLiveStreaming, setIsLiveStreaming] = useState(false);
  const [liveAlertWarning, setLiveAlertWarning] = useState(null);
  const [liveRiskScore, setLiveRiskScore] = useState(0);
  const [liveRiskLevel, setLiveRiskLevel] = useState("CLEAN");
  const [isEvaluatingLive, setIsEvaluatingLive] = useState(false);

  const speechRecognitionRef = useRef(null);
  const websocketRef = useRef(null);

  // Setup Web Speech Recognition
  useEffect(() => {
    const SpeechRecognition =
      window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SpeechRecognition) {
      const recognition = new SpeechRecognition();
      recognition.continuous = true;
      recognition.interimResults = true;
      recognition.lang = "en-IN";

      recognition.onresult = (event) => {
        let interim = "";
        for (let i = event.resultIndex; i < event.results.length; ++i) {
          interim += event.results[i][0].transcript;
        }
        setLiveTranscript(interim);

        // Stream interim chunk to WebSocket if connected
        if (
          websocketRef.current &&
          websocketRef.current.readyState === WebSocket.OPEN
        ) {
          websocketRef.current.send(
            JSON.stringify({ type: "interim", text: interim })
          );
        }
      };

      recognition.onerror = () => {
        setIsLiveStreaming(false);
      };

      speechRecognitionRef.current = recognition;
    }
  }, []);

  const toggleLiveStreaming = () => {
    if (isLiveStreaming) {
      // Stop
      if (speechRecognitionRef.current) speechRecognitionRef.current.stop();
      if (websocketRef.current) websocketRef.current.close();
      setIsLiveStreaming(false);
      if (liveTranscript.trim()) {
        evaluateDirectTranscript(liveTranscript);
      }
    } else {
      // Start
      setLiveTranscript("");
      setLiveAlertWarning(null);
      setLiveRiskScore(0);
      setLiveRiskLevel("CLEAN");

      // Connect to WebSocket
      try {
        const ws = new WebSocket("ws://localhost:8000/ws/voice/live-transcribe");
        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            if (data.risk_score !== undefined) setLiveRiskScore(data.risk_score);
            if (data.risk_level) setLiveRiskLevel(data.risk_level);
            if (data.alert_triggered) {
              setLiveAlertWarning(
                data.live_warning ||
                  "🚨 COERCIVE VISHING EXTORTION DETECTED IN LIVE CALL STREAM!"
              );
            }
          } catch (e) {}
        };
        websocketRef.current = ws;
      } catch (e) {
        console.warn("WebSocket could not connect:", e);
      }

      if (speechRecognitionRef.current) {
        try {
          speechRecognitionRef.current.start();
          setIsLiveStreaming(true);
        } catch (e) {
          setIsLiveStreaming(true);
        }
      } else {
        setIsLiveStreaming(true);
      }
    }
  };

  const evaluateDirectTranscript = async (textOverride = null) => {
    const text = textOverride || liveTranscript;
    if (!text.trim()) {
      setErrorMessage("Enter or dictate a call transcript to evaluate.");
      return;
    }

    setIsEvaluatingLive(true);
    setErrorMessage(null);

    try {
      const res = await fetch(`${API_BASE}/api/voice/analyze-transcript`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          transcript: text,
          caller_id: liveCallerNumber.trim() || "Unknown",
          title: `Live Intercept (${new Date().toLocaleTimeString()})`,
          user_id: userId,
          source_type: "live_stream",
        }),
      });

      if (res.ok) {
        const data = await res.json();
        setUploadScanResult(data);
        setActiveTab("upload");
        setActionMessage("Live transcript evaluated and forensic record generated!");
        setTimeout(() => setActionMessage(null), 5000);
        fetchConversations();
      } else {
        throw new Error("Voice evaluation failed on server.");
      }
    } catch (err) {
      setErrorMessage(err.message || "Failed to reach server gateway.");
    } finally {
      setIsEvaluatingLive(false);
    }
  };

  // =========================================================================
  // MODULE 4: FORENSIC HISTORY & AUDIT REPORTS
  // =========================================================================
  const [conversations, setConversations] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedConversation, setSelectedConversation] = useState(null);
  const [isReportModalOpen, setIsReportModalOpen] = useState(false);

  const fetchConversations = async () => {
    setHistoryLoading(true);
    try {
      const url = `${API_BASE}/api/voice/conversations${
        riskFilter !== "ALL" ? `?risk_level=${riskFilter}` : ""
      }`;
      const res = await fetch(url);
      if (res.ok) {
        const data = await res.json();
        setConversations(data.conversations || []);
      }
    } catch (e) {
      console.warn("Could not fetch conversations:", e);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === "history") {
      fetchConversations();
    }
  }, [activeTab, riskFilter]);

  const viewFullConversationReport = async (id) => {
    try {
      const res = await fetch(`${API_BASE}/api/voice/conversation/${id}`);
      if (res.ok) {
        const data = await res.json();
        setSelectedConversation(data);
        setIsReportModalOpen(true);
      }
    } catch (e) {
      setErrorMessage("Could not load full conversation dossier.");
    }
  };

  const deleteConversationRecord = async (id) => {
    if (!window.confirm(`Are you sure you want to delete Voice Dossier #${id}?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/voice/conversation/${id}`, {
        method: "DELETE",
      });
      if (res.ok) {
        setActionMessage(`Conversation #${id} deleted from vault.`);
        setTimeout(() => setActionMessage(null), 4000);
        if (selectedConversation && selectedConversation.id === id) {
          setIsReportModalOpen(false);
          setSelectedConversation(null);
        }
        fetchConversations();
      }
    } catch (e) {
      setErrorMessage("Failed to delete record.");
    }
  };

  const exportConversationReport = (conv) => {
    if (!conv) return;
    const reportData = {
      omni_guard_version: "2026.1 Enterprise",
      dossier_id: conv.id,
      generated_at: new Date().toISOString(),
      metadata: {
        title: conv.title,
        source_type: conv.source_type,
        duration_seconds: conv.duration,
        caller_number: conv.caller_number,
        caller_carrier: conv.caller_carrier,
        caller_location: conv.caller_location,
        risk_score: conv.risk_score,
        risk_level: conv.risk_level,
      },
      transcript: conv.transcript,
      segments: conv.segments,
      indicators: conv.indicators,
      recommendations: conv.recommendations,
      disclaimer: conv.disclaimer,
    };

    const blob = new Blob([JSON.stringify(reportData, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `OMNI_VOICE_REPORT_${conv.id}_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // =========================================================================
  // MODULE 5: CALLER INTEL, CONSENT GEOLOCATION & ANDROID REALITY
  // =========================================================================
  const [lookupNumber, setLookupNumber] = useState("");
  const [callerProfile, setCallerProfile] = useState(null);
  const [isLookingUp, setIsLookingUp] = useState(false);
  const [spamNotes, setSpamNotes] = useState("");
  const [spamCategory, setSpamCategory] = useState("vishing");
  const [showSpamModal, setShowSpamModal] = useState(false);

  // Consent Geolocation State
  const [hasLocationConsent, setHasLocationConsent] = useState(false);
  const [userLocation, setUserLocation] = useState(null);
  const [locationError, setLocationError] = useState(null);
  const [isLocating, setIsLocating] = useState(false);
  const [androidMatrix, setAndroidMatrix] = useState(null);
  const mapContainerRef = useRef(null);
  const leafletMapInstanceRef = useRef(null);

  useEffect(() => {
    // Fetch Android Matrix
    fetch(`${API_BASE}/api/voice/android-status`)
      .then((res) => res.json())
      .then((data) => setAndroidMatrix(data))
      .catch(() => {});
  }, []);

  const handleCallerLookup = async (numOverride = null) => {
    const num = numOverride || lookupNumber;
    if (!num.trim()) {
      setErrorMessage("Please enter an E.164 phone number to look up.");
      return;
    }

    setIsLookingUp(true);
    setErrorMessage(null);

    try {
      const res = await fetch(
        `${API_BASE}/api/voice/caller-lookup?phone=${encodeURIComponent(num.trim())}`
      );
      if (res.ok) {
        const data = await res.json();
        setCallerProfile(data);
      } else {
        throw new Error("Lookup failed on server.");
      }
    } catch (e) {
      setErrorMessage(e.message || "Failed to lookup caller.");
    } finally {
      setIsLookingUp(false);
    }
  };

  const handleReportSpam = async () => {
    if (!lookupNumber.trim()) return;
    try {
      const res = await fetch(`${API_BASE}/api/voice/caller-report`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          phone_number: lookupNumber.trim(),
          category: spamCategory,
          notes: spamNotes,
          reporter_id: userId,
        }),
      });

      if (res.ok) {
        setActionMessage(`Community vishing report logged for ${lookupNumber}!`);
        setTimeout(() => setActionMessage(null), 4000);
        setShowSpamModal(false);
        setSpamNotes("");
        handleCallerLookup();
      }
    } catch (e) {
      setErrorMessage("Could not record spam report.");
    }
  };

  // Handle Location Sharing with Leaflet Map
  const requestLocationSharing = () => {
    if (!navigator.geolocation) {
      setLocationError("Geolocation is not supported by your browser.");
      return;
    }

    setIsLocating(true);
    setLocationError(null);

    navigator.geolocation.getCurrentPosition(
      (pos) => {
        const loc = {
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
          accuracy: pos.coords.accuracy,
          timestamp: new Date().toLocaleTimeString(),
        };
        setUserLocation(loc);
        setHasLocationConsent(true);
        setIsLocating(false);

        // Record consent on server
        fetch(`${API_BASE}/api/voice/consent`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            consent_type: "location_sharing",
            user_id: userId,
            status: "granted",
          }),
        }).catch(() => {});

        // Dynamically load Leaflet if not present and render map
        renderLeafletMap(loc.lat, loc.lng, loc.accuracy);
      },
      (err) => {
        setIsLocating(false);
        setLocationError(`Location access denied: ${err.message}`);
      },
      { enableHighAccuracy: true, timeout: 10000, maximumAge: 0 }
    );
  };

  const stopLocationSharing = () => {
    setUserLocation(null);
    setHasLocationConsent(false);
    if (leafletMapInstanceRef.current) {
      leafletMapInstanceRef.current.remove();
      leafletMapInstanceRef.current = null;
    }
    // Record revocation on server
    fetch(`${API_BASE}/api/voice/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        consent_type: "location_sharing",
        user_id: userId,
        status: "revoked",
      }),
    }).catch(() => {});

    setActionMessage("Location sharing terminated. Temporary GPS memory wiped.");
    setTimeout(() => setActionMessage(null), 4000);
  };

  const renderLeafletMap = (lat, lng, accuracy) => {
    const initMap = () => {
      if (!window.L || !mapContainerRef.current) return;
      if (leafletMapInstanceRef.current) {
        leafletMapInstanceRef.current.remove();
      }

      const map = window.L.map(mapContainerRef.current).setView([lat, lng], 14);
      window.L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution:
          '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      }).addTo(map);

      window.L.marker([lat, lng])
        .addTo(map)
        .bindPopup("<b>Self-Shared Authorized Location</b><br>Captured via consent.")
        .openPopup();

      window.L.circle([lat, lng], {
        radius: accuracy,
        color: "#ef4444",
        fillColor: "#ef4444",
        fillOpacity: 0.15,
      }).addTo(map);

      leafletMapInstanceRef.current = map;
    };

    if (window.L) {
      initMap();
    } else {
      // Load Leaflet CSS & JS
      if (!document.getElementById("leaflet-css")) {
        const link = document.createElement("link");
        link.id = "leaflet-css";
        link.rel = "stylesheet";
        link.href = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";
        document.head.appendChild(link);
      }
      const script = document.createElement("script");
      script.src = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
      script.onload = () => initMap();
      document.head.appendChild(script);
    }
  };

  // =========================================================================
  // CENTRAL OMNI COPILOT INTEGRATION
  // =========================================================================
  const { openCopilot } = useCopilot();

  usePageCopilotContext({
    page: "Voice Protection",
    route: "/voice-protection",
    purpose: "Real-time AI voice deepfake detection, audio spectral analysis, caller ID spoof lookup, and vishing defense",
    availableActions: ["Analyze audio file", "Lookup caller ID", "Test mic audio stream", "Export vishing report"],
    currentInput: liveCallerNumber || uploadedFile?.name || null,
    currentResult: uploadScanResult || (liveRiskScore ? { liveRiskScore, liveRiskLevel, liveTranscript } : null),
    errors: errorMessage ? [errorMessage] : [],
  });

  return (
    <div className="voice-page">
      <div className="voice-container">
        {/* HEADER */}
        <header className="voice-header">
          <div className="header-left">
            <button
              className="back-btn"
              onClick={() => navigate("/dashboard")}
              type="button"
            >
              <ArrowLeft size={16} />
              <span>Dashboard</span>
            </button>
            <div>
              <h2>VOICE & VISHING PROTECTION SUITE</h2>
              <p>
                Speech-to-text transcription, social engineering interception,
                caller circle intelligence, and Android telephony boundaries.
              </p>
            </div>
          </div>
          <div className="live-shield-pill">
            <ShieldCheck size={16} style={{ color: "#10b981" }} />
            <span>FOSS SENTINEL READY (0 PAID APIS)</span>
          </div>
        </header>

        {/* NOTIFICATIONS */}
        {actionMessage && (
          <div className="voice-alert-banner banner-success">
            <CheckCircle size={16} />
            <span>{actionMessage}</span>
          </div>
        )}

        {errorMessage && (
          <div className="voice-alert-banner banner-danger">
            <AlertTriangle size={16} />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* 5-TAB SUITE NAVIGATION */}
        <nav className="voice-tabs-nav">
          <button
            type="button"
            className={`tab-btn ${activeTab === "upload" ? "active" : ""}`}
            onClick={() => setActiveTab("upload")}
          >
            <UploadCloud size={15} />
            <span>1. Audio Ingestion Studio</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === "mic" ? "active" : ""}`}
            onClick={() => setActiveTab("mic")}
          >
            <Mic2 size={15} />
            <span>2. Microphone Studio</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === "live" ? "active" : ""}`}
            onClick={() => setActiveTab("live")}
          >
            <Radio size={15} />
            <span>3. Live Interceptor & Alerts</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === "history" ? "active" : ""}`}
            onClick={() => setActiveTab("history")}
          >
            <FileText size={15} />
            <span>4. Forensic Dossier & Reports</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === "intel" ? "active" : ""}`}
            onClick={() => setActiveTab("intel")}
          >
            <PhoneCall size={15} />
            <span>5. Caller Intel & Geolocation</span>
          </button>
        </nav>

        {/* ========================================================================= */}
        {/* MODULE 1: AUDIO UPLOAD STUDIO */}
        {/* ========================================================================= */}
        {activeTab === "upload" && (
          <div className="tab-pane-container">
            <div className="upload-studio-grid">
              <div
                className="dropzone-box"
                onDragOver={(e) => e.preventDefault()}
                onDrop={handleFileDrop}
                onClick={() => fileInputRef.current?.click()}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="audio/*,.wav,.mp3,.m4a,.ogg,.webm,.flac"
                  style={{ display: "none" }}
                  onChange={(e) => {
                    if (e.target.files && e.target.files.length > 0) {
                      setUploadedFile(e.target.files[0]);
                    }
                  }}
                />
                <FileAudio size={48} className="dropzone-icon" />
                <h3>
                  {uploadedFile
                    ? `Selected: ${uploadedFile.name}`
                    : "Drag & Drop Inbound Audio Recording"}
                </h3>
                <p>
                  Supports WAV (PCM), MP3, M4A, OGG, WEBM. Maximum 25MB.
                  Processed securely outside static public web directories.
                </p>
                <button
                  type="button"
                  className="btn-select-file"
                  onClick={(e) => {
                    e.stopPropagation();
                    fileInputRef.current?.click();
                  }}
                >
                  Choose Audio File
                </button>
              </div>

              {/* Upload Metadata Controls */}
              <div className="upload-metadata-card">
                <h4>Recording Metadata & Language Settings</h4>

                <div className="form-group">
                  <label>RECORDING TITLE (OPTIONAL)</label>
                  <input
                    type="text"
                    placeholder="e.g. Inbound Bank Call Capture"
                    value={uploadTitle}
                    onChange={(e) => setUploadTitle(e.target.value)}
                  />
                </div>

                <div className="form-group">
                  <label>INBOUND CALLER NUMBER (E.164 FORMAT)</label>
                  <input
                    type="text"
                    placeholder="e.g. +91 98250 XXXXX"
                    value={uploadCallerId}
                    onChange={(e) => setUploadCallerId(e.target.value)}
                  />
                </div>

                <div className="form-group">
                  <label>SPEECH-TO-TEXT LANGUAGE MODEL</label>
                  <select
                    value={uploadLanguage}
                    onChange={(e) => setUploadLanguage(e.target.value)}
                  >
                    <option value="en-IN">English (India - en-IN)</option>
                    <option value="en-US">English (US - en-US)</option>
                    <option value="hi-IN">Hindi (India - hi-IN)</option>
                  </select>
                </div>

                <button
                  type="button"
                  className="btn-execute-ingestion"
                  disabled={!uploadedFile || isUploading}
                  onClick={handleAudioUploadSubmit}
                >
                  {isUploading ? (
                    <>
                      <RefreshCw size={16} className="spin-icon" />
                      <span>Transcribing & Dissecting Audio...</span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck size={16} />
                      <span>Execute Secure Ingestion & Analysis</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* RESULTS VIEW */}
            {uploadScanResult && (
              <div className="scan-results-card">
                <div className="results-header-row">
                  <div
                    className={`risk-badge-gauge ${
                      uploadScanResult.risk_level === "CRITICAL"
                        ? "gauge-critical"
                        : uploadScanResult.risk_level === "HIGH"
                        ? "gauge-high"
                        : uploadScanResult.risk_level === "MEDIUM"
                        ? "gauge-med"
                        : "gauge-clean"
                    }`}
                  >
                    <span className="gauge-score">
                      {uploadScanResult.risk_score}
                    </span>
                    <span className="gauge-label">
                      {uploadScanResult.risk_level}
                    </span>
                  </div>

                  <div className="results-title-box">
                    <span className="verdict-pill">
                      {uploadScanResult.verdict}
                    </span>
                    <h3>{uploadScanResult.title}</h3>
                    <div className="results-meta-chips">
                      <span>
                        Duration: {uploadScanResult.duration || 0}s
                      </span>
                      <span>
                        Language: {uploadScanResult.language || "en"}
                      </span>
                      <span>
                        Caller:{" "}
                        {uploadScanResult.caller_profile?.number || "Unknown"} (
                        {uploadScanResult.caller_profile?.carrier || "N/A"})
                      </span>
                    </div>
                  </div>

                  {uploadScanResult.conversation_id && (
                    <button
                      type="button"
                      className="btn-view-dossier"
                      onClick={() =>
                        viewFullConversationReport(
                          uploadScanResult.conversation_id
                        )
                      }
                    >
                      <Eye size={15} /> View Full Dossier
                    </button>
                  )}
                </div>

                {/* TRANSCRIPT DISPLAY */}
                <div className="transcript-preview-box">
                  <label>EXTRACTED CONVERSATIONAL TRANSCRIPT</label>
                  <p>
                    {uploadScanResult.transcript ||
                      "No vocal formants detected in audio file."}
                  </p>
                </div>

                {/* DETECTED INDICATORS */}
                <div className="indicators-grid">
                  <label>DETECTED VISHING & SOCIAL ENGINEERING INDICATORS</label>
                  {uploadScanResult.indicators &&
                  uploadScanResult.indicators.length > 0 ? (
                    <div className="indicators-list">
                      {uploadScanResult.indicators.map((ind, i) => (
                        <div
                          key={i}
                          className={`indicator-item item-${ind.severity.toLowerCase()}`}
                        >
                          <div className="ind-header">
                            <AlertCircle size={15} />
                            <strong>
                              {ind.category.replace(/_/g, " ").toUpperCase()}
                            </strong>
                            <span className="severity-tag">
                              {ind.severity}
                            </span>
                          </div>
                          <blockquote className="ind-quote">
                            "{ind.evidence_text}"
                          </blockquote>
                          <p className="ind-desc">{ind.explanation}</p>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="clean-state-box">
                      <ShieldCheck size={20} style={{ color: "#10b981" }} />
                      <span>
                        Zero malicious coercion cues or credential solicitations
                        detected in this recording.
                      </span>
                    </div>
                  )}
                </div>

                {/* RECOMMENDATIONS */}
                {uploadScanResult.recommendations && (
                  <div className="recommendations-box">
                    <h4>Actionable Defense Countermeasures</h4>
                    <ul>
                      {uploadScanResult.recommendations.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ========================================================================= */}
        {/* MODULE 2: MICROPHONE RECORDING STUDIO */}
        {/* ========================================================================= */}
        {activeTab === "mic" && (
          <div className="tab-pane-container">
            <div className="mic-studio-card">
              <div className="mic-studio-header">
                <Mic2 size={24} style={{ color: "#ef4444" }} />
                <div>
                  <h3>Browser Microphone Ingestion Studio</h3>
                  <p>
                    Capture real-time voice notes, ambient audio, or spoken
                    conversations via Web Audio API.
                  </p>
                </div>
              </div>

              {/* WAVEFORM CANVAS */}
              <div className="waveform-container">
                <canvas
                  ref={canvasRef}
                  width="700"
                  height="120"
                  className="waveform-canvas"
                />
                <div className="timer-badge">
                  <Clock size={16} />
                  <span>{formatTime(recordDuration)}</span>
                  {isRecording && !isPaused && (
                    <span className="rec-pulse-dot"></span>
                  )}
                </div>
              </div>

              {/* RECORDING CONTROLS */}
              <div className="mic-controls-row">
                {!isRecording ? (
                  <button
                    type="button"
                    className="btn-mic-action btn-start-rec"
                    onClick={startMicRecording}
                  >
                    <Mic2 size={16} /> Start Recording
                  </button>
                ) : (
                  <>
                    {!isPaused ? (
                      <button
                        type="button"
                        className="btn-mic-action btn-pause-rec"
                        onClick={pauseMicRecording}
                      >
                        <Pause size={16} /> Pause
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn-mic-action btn-resume-rec"
                        onClick={resumeMicRecording}
                      >
                        <Play size={16} /> Resume
                      </button>
                    )}

                    <button
                      type="button"
                      className="btn-mic-action btn-stop-rec"
                      onClick={stopMicRecording}
                    >
                      <PhoneOff size={16} /> Stop Recording
                    </button>
                  </>
                )}

                {recordedAudioUrl && (
                  <button
                    type="button"
                    className="btn-mic-action btn-discard"
                    onClick={discardMicRecording}
                  >
                    <Trash2 size={16} /> Discard
                  </button>
                )}
              </div>

              {/* AUDIO PREVIEW PLAYER */}
              {recordedAudioUrl && (
                <div className="playback-preview-box">
                  <label>RECORDING PREVIEW (IN-BROWSER PLAYBACK)</label>
                  <audio
                    src={recordedAudioUrl}
                    controls
                    className="audio-player-elem"
                  />

                  <div className="mic-submission-fields">
                    <input
                      type="text"
                      placeholder="Title: e.g. Urgent Voicemail Dictation"
                      value={micTitle}
                      onChange={(e) => setMicTitle(e.target.value)}
                    />
                    <input
                      type="text"
                      placeholder="Caller ID: e.g. +91 98251 00000"
                      value={micCallerId}
                      onChange={(e) => setMicCallerId(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn-submit-mic"
                      disabled={isSubmittingMic}
                      onClick={submitMicRecordingForAnalysis}
                    >
                      {isSubmittingMic ? (
                        <>
                          <RefreshCw size={15} className="spin-icon" />{" "}
                          Analyzing...
                        </>
                      ) : (
                        <>
                          <ShieldCheck size={15} /> Dissect Audio & Save
                        </>
                      )}
                    </button>
                  </div>
                </div>
              )}

              {/* CONSENT NOTICE */}
              <div className="consent-notice-card">
                <div className="consent-checkbox-row">
                  <input
                    type="checkbox"
                    id="mic-consent-cb"
                    checked={micConsentGiven}
                    onChange={(e) => setMicConsentGiven(e.target.checked)}
                  />
                  <label htmlFor="mic-consent-cb">
                    <strong>User Microphone Access Consent:</strong> I explicitly
                    authorize OMNI-GUARD to capture audio via my browser
                    microphone for local forensic transcription and vishing
                    evaluation.
                  </label>
                </div>
                <p className="consent-footnote">
                  <Info size={13} />
                  <strong>Technical Reality:</strong> Browser microphone access
                  captures audio received by the host microphone. It does not
                  intercept both sides of an arbitrary cellular SIM phone call.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* MODULE 3: LIVE INTERCEPTOR & STREAM WARNINGS */}
        {/* ========================================================================= */}
        {activeTab === "live" && (
          <div className="tab-pane-container">
            {/* PULSING CRITICAL ALERT BANNER */}
            {liveAlertWarning && (
              <div className="live-critical-alert-banner">
                <AlertTriangle size={24} className="alert-pulse-icon" />
                <div>
                  <strong>{liveAlertWarning}</strong>
                  <p>
                    IMMEDIATE COUNTERMEASURE: Do not disclose OTPs, PINs, or
                    passwords. Hang up and verify through an official channel.
                  </p>
                </div>
              </div>
            )}

            <div className="live-controls-card">
              <div className="live-inputs-row">
                <div className="form-group flex-1">
                  <label>INBOUND CALLER NUMBER (E.164 FORMAT)</label>
                  <input
                    type="text"
                    placeholder="e.g. +91 98250 12345"
                    value={liveCallerNumber}
                    onChange={(e) => setLiveCallerNumber(e.target.value)}
                  />
                </div>

                <div className="live-buttons-group">
                  <button
                    type="button"
                    className={`btn-stream-toggle ${
                      isLiveStreaming ? "streaming-active" : ""
                    }`}
                    onClick={toggleLiveStreaming}
                  >
                    {isLiveStreaming ? (
                      <>
                        <PhoneOff size={16} /> Stop Live Interception
                      </>
                    ) : (
                      <>
                        <Radio size={16} /> Start Live Stream Interceptor
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    className="btn-evaluate-stream"
                    disabled={isEvaluatingLive || !liveTranscript.trim()}
                    onClick={() => evaluateDirectTranscript()}
                  >
                    {isEvaluatingLive ? (
                      <>
                        <RefreshCw size={15} className="spin-icon" />{" "}
                        Evaluating...
                      </>
                    ) : (
                      "Evaluate & Commit to Dossier"
                    )}
                  </button>
                </div>
              </div>

              {/* SIMULATION TEST CHIPS */}
              <div className="sim-chips-bar">
                <span className="sim-label">Quick Real-Time Simulation:</span>
                <button
                  type="button"
                  className="chip-btn chip-danger"
                  onClick={() => {
                    setLiveCallerNumber("+91 98250 12345");
                    const testText =
                      "This is Officer Sharma calling from central police cyber crime cell. Your bank account is flagged for money laundering and will be blocked within 15 minutes. Disclose your 6-digit OTP immediately to avoid arrest warrant.";
                    setLiveTranscript(testText);
                    setLiveAlertWarning(
                      "🚨 COERCIVE VISHING EXTORTION DETECTED IN LIVE CALL STREAM!"
                    );
                    setLiveRiskScore(99);
                    setLiveRiskLevel("CRITICAL");
                  }}
                >
                  🚨 Test Coercive Bank Vishing Call
                </button>

                <button
                  type="button"
                  className="chip-btn chip-safe"
                  onClick={() => {
                    setLiveCallerNumber("+91 79 2321 0000");
                    const testText =
                      "Hello team, confirming our sprint architecture review scheduled for tomorrow afternoon at two. Let me know if that works.";
                    setLiveTranscript(testText);
                    setLiveAlertWarning(null);
                    setLiveRiskScore(10);
                    setLiveRiskLevel("CLEAN");
                  }}
                >
                  🛡️ Test Legitimate Review Call
                </button>

                <button
                  type="button"
                  className="chip-btn chip-warning"
                  onClick={() => {
                    setLiveCallerNumber("+1 800 555 0199");
                    const testText =
                      "This is Microsoft technical support. We detected dangerous trojan viruses on your Windows computer. Please install AnyDesk immediately and give us remote access to clean your device.";
                    setLiveTranscript(testText);
                    setLiveAlertWarning(
                      "🚨 REMOTE ACCESS TROJAN (RAT) SCAM PATTERN DETECTED!"
                    );
                    setLiveRiskScore(88);
                    setLiveRiskLevel("CRITICAL");
                  }}
                >
                  ⚠️ Test Remote Access Trojan Scam
                </button>
              </div>

              {/* LIVE TRANSCRIPT STREAM AREA */}
              <div className="live-textarea-box">
                <div className="textarea-header">
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "8px",
                    }}
                  >
                    <Radio
                      size={15}
                      style={{
                        color: isLiveStreaming ? "#ef4444" : "#38bdf8",
                      }}
                    />
                    <strong>Inbound Speech Stream Streamer</strong>
                  </div>
                  {isLiveStreaming && (
                    <span className="live-indicator-chip">
                      <span className="dot-red"></span> Listening to acoustic
                      stream...
                    </span>
                  )}
                </div>
                <textarea
                  rows={4}
                  placeholder="Live speech tokens or pasted call transcript will appear here in real-time..."
                  value={liveTranscript}
                  onChange={(e) => setLiveTranscript(e.target.value)}
                />
              </div>
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* MODULE 4: FORENSIC HISTORY & AUDIT REPORTS */}
        {/* ========================================================================= */}
        {activeTab === "history" && (
          <div className="tab-pane-container">
            <div className="history-toolbar-card">
              <div className="search-box">
                <Search size={16} />
                <input
                  type="text"
                  placeholder="Search by title, caller number, or carrier..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                />
              </div>

              <div className="filter-group">
                <label>FILTER BY RISK:</label>
                <select
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                >
                  <option value="ALL">All Risk Levels</option>
                  <option value="CRITICAL">Critical Vishing</option>
                  <option value="HIGH">High Risk</option>
                  <option value="MEDIUM">Medium Suspicious</option>
                  <option value="CLEAN">Clean / Authentic</option>
                </select>
                <button
                  type="button"
                  className="btn-refresh-history"
                  onClick={fetchConversations}
                >
                  <RefreshCw size={14} /> Refresh
                </button>
              </div>
            </div>

            {/* CONVERSATIONS TABLE */}
            <div className="history-table-container">
              <table className="voice-dossier-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>RECORDING DOSSIER</th>
                    <th>SOURCE</th>
                    <th>CALLER / CARRIER</th>
                    <th>RISK LEVEL</th>
                    <th>SCORE</th>
                    <th>DATE / TIME</th>
                    <th>ACTIONS</th>
                  </tr>
                </thead>
                <tbody>
                  {conversations
                    .filter((c) => {
                      if (!searchTerm) return true;
                      const q = searchTerm.toLowerCase();
                      return (
                        c.title?.toLowerCase().includes(q) ||
                        c.caller_number?.toLowerCase().includes(q) ||
                        c.caller_carrier?.toLowerCase().includes(q)
                      );
                    })
                    .map((conv) => (
                      <tr key={conv.id}>
                        <td>#{conv.id}</td>
                        <td>
                          <strong>{conv.title}</strong>
                          <small>Duration: {conv.duration}s</small>
                        </td>
                        <td>
                          <span
                            className={`source-badge badge-${conv.source_type}`}
                          >
                            {conv.source_type.replace(/_/g, " ")}
                          </span>
                        </td>
                        <td>
                          <div>{conv.caller_number || "Unknown"}</div>
                          <small>{conv.caller_carrier || "N/A"}</small>
                        </td>
                        <td>
                          <span
                            className={`risk-pill pill-${conv.risk_level.toLowerCase()}`}
                          >
                            {conv.risk_level}
                          </span>
                        </td>
                        <td>
                          <strong
                            style={{
                              color:
                                conv.risk_score >= 70
                                  ? "#ef4444"
                                  : conv.risk_score >= 40
                                  ? "#f59e0b"
                                  : "#10b981",
                            }}
                          >
                            {conv.risk_score}/100
                          </strong>
                        </td>
                        <td>
                          {conv.created_at
                            ? new Date(conv.created_at).toLocaleString()
                            : "N/A"}
                        </td>
                        <td>
                          <div className="action-buttons-cell">
                            <button
                              type="button"
                              className="btn-table-action btn-view"
                              onClick={() =>
                                viewFullConversationReport(conv.id)
                              }
                              title="View Full Forensic Dossier"
                            >
                              <Eye size={14} />
                            </button>
                            <button
                              type="button"
                              className="btn-table-action btn-delete"
                              onClick={() => deleteConversationRecord(conv.id)}
                              title="Delete Record"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}

                  {conversations.length === 0 && !historyLoading && (
                    <tr>
                      <td
                        colSpan={8}
                        style={{ textAlign: "center", padding: "30px", color: "#64748b" }}
                      >
                        No voice conversation records logged in forensic
                        vault yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* MODULE 5: CALLER INTEL, CONSENT GEOLOCATION & ANDROID REALITY */}
        {/* ========================================================================= */}
        {activeTab === "intel" && (
          <div className="tab-pane-container">
            {/* SUB-SECTION A: TELECOM CALLER PROFILER */}
            <div className="intel-grid">
              <div className="intel-card">
                <div className="card-header">
                  <PhoneCall size={18} style={{ color: "#ef4444" }} />
                  <h4>E.164 Telecom Caller Profiler</h4>
                </div>
                <div className="lookup-input-box">
                  <input
                    type="text"
                    placeholder="Enter phone number (+91 98250 12345 or +1 415 555 0199)"
                    value={lookupNumber}
                    onChange={(e) => setLookupNumber(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn-lookup-action"
                    disabled={isLookingUp}
                    onClick={() => handleCallerLookup()}
                  >
                    {isLookingUp ? (
                      <RefreshCw size={14} className="spin-icon" />
                    ) : (
                      "Lookup"
                    )}
                  </button>
                </div>

                {callerProfile && (
                  <div className="caller-profile-data">
                    <div className="profile-row">
                      <span>Carrier:</span>
                      <strong>{callerProfile.carrier}</strong>
                    </div>
                    <div className="profile-row">
                      <span>Geographic Circle:</span>
                      <strong>{callerProfile.location}</strong>
                    </div>
                    <div className="profile-row">
                      <span>Line Classification:</span>
                      <strong>{callerProfile.line_type}</strong>
                    </div>
                    <div className="profile-row">
                      <span>Timezone:</span>
                      <strong>{callerProfile.timezone}</strong>
                    </div>
                    <div className="profile-row">
                      <span>Reputation Tag:</span>
                      <strong
                        className={
                          callerProfile.risk_tag.includes("High") ||
                          callerProfile.risk_tag.includes("CRITICAL")
                            ? "text-red"
                            : "text-green"
                        }
                      >
                        {callerProfile.risk_tag}
                      </strong>
                    </div>

                    <div className="spam-actions-row">
                      <button
                        type="button"
                        className="btn-report-spam"
                        onClick={() => setShowSpamModal(true)}
                      >
                        <AlertTriangle size={14} /> Report as Spam / Vishing
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* SUB-SECTION B: CONSENT GEOLOCATION RADAR */}
              <div className="intel-card">
                <div className="card-header">
                  <MapPin size={18} style={{ color: "#10b981" }} />
                  <h4>Consent-Based Geolocation Radar</h4>
                </div>
                <p className="intel-info-text">
                  Allows authorized users to voluntarily share their live GPS
                  coordinates with emergency response. OpenStreetMap (OSM)
                  compliant.
                </p>

                {!hasLocationConsent ? (
                  <button
                    type="button"
                    className="btn-share-location"
                    onClick={requestLocationSharing}
                    disabled={isLocating}
                  >
                    {isLocating ? (
                      <>
                        <RefreshCw size={14} className="spin-icon" /> Acquiring
                        Satellites...
                      </>
                    ) : (
                      <>
                        <MapPin size={14} /> Share My GPS Location (With Consent)
                      </>
                    )}
                  </button>
                ) : (
                  <div className="location-active-box">
                    <div className="loc-status-row">
                      <span className="dot-green"></span>
                      <strong>Location Active:</strong>{" "}
                      {userLocation?.lat.toFixed(4)},{" "}
                      {userLocation?.lng.toFixed(4)} (Accuracy: ~
                      {Math.round(userLocation?.accuracy || 0)}m)
                    </div>
                    <button
                      type="button"
                      className="btn-stop-sharing"
                      onClick={stopLocationSharing}
                    >
                      Stop Sharing & Purge Coordinates
                    </button>
                  </div>
                )}

                {locationError && (
                  <div className="loc-error-text">{locationError}</div>
                )}

                {/* LEAFLET MAP CONTAINER */}
                <div
                  ref={mapContainerRef}
                  className="osm-map-container"
                  style={{
                    display: hasLocationConsent ? "block" : "none",
                    height: "220px",
                    marginTop: "12px",
                    borderRadius: "8px",
                  }}
                />

                <p className="telecom-truth-disclaimer">
                  <Info size={13} />
                  <strong>Telecom Privacy Reality:</strong> Mobile phone numbers
                  do NOT broadcast live GPS to third parties. Tower triangulation
                  is restricted to law enforcement with legal warrants.
                </p>
              </div>
            </div>

            {/* SUB-SECTION C: ANDROID INTEGRATION MATRIX */}
            {androidMatrix && (
              <div className="android-matrix-card">
                <div className="card-header">
                  <Smartphone size={18} style={{ color: "#38bdf8" }} />
                  <h4>
                    Android Telephony Integration & Operating System Boundaries
                  </h4>
                </div>

                <div className="android-restriction-banner">
                  <AlertTriangle size={18} />
                  <div>
                    <strong>
                      Cellular Downlink/Uplink Interception:{" "}
                      {
                        androidMatrix.cellular_downlink_uplink_recording
                          .status
                      }
                    </strong>
                    <p>
                      {
                        androidMatrix.cellular_downlink_uplink_recording
                          .technical_reason
                      }
                    </p>
                  </div>
                </div>

                <div className="matrix-features-grid">
                  {androidMatrix.supported_features.map((feat, i) => (
                    <div key={i} className="matrix-feature-card">
                      <div className="feat-header">
                        <CheckCircle size={15} style={{ color: "#10b981" }} />
                        <strong>{feat.feature}</strong>
                        <span className="status-tag">{feat.status}</span>
                      </div>
                      <small className="api-tag">API: {feat.api}</small>
                      <p>{feat.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ========================================================================= */}
        {/* DOSSIER REPORT MODAL */}
        {/* ========================================================================= */}
        {isReportModalOpen && selectedConversation && (
          <div className="modal-backdrop" onClick={() => setIsReportModalOpen(false)}>
            <div
              className="dossier-modal"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="modal-header">
                <div>
                  <span className="modal-tag">FORENSIC SECURITY DOSSIER</span>
                  <h3>{selectedConversation.title}</h3>
                </div>
                <button
                  type="button"
                  className="btn-close-modal"
                  onClick={() => setIsReportModalOpen(false)}
                >
                  <X size={18} />
                </button>
              </div>

              <div className="modal-body-content">
                {/* RISK INDEX SUMMARY */}
                <div className="dossier-summary-banner">
                  <div
                    className={`dossier-score-gauge gauge-${selectedConversation.risk_level.toLowerCase()}`}
                  >
                    <span>{selectedConversation.risk_score}</span>
                    <small>{selectedConversation.risk_level}</small>
                  </div>
                  <div className="dossier-meta">
                    <div className="meta-row">
                      <span>Dossier ID:</span> #{selectedConversation.id}
                    </div>
                    <div className="meta-row">
                      <span>Caller Number:</span>{" "}
                      {selectedConversation.caller_number || "Unknown"}
                    </div>
                    <div className="meta-row">
                      <span>Carrier & Circle:</span>{" "}
                      {selectedConversation.caller_carrier || "N/A"} /{" "}
                      {selectedConversation.caller_location || "N/A"}
                    </div>
                    <div className="meta-row">
                      <span>Audio Duration:</span>{" "}
                      {selectedConversation.duration} seconds
                    </div>
                  </div>
                </div>

                {/* AUTHENTICATED AUDIO PLAYBACK */}
                {selectedConversation.has_audio && (
                  <div className="modal-audio-box">
                    <label>ORIGINAL ENCRYPTED AUDIO STREAM</label>
                    <audio
                      controls
                      src={`${API_BASE}/api/voice/audio/${selectedConversation.id}`}
                      className="modal-audio-player"
                    />
                  </div>
                )}

                {/* FULL TRANSCRIPT & TIMESTAMPS */}
                <div className="modal-transcript-box">
                  <label>FORENSIC TRANSCRIPT</label>
                  <p>{selectedConversation.transcript}</p>
                </div>

                {/* TIMESTAMPTED SEGMENTS */}
                {selectedConversation.segments &&
                  selectedConversation.segments.length > 0 && (
                    <div className="modal-segments-box">
                      <label>TIMESTAMPED CONVERSATIONAL SEGMENTS</label>
                      <div className="segments-list">
                        {selectedConversation.segments.map((seg, i) => (
                          <div key={i} className="segment-row">
                            <span className="seg-time">
                              [{seg.start_time}s - {seg.end_time}s]
                            </span>
                            <strong className="seg-speaker">
                              {seg.speaker_label}:
                            </strong>
                            <span className="seg-text">{seg.text}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                {/* DETECTED INDICATORS */}
                <div className="modal-indicators-box">
                  <label>VISHING TACTICS IDENTIFIED</label>
                  {selectedConversation.indicators?.map((ind, i) => (
                    <div
                      key={i}
                      className={`modal-ind-item ind-${ind.severity.toLowerCase()}`}
                    >
                      <div className="ind-top">
                        <strong>
                          {ind.category.replace(/_/g, " ").toUpperCase()}
                        </strong>
                        <span className="ind-severity">{ind.severity}</span>
                      </div>
                      <blockquote className="ind-quote">
                        "{ind.evidence_text}"
                      </blockquote>
                      <p>{ind.explanation}</p>
                    </div>
                  ))}
                </div>

                {/* COUNTERMEASURES */}
                <div className="modal-recommendations-box">
                  <label>RECOMMENDED PROTECTIVE ACTIONS</label>
                  <ul>
                    {selectedConversation.recommendations?.map((rec, i) => (
                      <li key={i}>{rec}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* MODAL FOOTER */}
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-export-dossier"
                  onClick={() =>
                    exportConversationReport(selectedConversation)
                  }
                >
                  <Download size={15} /> Export Security Report (.json)
                </button>
                <button
                  type="button"
                  className="btn-delete-dossier"
                  onClick={() =>
                    deleteConversationRecord(selectedConversation.id)
                  }
                >
                  <Trash2 size={15} /> Delete Record
                </button>
              </div>
            </div>
          </div>
        )}

        {/* SPAM REPORT MODAL */}
        {showSpamModal && (
          <div className="modal-backdrop" onClick={() => setShowSpamModal(false)}>
            <div
              className="spam-report-modal"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="modal-header">
                <h3>Report Number as Spam / Vishing</h3>
                <button
                  type="button"
                  className="btn-close-modal"
                  onClick={() => setShowSpamModal(false)}
                >
                  <X size={16} />
                </button>
              </div>
              <div className="modal-body-content">
                <div className="form-group">
                  <label>PHONE NUMBER</label>
                  <input type="text" value={lookupNumber} disabled />
                </div>

                <div className="form-group">
                  <label>SCAM CATEGORY</label>
                  <select
                    value={spamCategory}
                    onChange={(e) => setSpamCategory(e.target.value)}
                  >
                    <option value="vishing">Coercive Vishing Call</option>
                    <option value="bank_scam">Bank / OTP Extortion</option>
                    <option value="extortion">Police / Customs Impersonation</option>
                    <option value="robocall">Automated Robocall</option>
                  </select>
                </div>

                <div className="form-group">
                  <label>EVIDENCE / INCIDENT NOTES</label>
                  <textarea
                    rows={3}
                    placeholder="Describe what the caller requested (e.g. asked for OTP, claimed to be HDFC bank)..."
                    value={spamNotes}
                    onChange={(e) => setSpamNotes(e.target.value)}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-submit-spam"
                  onClick={handleReportSpam}
                >
                  Submit to Global Vishing Ledger
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default VoiceProtection;
