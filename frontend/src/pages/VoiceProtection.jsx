import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import {
  Mic2,
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  UploadCloud,
  FileAudio,
  FileText,
  AlertTriangle,
  CheckCircle,
  Trash2,
  RefreshCw,
  Clock,
  X,
  ExternalLink,
  Square,
  Phone,
} from "lucide-react";
import "./VoiceProtection.css";
import { API_BASE, getAuthHeaders } from "../services/api";
import { usePageCopilotContext } from "../context/CopilotContext";
import Pagination from "../components/Pagination";

function VoiceProtection() {
  const navigate = useNavigate();

  // Input mode: "upload" | "mic" | "transcript"
  const [inputMode, setInputMode] = useState("upload");

  // Module operational status
  const [moduleStatus, setModuleStatus] = useState({
    status: "Checking...",
    stt_available: null,
  });

  // Shared UI states
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [analysisResult, setAnalysisResult] = useState(null);

  // 1. Audio Upload state
  const [uploadedFile, setUploadedFile] = useState(null);
  const [uploadLanguage, setUploadLanguage] = useState("en-IN");
  const [uploadCallerId, setUploadCallerId] = useState("");
  const fileInputRef = useRef(null);

  // 2. Microphone Recording state
  const [isRecording, setIsRecording] = useState(false);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const [recordedBlob, setRecordedBlob] = useState(null);
  const [micCallerId, setMicCallerId] = useState("");
  const mediaRecorderRef = useRef(null);
  const audioChunksRef = useRef([]);
  const recordTimerRef = useRef(null);
  const mediaStreamRef = useRef(null);

  // 3. Transcript Text state
  const [transcriptText, setTranscriptText] = useState("");
  const [transcriptCallerId, setTranscriptCallerId] = useState("");

  // 3b. Standalone Caller Phone Intelligence Lookup state
  const [phoneLookupInput, setPhoneLookupInput] = useState("");
  const [phoneLookupRegion, setPhoneLookupRegion] = useState("IN");
  const [phoneLookupLoading, setPhoneLookupLoading] = useState(false);
  const [phoneLookupError, setPhoneLookupError] = useState("");
  const [phoneLookupResult, setPhoneLookupResult] = useState(null);

  // 4. Recent Analysis History state (DB paginated)
  const [conversations, setConversations] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyTotalPages, setHistoryTotalPages] = useState(1);
  const [historySearch, setHistorySearch] = useState("");
  const [historyRiskFilter, setHistoryRiskFilter] = useState("ALL");
  const [selectedDetail, setSelectedDetail] = useState(null);

  usePageCopilotContext({
    page: "Voice & Vishing Protection",
    route: "/voice-protection",
    purpose: "Analyze call recordings, microphone notes, and transcripts for vishing indicators",
    availableActions: ["Analyze audio upload", "Record voice note", "Analyze transcript", "Review history"],
    currentInput: inputMode === "transcript" ? transcriptText.slice(0, 120) : uploadedFile?.name || null,
    currentResult: analysisResult
      ? {
        verdict: analysisResult.verdict,
        risk_level: analysisResult.risk_level,
        risk_score: analysisResult.risk_score,
      }
      : null,
    errors: errorMessage ? [errorMessage] : [],
  });

  const fetchModuleStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/voice/status`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setModuleStatus({
          status: data.status || "Operational",
          stt_available: Boolean(data.stt_available),
        });
      } else {
        setModuleStatus({ status: "Unavailable", stt_available: false });
      }
    } catch {
      setModuleStatus({ status: "Unavailable", stt_available: false });
    }
  };

  const fetchHistory = async (
    targetPage = historyPage,
    targetSize = historyPageSize,
    targetRisk = historyRiskFilter,
    targetSearch = historySearch,
  ) => {
    setHistoryLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(targetPage),
        page_size: String(targetSize),
        risk_level: targetRisk,
      });
      if (targetSearch.trim()) {
        params.set("search", targetSearch.trim());
      }
      const res = await fetch(`${API_BASE}/api/voice/conversations?${params.toString()}`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setConversations(data.conversations || []);
        setHistoryTotal(data.total ?? 0);
        setHistoryTotalPages(data.total_pages || 1);
        if (data.page && data.page !== targetPage) {
          setHistoryPage(data.page);
        }
      }
    } catch {
      // keep existing list if transient failure
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    Promise.resolve().then(() => fetchModuleStatus());
    return () => {
      if (recordTimerRef.current) clearInterval(recordTimerRef.current);
      if (mediaStreamRef.current) {
        mediaStreamRef.current.getTracks().forEach((t) => t.stop());
      }
    };
  }, []);

  useEffect(() => {
    Promise.resolve().then(() => fetchHistory(historyPage, historyPageSize, historyRiskFilter, historySearch));
  }, [historyPage, historyPageSize, historyRiskFilter, historySearch]);

  const formatDuration = (secs) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  };

  const getRiskBadgeClass = (level) => {
    const norm = (level || "CLEAN").toUpperCase();
    if (norm === "CRITICAL") return "badge-critical";
    if (norm === "HIGH") return "badge-high";
    if (norm === "MEDIUM") return "badge-medium";
    if (norm === "LOW") return "badge-low";
    return "badge-clean";
  };

  const handleStartRecording = async () => {
    setErrorMessage("");
    setRecordedBlob(null);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setErrorMessage("Microphone recording is unavailable in this browser.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      mediaStreamRef.current = stream;
      const recorder = new MediaRecorder(stream);
      mediaRecorderRef.current = recorder;
      audioChunksRef.current = [];

      recorder.ondataavailable = (evt) => {
        if (evt.data && evt.data.size > 0) {
          audioChunksRef.current.push(evt.data);
        }
      };

      recorder.onstop = () => {
        const blob = new Blob(audioChunksRef.current, { type: recorder.mimeType || "audio/webm" });
        setRecordedBlob(blob);
        stream.getTracks().forEach((t) => t.stop());
        mediaStreamRef.current = null;
      };

      recorder.start();
      setIsRecording(true);
      setRecordingSeconds(0);
      recordTimerRef.current = setInterval(() => {
        setRecordingSeconds((prev) => prev + 1);
      }, 1000);
    } catch {
      setErrorMessage("Microphone access was denied or no audio input device was found.");
    }
  };

  const handleStopRecording = () => {
    if (recordTimerRef.current) {
      clearInterval(recordTimerRef.current);
      recordTimerRef.current = null;
    }
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
      mediaRecorderRef.current.stop();
    }
    setIsRecording(false);
  };

  const fetchCallerPhoneIntel = async (rawCaller) => {
    const cleaned = (rawCaller || "").trim();
    if (!cleaned || ["unknown", "anonymous", "restricted"].includes(cleaned.toLowerCase())) {
      return null;
    }
    try {
      const res = await fetch(`${API_BASE}/api/voice/phone-intelligence/lookup`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          phone_number: cleaned,
          default_region: phoneLookupRegion || "IN",
        }),
      });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (isAnalyzing) return;
    setErrorMessage("");

    if (inputMode === "upload") {
      if (!uploadedFile) {
        setErrorMessage("Please select an audio file before running analysis.");
        return;
      }
      setIsAnalyzing(true);
      try {
        const callerVal = uploadCallerId.trim() || "Unknown";
        const formData = new FormData();
        formData.append("file", uploadedFile);
        formData.append("title", uploadedFile.name);
        formData.append("source_type", "upload");
        formData.append("caller_id", callerVal);
        formData.append("language", uploadLanguage);

        const [res, intelRes] = await Promise.all([
          fetch(`${API_BASE}/api/voice/upload`, {
            method: "POST",
            headers: getAuthHeaders(),
            body: formData,
          }),
          fetchCallerPhoneIntel(callerVal),
        ]);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || "Audio analysis failed.");
        }
        setAnalysisResult({
          ...data,
          phone_intelligence: intelRes || data.phone_intelligence || null,
        });
        setHistoryPage(1);
        fetchHistory(1, historyPageSize, historyRiskFilter, historySearch);
      } catch (err) {
        setErrorMessage(err.message || "Unable to analyze audio file.");
      } finally {
        setIsAnalyzing(false);
      }
      return;
    }

    if (inputMode === "mic") {
      if (!recordedBlob) {
        setErrorMessage("Please record an audio sample before running analysis.");
        return;
      }
      setIsAnalyzing(true);
      try {
        const callerVal = micCallerId.trim() || "Unknown";
        const ext = recordedBlob.type.includes("ogg") ? "ogg" : "webm";
        const fileObj = new File([recordedBlob], `mic_recording_${Date.now()}.${ext}`, {
          type: recordedBlob.type || "audio/webm",
        });
        const formData = new FormData();
        formData.append("file", fileObj);
        formData.append("title", `Microphone Recording (${formatDuration(recordingSeconds)})`);
        formData.append("source_type", "microphone");
        formData.append("caller_id", callerVal);
        formData.append("language", uploadLanguage);

        const [res, intelRes] = await Promise.all([
          fetch(`${API_BASE}/api/voice/upload`, {
            method: "POST",
            headers: getAuthHeaders(),
            body: formData,
          }),
          fetchCallerPhoneIntel(callerVal),
        ]);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || "Microphone recording analysis failed.");
        }
        setAnalysisResult({
          ...data,
          phone_intelligence: intelRes || data.phone_intelligence || null,
        });
        setHistoryPage(1);
        fetchHistory(1, historyPageSize, historyRiskFilter, historySearch);
      } catch (err) {
        setErrorMessage(err.message || "Unable to analyze microphone recording.");
      } finally {
        setIsAnalyzing(false);
      }
      return;
    }

    if (inputMode === "transcript") {
      const cleaned = transcriptText.trim();
      if (!cleaned) {
        setErrorMessage("Please enter or paste a call transcript to analyze.");
        return;
      }
      setIsAnalyzing(true);
      try {
        const callerVal = transcriptCallerId.trim() || "Unknown";
        const [res, intelRes] = await Promise.all([
          fetch(`${API_BASE}/api/voice/analyze-transcript`, {
            method: "POST",
            headers: getAuthHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({
              transcript: cleaned,
              caller_id: callerVal,
              title: "Transcript Evaluation",
              source_type: "transcript",
            }),
          }),
          fetchCallerPhoneIntel(callerVal),
        ]);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || "Transcript analysis failed.");
        }
        setAnalysisResult({
          ...data,
          phone_intelligence: intelRes || data.phone_intelligence || null,
        });
        setHistoryPage(1);
        fetchHistory(1, historyPageSize, historyRiskFilter, historySearch);
      } catch (err) {
        setErrorMessage(err.message || "Unable to analyze transcript.");
      } finally {
        setIsAnalyzing(false);
      }
    }
  };

  const handlePhoneLookup = async (e) => {
    e.preventDefault();
    setPhoneLookupError("");
    const trimmed = phoneLookupInput.trim();
    if (!trimmed) {
      setPhoneLookupError("Please enter a phone number to analyze.");
      setPhoneLookupResult(null);
      return;
    }
    setPhoneLookupLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/voice/phone-intelligence/lookup`, {
        method: "POST",
        headers: {
          ...getAuthHeaders(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          phone_number: trimmed,
          default_region: phoneLookupRegion || "IN",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || "Unable to analyze phone number.");
      }
      setPhoneLookupResult(data);
    } catch (err) {
      setPhoneLookupError(err.message || "Phone intelligence lookup failed.");
      setPhoneLookupResult(null);
    } finally {
      setPhoneLookupLoading(false);
    }
  };

  const handleOpenHistoryItem = async (convId) => {
    setErrorMessage("");
    try {
      const res = await fetch(`${API_BASE}/api/voice/conversation/${convId}`, {
        headers: getAuthHeaders(),
      });
      if (!res.ok) {
        throw new Error("Unable to load analysis record.");
      }
      const data = await res.json();
      setSelectedDetail(data);
    } catch (err) {
      setErrorMessage(err.message || "Failed to load conversation details.");
    }
  };

  const handleDeleteHistoryItem = async (e, convId) => {
    e.stopPropagation();
    try {
      const res = await fetch(`${API_BASE}/api/voice/conversation/${convId}`, {
        method: "DELETE",
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        setConversations((prev) => prev.filter((c) => c.id !== convId));
        if (selectedDetail?.id === convId) setSelectedDetail(null);
      }
    } catch {
      setErrorMessage("Unable to delete analysis record.");
    }
  };

  return (
    <div className="voice-page">
      <div className="voice-container">
        {/* A. PAGE HEADER */}
        <header className="voice-header">
          <div className="header-left">
            <button
              type="button"
              className="back-btn"
              onClick={() => navigate("/dashboard")}
            >
              <ArrowLeft size={16} />
              <span>Dashboard</span>
            </button>
            <div>
              <h2>Voice &amp; Vishing Protection</h2>
              <p>
                Analyze suspicious call recordings, microphone voice notes, or call transcripts for social engineering and vishing indicators.
              </p>
            </div>
          </div>

          <div className="voice-status-pill">
            <span
              className={`status-dot ${moduleStatus.status === "Operational" ? "online" : "offline"}`}
            />
            <span>Engine: {moduleStatus.status}</span>
          </div>
        </header>

        {errorMessage && (
          <div className="voice-error-banner" role="alert">
            <AlertTriangle size={16} />
            <span>{errorMessage}</span>
            <button type="button" onClick={() => setErrorMessage("")} aria-label="Dismiss error">
              <X size={14} />
            </button>
          </div>
        )}

        {/* B. MAIN ANALYSIS SECTION */}
        <section className="voice-card">
          <div className="voice-mode-bar" role="tablist" aria-label="Voice analysis input methods">
            <button
              type="button"
              role="tab"
              aria-selected={inputMode === "upload"}
              className={`mode-btn ${inputMode === "upload" ? "active" : ""}`}
              onClick={() => {
                setInputMode("upload");
                setErrorMessage("");
              }}
            >
              <UploadCloud size={15} />
              <span>Audio Upload</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={inputMode === "mic"}
              className={`mode-btn ${inputMode === "mic" ? "active" : ""}`}
              onClick={() => {
                setInputMode("mic");
                setErrorMessage("");
              }}
            >
              <Mic2 size={15} />
              <span>Microphone Recording</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={inputMode === "transcript"}
              className={`mode-btn ${inputMode === "transcript" ? "active" : ""}`}
              onClick={() => {
                setInputMode("transcript");
                setErrorMessage("");
              }}
            >
              <FileText size={15} />
              <span>Transcript Text</span>
            </button>
          </div>

          <form onSubmit={handleAnalyze} className="voice-analysis-form">
            {inputMode === "upload" && (
              <div className="input-panel">
                <div
                  className="dropzone-box"
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (e.dataTransfer.files?.[0]) {
                      setUploadedFile(e.dataTransfer.files[0]);
                      setErrorMessage("");
                    }
                  }}
                  onClick={() => fileInputRef.current?.click()}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept="audio/*,.wav,.mp3,.ogg,.webm,.m4a,.flac"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      if (e.target.files?.[0]) {
                        setUploadedFile(e.target.files[0]);
                        setErrorMessage("");
                      }
                    }}
                  />
                  <FileAudio size={28} className="dropzone-icon" />
                  {uploadedFile ? (
                    <div className="dropzone-selected">
                      <strong>{uploadedFile.name}</strong>
                      <span>{(uploadedFile.size / 1024).toFixed(1)} KB</span>
                    </div>
                  ) : (
                    <div className="dropzone-placeholder">
                      <strong>Drop an audio file here or click to browse</strong>
                      <span>Supports WAV, MP3, OGG, WEBM, M4A, FLAC</span>
                    </div>
                  )}
                </div>

                <div className="form-row-two">
                  <div className="form-field">
                    <label htmlFor="upload-caller">Caller Number (optional)</label>
                    <input
                      id="upload-caller"
                      type="text"
                      value={uploadCallerId}
                      onChange={(e) => setUploadCallerId(e.target.value)}
                      placeholder="e.g. +91 98250 12345"
                    />
                  </div>
                  <div className="form-field">
                    <label htmlFor="upload-lang">Speech Language</label>
                    <select
                      id="upload-lang"
                      value={uploadLanguage}
                      onChange={(e) => setUploadLanguage(e.target.value)}
                    >
                      <option value="en-IN">English (India)</option>
                      <option value="en-US">English (US)</option>
                      <option value="en-GB">English (UK)</option>
                      <option value="hi-IN">Hindi</option>
                    </select>
                  </div>
                </div>
              </div>
            )}

            {inputMode === "mic" && (
              <div className="input-panel">
                <div className="mic-box">
                  <div className="mic-controls">
                    {!isRecording ? (
                      <button
                        type="button"
                        className="btn-record-start"
                        onClick={handleStartRecording}
                      >
                        <Mic2 size={16} />
                        <span>{recordedBlob ? "Record Again" : "Start Recording"}</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn-record-stop"
                        onClick={handleStopRecording}
                      >
                        <Square size={15} />
                        <span>Stop Recording ({formatDuration(recordingSeconds)})</span>
                      </button>
                    )}

                    {recordedBlob && !isRecording && (
                      <span className="recorded-meta">
                        <CheckCircle size={14} />
                        Recorded {formatDuration(recordingSeconds)} ({(recordedBlob.size / 1024).toFixed(1)} KB)
                      </span>
                    )}
                  </div>
                  <p className="mic-note">
                    Records audio directly from your microphone only while active. No background call interception is performed.
                  </p>
                </div>

                <div className="form-field">
                  <label htmlFor="mic-caller">Caller Number / Label (optional)</label>
                  <input
                    id="mic-caller"
                    type="text"
                    value={micCallerId}
                    onChange={(e) => setMicCallerId(e.target.value)}
                    placeholder="e.g. Unknown Bank Caller"
                  />
                </div>
              </div>
            )}

            {inputMode === "transcript" && (
              <div className="input-panel">
                <div className="form-field">
                  <label htmlFor="transcript-input">Call Transcript</label>
                  <textarea
                    id="transcript-input"
                    rows={5}
                    value={transcriptText}
                    onChange={(e) => setTranscriptText(e.target.value)}
                    placeholder="Paste or type what the caller said (e.g., 'Your bank account will be frozen in 10 minutes, share your OTP immediately...')"
                  />
                </div>
                <div className="form-field">
                  <label htmlFor="transcript-caller">Caller Number / Label (optional)</label>
                  <input
                    id="transcript-caller"
                    type="text"
                    value={transcriptCallerId}
                    onChange={(e) => setTranscriptCallerId(e.target.value)}
                    placeholder="e.g. +1 800 555 0199"
                  />
                </div>
              </div>
            )}

            <div className="analyze-actions">
              <button
                type="submit"
                className="btn-analyze-primary"
                disabled={isAnalyzing || isRecording}
              >
                {isAnalyzing ? (
                  <>
                    <RefreshCw size={15} className="spin-icon" />
                    <span>Analyzing...</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert size={15} />
                    <span>
                      {inputMode === "upload"
                        ? "Analyze Audio"
                        : inputMode === "mic"
                          ? "Analyze Recording"
                          : "Analyze Transcript"}
                    </span>
                  </>
                )}
              </button>
            </div>
          </form>
        </section>

        {/* C. ANALYSIS RESULTS (shown only after an actual analysis) */}
        {analysisResult && (
          <section className="voice-card result-card">
            <div className="result-header">
              <div>
                <span className="section-eyebrow">ANALYSIS RESULT</span>
                <h3>{analysisResult.verdict || analysisResult.risk_level}</h3>
              </div>
              <div className="result-badges">
                <span className={`risk-badge ${getRiskBadgeClass(analysisResult.risk_level)}`}>
                  {analysisResult.risk_level}
                </span>
                <span className="score-pill">
                  Risk Score: <strong>{analysisResult.risk_score ?? 0}/100</strong>
                </span>
              </div>
            </div>

            {analysisResult.transcript && (
              <div className="result-block">
                <label>TRANSCRIPT</label>
                <p className="transcript-box">{analysisResult.transcript}</p>
              </div>
            )}

            <div className="result-block">
              <label>EXPLANATION</label>
              {analysisResult.reasons?.length > 0 ? (
                <ul className="plain-list">
                  {analysisResult.reasons.map((r, idx) => (
                    <li key={idx}>{r}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted-copy">
                  {analysisResult.risk_score >= 40
                    ? "Suspicious social engineering or coercion patterns were detected."
                    : "No significant vishing indicators were detected in this input."}
                </p>
              )}
            </div>

            <div className="result-block">
              <label>DETECTED SUSPICIOUS INDICATORS ({analysisResult.indicators?.length || 0})</label>
              {analysisResult.indicators?.length > 0 ? (
                <div className="indicators-list">
                  {analysisResult.indicators.map((ind, idx) => (
                    <div key={idx} className="indicator-item">
                      <div className="indicator-top">
                        <strong>{ind.category}</strong>
                        <span className={`risk-badge ${getRiskBadgeClass(ind.severity)}`}>
                          {ind.severity}
                        </span>
                      </div>
                      <p className="indicator-evidence">&ldquo;{ind.evidence_text}&rdquo;</p>
                      <small>{ind.explanation}</small>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="muted-copy">No suspicious indicators detected.</p>
              )}
            </div>

            <div className="result-block">
              <label>CALLER PHONE INTELLIGENCE</label>
              {analysisResult.phone_intelligence ? (
                <PhoneIntelligencePanel intel={analysisResult.phone_intelligence} />
              ) : (
                <p className="muted-copy">
                  No caller number was provided for this analysis. Enter a caller number to inspect Google libphonenumber metadata.
                </p>
              )}
            </div>

            <div className="result-block">
              <label>RECOMMENDED SAFETY ACTION</label>
              <ul className="plain-list">
                {(analysisResult.recommendations || []).map((rec, idx) => (
                  <li key={idx}>{rec}</li>
                ))}
              </ul>
            </div>

            {analysisResult.scan_id && (
              <div className="result-footer">
                <button
                  type="button"
                  className="btn-secondary-link"
                  onClick={() => navigate(`/reports/scan/${analysisResult.scan_id}`)}
                >
                  <ExternalLink size={14} />
                  <span>Open Full Scan Report</span>
                </button>
              </div>
            )}
          </section>
        )}

        {/* C2. CALLER PHONE INTELLIGENCE (GOOGLE LIBPHONENUMBER LOCAL METADATA) */}
        <section className="voice-card" data-testid="phone-intel-section">
          <div className="history-header" style={{ marginBottom: "14px" }}>
            <div>
              <h3>Caller Number Intelligence</h3>
              <p className="muted-copy" style={{ marginTop: "4px" }}>
                Local numbering metadata analysis powered by Google libphonenumber (no external lookups).
              </p>
            </div>
            <span className="score-pill">Google libphonenumber (local metadata)</span>
          </div>

          <form onSubmit={handlePhoneLookup} className="phone-lookup-form">
            <input
              type="text"
              className="voice-input"
              placeholder="Enter phone number (e.g. +919876543210, +14155550199, or 9876543210)"
              value={phoneLookupInput}
              onChange={(e) => setPhoneLookupInput(e.target.value)}
              aria-label="Phone number for Google libphonenumber lookup"
            />
            <select
              className="voice-select"
              value={phoneLookupRegion}
              onChange={(e) => setPhoneLookupRegion(e.target.value)}
              aria-label="Default region"
            >
              <option value="IN">Region: IN (+91)</option>
              <option value="US">Region: US (+1)</option>
              <option value="GB">Region: GB (+44)</option>
              <option value="AU">Region: AU (+61)</option>
              <option value="CA">Region: CA (+1)</option>
              <option value="AE">Region: AE (+971)</option>
              <option value="SG">Region: SG (+65)</option>
            </select>
            <button
              type="submit"
              className="btn-primary-voice"
              disabled={phoneLookupLoading}
              style={{ width: "auto", padding: "0 18px" }}
            >
              <Phone size={15} />
              <span>{phoneLookupLoading ? "Analyzing..." : "Analyze Number"}</span>
            </button>
          </form>

          {phoneLookupError && (
            <div className="voice-error-banner" role="alert" style={{ marginTop: "12px" }}>
              <AlertTriangle size={16} />
              <span>{phoneLookupError}</span>
            </div>
          )}

          {phoneLookupResult && (
            <div style={{ marginTop: "16px" }}>
              <PhoneIntelligencePanel intel={phoneLookupResult} />
            </div>
          )}
        </section>

        {/* D. RECENT ANALYSIS HISTORY */}
        <section className="voice-card">
          <div className="history-header" style={{ flexWrap: "wrap" }}>
            <div>
              <h3>Recent Analysis History</h3>
              <p>Saved voice and transcript evaluations for your account.</p>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <input
                type="text"
                value={historySearch}
                onChange={(e) => {
                  setHistorySearch(e.target.value);
                  setHistoryPage(1);
                }}
                placeholder="Search title, caller, text..."
                style={{
                  background: "var(--bg-main, #090b0e)",
                  border: "1px solid var(--border, rgba(255,255,255,0.12))",
                  borderRadius: "8px",
                  padding: "6px 10px",
                  color: "var(--text-primary, #e2e8f0)",
                  fontSize: "12.5px",
                }}
              />
              <select
                value={historyRiskFilter}
                onChange={(e) => {
                  setHistoryRiskFilter(e.target.value);
                  setHistoryPage(1);
                }}
                aria-label="Filter history by risk level"
                style={{
                  background: "var(--bg-main, #090b0e)",
                  border: "1px solid var(--border, rgba(255,255,255,0.12))",
                  borderRadius: "8px",
                  padding: "6px 10px",
                  color: "var(--text-primary, #e2e8f0)",
                  fontSize: "12.5px",
                }}
              >
                <option value="ALL">All Risk Levels</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
                <option value="CLEAN">Clean</option>
              </select>
              <button
                type="button"
                className="btn-refresh"
                onClick={() => fetchHistory(historyPage, historyPageSize, historyRiskFilter, historySearch)}
                disabled={historyLoading}
              >
                <RefreshCw size={14} className={historyLoading ? "spin-icon" : ""} />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          {conversations.length === 0 ? (
            <div className="empty-history">
              <ShieldCheck size={28} />
              <p>{historyLoading ? "Loading analysis history..." : "No voice or transcript analyses recorded yet."}</p>
            </div>
          ) : (
            <div className="history-list">
              {conversations.map((item) => (
                <div
                  key={item.id}
                  className="history-row"
                  onClick={() => handleOpenHistoryItem(item.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") handleOpenHistoryItem(item.id);
                  }}
                >
                  <div className="history-row-main">
                    <strong>{item.title}</strong>
                    <div className="history-meta">
                      <span>
                        <Clock size={12} />{" "}
                        {item.created_at ? new Date(item.created_at).toLocaleString() : "Unknown time"}
                      </span>
                      <span>Source: {item.source_type || "voice"}</span>
                      <span>Score: {item.risk_score ?? 0}/100</span>
                    </div>
                  </div>
                  <div className="history-row-actions">
                    <span className={`risk-badge ${getRiskBadgeClass(item.risk_level)}`}>
                      {item.risk_level || "CLEAN"}
                    </span>
                    <button
                      type="button"
                      className="btn-icon-delete"
                      onClick={(e) => handleDeleteHistoryItem(e, item.id)}
                      title="Delete record"
                      aria-label="Delete record"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <Pagination
            page={historyPage}
            pageSize={historyPageSize}
            total={historyTotal}
            totalPages={historyTotalPages}
            loading={historyLoading}
            onPageChange={(nextPage) => setHistoryPage(nextPage)}
            onPageSizeChange={(nextSize) => {
              setHistoryPageSize(nextSize);
              setHistoryPage(1);
            }}
          />
        </section>

        {/* INDIVIDUAL HISTORY DETAIL MODAL */}
        {selectedDetail && (
          <div className="voice-modal-overlay" onClick={() => setSelectedDetail(null)}>
            <div className="voice-modal" onClick={(e) => e.stopPropagation()}>
              <div className="voice-modal-header">
                <div>
                  <h3>{selectedDetail.title}</h3>
                  <small>
                    {selectedDetail.created_at
                      ? new Date(selectedDetail.created_at).toLocaleString()
                      : ""}{" "}
                    &bull; Caller: {selectedDetail.caller_number || "Unknown"}
                  </small>
                </div>
                <button
                  type="button"
                  className="btn-modal-close"
                  onClick={() => setSelectedDetail(null)}
                  aria-label="Close details"
                >
                  <X size={18} />
                </button>
              </div>

              <div className="result-badges" style={{ marginBottom: "14px" }}>
                <span className={`risk-badge ${getRiskBadgeClass(selectedDetail.risk_level)}`}>
                  {selectedDetail.risk_level}
                </span>
                <span className="score-pill">
                  Risk Score: <strong>{selectedDetail.risk_score ?? 0}/100</strong>
                </span>
              </div>

              {selectedDetail.transcript && (
                <div className="result-block">
                  <label>TRANSCRIPT</label>
                  <p className="transcript-box">{selectedDetail.transcript}</p>
                </div>
              )}

              <div className="result-block">
                <label>DETECTED INDICATORS ({selectedDetail.indicators?.length || 0})</label>
                {selectedDetail.indicators?.length > 0 ? (
                  <div className="indicators-list">
                    {selectedDetail.indicators.map((ind, idx) => (
                      <div key={idx} className="indicator-item">
                        <div className="indicator-top">
                          <strong>{ind.category}</strong>
                          <span className={`risk-badge ${getRiskBadgeClass(ind.severity)}`}>
                            {ind.severity}
                          </span>
                        </div>
                        <p className="indicator-evidence">&ldquo;{ind.evidence_text}&rdquo;</p>
                        <small>{ind.explanation}</small>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="muted-copy">No suspicious indicators detected.</p>
                )}
              </div>

              <div className="result-block">
                <label>RECOMMENDED SAFETY ACTION</label>
                <ul className="plain-list">
                  {(selectedDetail.recommendations || []).map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function PhoneIntelligencePanel({ intel }) {
  if (!intel) return null;
  const tzDisplay =
    Array.isArray(intel.time_zones) && intel.time_zones.length > 0
      ? intel.time_zones.join(", ")
      : intel.timezone || "Not available";
  const isPossible = intel.possible ?? intel.is_possible;
  const intlFmt = intel.formatted_international || intel.international_format || "Not available";

  return (
    <div className="phone-intel-panel" data-testid="phone-intel-panel">
      <div className="phone-intel-badges">
        <span className={`risk-badge ${intel.valid ? "risk-safe" : "risk-medium"}`}>
          {intel.valid ? "Valid Number" : "Invalid Number"}
        </span>
        <span className={`risk-badge ${isPossible ? "risk-safe" : "risk-high"}`}>
          {isPossible ? "Possible Format" : "Not Possible"}
        </span>
        <span className="score-pill">{intel.source || "Google libphonenumber (local metadata)"}</span>
      </div>

      {intel.raw_provider_notes && (
        <p className="phone-intel-note">{intel.raw_provider_notes}</p>
      )}

      <div className="phone-intel-grid">
        <div className="phone-intel-item">
          <span className="phone-intel-label">Submitted Number</span>
          <strong>{intel.number_submitted || "Not provided"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Normalized E.164</span>
          <strong>{intel.normalized_e164 || "Not available"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">International Format</span>
          <strong>{intlFmt}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Masked Number</span>
          <strong>{intel.masked_number || "Not available"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Country &amp; Region</span>
          <strong>
            {intel.country_name || "Not available"}
            {intel.country_code ? ` (${intel.country_code})` : ""}
          </strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Calling Code</span>
          <strong>{intel.calling_code || "Not available"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Number Type</span>
          <strong>{intel.line_type || "Unknown"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Geographic Description</span>
          <strong>{intel.geographic_description || intel.geographic_circle || "Not available"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Time Zones</span>
          <strong>{tzDisplay}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Original Carrier Allocation (Metadata)</span>
          <strong>{intel.carrier || "Not available"}</strong>
        </div>
        <div className="phone-intel-item">
          <span className="phone-intel-label">Community Spam Reports (Local DB)</span>
          <strong>{intel.community_spam_reports ?? 0}</strong>
        </div>
      </div>

      {intel.limitations_disclaimer && (
        <p className="phone-intel-disclaimer">{intel.limitations_disclaimer}</p>
      )}
    </div>
  );
}

export default VoiceProtection;
