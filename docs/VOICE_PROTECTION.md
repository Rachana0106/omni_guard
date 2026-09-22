# OMNI-GUARD — Voice Protection & Vishing Sentinel

**Enterprise Cybersecurity Voice & Social Engineering Defense Module**  
*Built for OMNI-GUARD Platform — 100% Free & Open-Source Software (FOSS)*

---

## 1. Executive Summary & Architectural Overview

The **OMNI-GUARD Voice Protection Sentinel** is a production-minded acoustic forensics and social engineering interception system. It protects organizations and individuals against voice phishing (vishing), authority impersonation, financial fraud, remote access trojans (RATs), and conversational coercion without relying on paid third-party APIs.

### Architecture Overview

```
[Inbound Audio Sources]
   ├── File Upload (.wav, .mp3, .m4a, .ogg, .webm)
   ├── Web Audio Microphone Studio (MediaRecorder API)
   ├── Live Dictation & Web Speech API
   └── In-App VoIP Audio Stream
            │
            ▼
[OMNI-GUARD FastAPI Backend]
   ├── MIME & Size Guard (uploads/voice/ with UUID naming)
   ├── Speech-to-Text Pipeline (SpeechRecognition & wave parser, optional faster-whisper)
   ├── Social Engineering & Vishing Classifier (Regex + Semantic Formant Patterns)
   ├── Telecom Caller Intelligence (phonenumbers E.164, Carrier Circle)
   └── SQLite Database Persistence (omni_guard.db)
            │
            ├── VoiceConversation (audio path, duration, risk score, verdict)
            ├── TranscriptSegment (timestamped conversational chunks)
            ├── VoiceRiskIndicator (severity, category, exact evidence quote)
            ├── ConsentRecord (audited microphone & geolocation consent)
            └── SpamReport (community crowd-sourced vishing numbers)
            │
            ▼
[OMNI-GUARD React Frontend]
   ├── Module 1: Audio Ingestion Studio (Drag & drop, 25MB guard, live progress)
   ├── Module 2: Microphone Studio (Waveform visualizer, timer, pause/resume, playback)
   ├── Module 3: Live Interceptor & Stream Warnings (WebSocket real-time red alerts)
   ├── Module 4: Forensic Dossier & Reports (Filterable table, detailed dossier modal)
   ├── Module 5: Caller Intel, OpenStreetMap Geolocation & Android Reality Matrix
   └── OMNI Voice AI Copilot (Contextual deepfake & fraud assistant)
```

---

## 2. Free & Open-Source Speech-to-Text (STT) Setup

OMNI-GUARD avoids vendor lock-in and credit card requirements by using a multi-tiered free local STT architecture:

1. **Python SpeechRecognition Engine**:
   - Uses `speech_recognition` with the built-in free Google Web Speech Recognition recognizer.
   - **Cost**: $0.00 / completely free.
   - **API Key**: None required.
   - **RAM Footprint**: ~40MB.
   - **Supported Format**: Standard PCM WAV (16-bit, 16kHz/44.1kHz).

2. **Optional Offline faster-whisper (CPU / Int8 Quantization)**:
   - For 100% offline environments, install `faster-whisper`:
     ```powershell
     cd backend
     .\.venv\Scripts\pip.exe install faster-whisper
     ```
   - Model size recommendation: `tiny` (~75MB) or `base` (~140MB).
   - Operates on standard laptops with 4GB to 8GB RAM without requiring a dedicated GPU.

3. **Client-Side Web Speech API**:
   - In modern browsers (Chrome, Edge, Safari), live speech recognition runs client-side with zero latency and streams interim tokens over a bi-directional WebSocket to `/ws/voice/live-transcribe`.

---

## 3. Vishing & Social Engineering Heuristic Taxonomies

OMNI-GUARD categorizes spoken deception into explainable, calibrated threat vectors:

| Category | Severity | Detection Signatures & Indicators | Risk Weight |
| :--- | :--- | :--- | :--- |
| **OTP Solicitation** | `CRITICAL` | Direct demands for OTP, 6-digit codes, PINs, CVVs, netbanking passwords | +35 |
| **Coercion & Intimidation** | `CRITICAL` | "Account blocked within 15 mins", arrest warrants, CBI/Police custody threats, electricity cutoff | +30 |
| **Remote Access Trojan (RAT)** | `CRITICAL` | Demands to install AnyDesk, TeamViewer, RustDesk, QuickSupport, or third-party APKs | +35 |
| **Bank Impersonation** | `HIGH` | Claims to represent Reserve Bank (RBI), SBI, HDFC, Chase, card fraud prevention | +25 |
| **Payment / Refund Scams** | `HIGH` | Overpayment refunds, lottery claims, QR-code payment traps, gift card demands | +25 |
| **Tech Support Fraud** | `MEDIUM` | Unsolicited computer virus claims, fake Windows Defender alerts | +20 |
| **Authority Impersonation** | `MEDIUM` | Officer, Inspector, Customs official, Narcotics bureau cues | +15 |

### Risk Score Calibration Formula
- **Base Score**: 10 (conversational baseline)
- **Multi-Tactic Escalation**: If multiple severe categories trigger simultaneously (e.g., OTP Solicitation + Account Block Threat), an additional +20 escalation weight is applied.
- **Classification Range**:
  - `0 - 24`: **CLEAN** (Authentic conversation; standard cadence)
  - `25 - 44`: **LOW** (Minor conversational anomaly)
  - `45 - 69`: **MEDIUM** (Suspicious inbound dialogue)
  - `70 - 84`: **HIGH** (High-probability social engineering)
  - `85 - 100`: **CRITICAL** (Critical vishing extortion attempt)

---

## 4. Android Telephony Integration Reality & Boundaries

### Technical & Legal Analysis of Regular SIM Cellular Calls

> [!CAUTION]
> **Important Technical Disclosure for College Demonstrations & Production Audits:**  
> A third-party Android application **cannot legally or technically capture or record both sides of an arbitrary cellular phone call on modern Android devices**.

#### Operating System Security Restrictions (Android 10+ to Android 15)
1. **AudioSource.VOICE_CALL Deprecation**:
   - In Android 10 (API 29) and above, capturing `AudioSource.VOICE_CALL` or `VOICE_DOWNLINK` requires the privileged permission `android.permission.CAPTURE_AUDIO_OUTPUT`, which is restricted to system signature apps and OEM pre-installed system apps.
2. **Google Play Accessibility Policy Prohibition**:
   - Prior to May 2022, some recorder utilities abused `AccessibilityService` to tap speaker streams. Google updated its developer policies to strictly ban this practice; third-party apps attempting this are immediately banned.
3. **Hardware Baseband Isolation**:
   - In Qualcomm Snapdragon and MediaTek SoC architectures, cellular downlink voice audio is routed directly from the cellular baseband DSP to the audio codec hardware without passing through userspace ALSA or Android's AudioFlinger.

### What OMNI-GUARD DOES Support on Android
1. **Android CallScreeningService (`android.telecom.CallScreeningService`)**:
   - Intercepts incoming caller telephone numbers *before the phone rings*.
   - Queries the OMNI-GUARD fraud reputation database.
   - Silently silences or rejects verified vishing/scam numbers.
2. **Telephony State Monitoring (`TelephonyCallback` / `PhoneStateListener`)**:
   - Detects `CALL_STATE_RINGING`, `CALL_STATE_OFFHOOK`, and `CALL_STATE_IDLE`.
   - Triggers an overlay or on-screen warning card advising user vigilance.
3. **In-App VoIP & Ambient Audio Protection (`AudioRecord`)**:
   - Supported during in-app secure VoIP calls, speakerphone ambient capture, or user-initiated dictation with explicit `RECORD_AUDIO` permission.
4. **OEM Recording File Ingestion**:
   - Users can share or upload native OEM recorder files (from Samsung, Xiaomi, or Pixel call recorders where enabled) directly into OMNI-GUARD for forensic dissection.

---

## 5. Privacy, Consent & Data Retention

- **Path Traversal Protection**: Audio files are saved with random UUID filenames (`uploads/voice/{uuid}.wav`) outside the web root. Directory traversal attacks (`../`) are actively blocked with absolute root boundary verification.
- **Explicit Consent Ledger**: All microphone sessions and geolocation sharing trigger auditable entries in the `consent_records` database table.
- **No False Geolocation Claims**: OMNI-GUARD clearly documents that phone numbers alone do not reveal live GPS coordinates. The Geolocation Radar solely plots user-authorized coordinates using OpenStreetMap (OSM).
- **One-Click Data Purge**: Deleting a dossier removes the database record and scrubs the physical audio file from disk.

---

## 6. Backend API Reference

### Audio Ingestion & Analysis
- `POST /api/voice/upload`: Ingests audio file (.wav, .mp3, etc.), validates MIME/size (<25MB), executes STT, evaluates vishing heuristics, profiles caller, and persists records.
- `POST /api/voice/analyze-transcript`: Direct evaluation of typed or dictated text.
- `GET /api/voice/conversations`: Lists conversations with risk level and search filters.
- `GET /api/voice/conversation/{id}`: Retrieves full dossier with timestamped segments and indicators.
- `DELETE /api/voice/conversation/{id}`: Deletes record and purges audio file from disk.
- `GET /api/voice/audio/{id}`: Secure authenticated audio stream (`FileResponse`).
- `POST /api/voice/report/export/{id}`: Generates downloadable forensic report.

### Intelligence & Telephony
- `GET /api/voice/caller-lookup?phone={number}`: E.164 parser, carrier name, circle, and spam counts.
- `POST /api/voice/caller-report`: Records a community vishing report.
- `POST /api/voice/consent`: Records user consent grant/revocation.
- `GET /api/voice/android-status`: Returns the Android telephony integration specification matrix.
- `WebSocket /ws/voice/live-transcribe`: Bi-directional streaming WebSocket for real-time speech transcription chunks and live critical red alerts.

---

## 7. College Demonstration Checklist

Presenting OMNI-GUARD at college:

1. **Start Backend & Frontend**:
   - Backend: `uvicorn main:app --reload` (Port 8000)
   - Frontend: `npm run dev` (Port 5173)
2. **Tab 1: Audio Ingestion Studio**:
   - Select a sample audio file or drag-and-drop a WAV recording.
   - Click "Execute Secure Ingestion & Analysis".
   - Show extracted transcript, detected indicators, and calibrated risk score.
3. **Tab 2: Microphone Studio**:
   - Check the consent disclosure box.
   - Click "Start Recording", speak a test message, and watch the dynamic waveform canvas and elapsed duration timer.
   - Click "Pause", "Resume", and "Stop Recording".
   - Play the audio preview with the built-in HTML5 player.
   - Click "Dissect Audio & Save" to log it to the forensic vault.
4. **Tab 3: Live Interceptor & Stream Warnings**:
   - Click "🚨 Test Coercive Bank Vishing Call" simulation chip.
   - Highlight the **pulsating Critical Red Alert Banner** that instantly warns:  
     *"COERCIVE VISHING EXTORTION DETECTED IN LIVE CALL STREAM! Immediate Countermeasure: Do not disclose OTPs or passwords."*
   - Click "🛡️ Test Legitimate Review Call" to demonstrate clean conversational prosody.
5. **Tab 4: Forensic Dossier & Reports**:
   - Inspect the historical conversation table.
   - Click "View Full Dossier" (Eye icon) on a conversation to reveal the detailed security modal with timestamped segments, detected tactics, and countermeasures.
   - Click "Export Security Report (.json)" to show report export.
6. **Tab 5: Caller Intel & Geolocation**:
   - Type an Indian number (`+91 98250 12345`) or US number (`+1 415 555 0199`) and click "Lookup".
   - Demonstrate carrier circle resolution ("Vodafone", "India").
   - Click "Share My GPS Location (With Consent)" to display the OpenStreetMap Leaflet tracker with accuracy radius circle.
   - Click "Stop Sharing & Purge Coordinates" to demonstrate privacy respect.
   - Review the **Android Architecture Matrix** cards explaining why cellular downlink tapping is restricted on Android 10+ and how OMNI-GUARD uses `CallScreeningService`.
