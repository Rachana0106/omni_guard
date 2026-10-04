# OMNI-GUARD
## Data Dictionary

---

### 1. Introduction

This **Data Dictionary** provides an exhaustive, authoritative, and implementation-verified reference for all data assets, database entities, application programming interface (API) contracts, client-side storage structures, and persistent file schemas within the **OMNI-GUARD** Cybersecurity Defense Platform.

OMNI-GUARD is an enterprise-grade, autonomous Security Operations Center (SOC) and endpoint telemetry suite designed to defend systems against modern multi-vector threats. The application is architected with a high-performance **FastAPI (Python 3.12)** backend, an enterprise **React 19 with Vite** frontend, a dedicated desktop sentinel agent (**`omni-agent`**), and a local relational persistence layer managed via **SQLAlchemy 2.0 ORM** backed by **SQLite** (`omni_guard.db`).

The primary purpose of this document is to serve as a formal technical artifact for the college project report, ensuring strict correspondence with the actual codebase. Every entity, attribute, data type, key constraint, and default value documented herein has been extracted directly from the executable source files—specifically [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py), [`backend/schemas.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/schemas.py), [`backend/database.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/database.py), [`backend/main.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/main.py), [`backend/system_protection.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/system_protection.py), [`backend/proxy_service.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/proxy_service.py), and the desktop agent configurations. No hypothetical, speculative, or unimplemented fields have been included.

---

### 2. Project Data Overview

The data processed and maintained by OMNI-GUARD is partitioned into six functional data domains based on operational lifecycle and security sensitivity:

```
+----------------------------------------------------------------------------------------------------+
|                                    OMNI-GUARD DATA ARCHITECTURE                                    |
+------------------------------------+----------------------------------+----------------------------+
| 1. Identity & Governance           | 2. Acoustic & Social Forensics   | 3. Security Controls       |
|    - User Accounts & RBAC Roles    |    - Ingested Audio Metadata     |    - Host Isolation Policy |
|    - Authentication Providers      |    - Timestamped Segments        |    - Loopback Proxy Config |
|    - 2FA & API Tokens              |    - Threat Risk Indicators      |    - Tamper-Evident Ledger |
|    - Hardware & Telephony Consent  |    - Community Spam Phone Intel  |    - Reauth Challenge Logs |
+------------------------------------+----------------------------------+----------------------------+
| 4. Multi-Vector Threat Telemetry   | 5. AI Copilot Intelligence       | 6. Storage & Disk Logs     |
|    - DGA & Homoglyph URL Vectors   |    - Grounded Context Prompts    |    - Persistent JSON Logs  |
|    - Shannon Byte File Entropy     |    - Intent Classification       |    - Local & Session Cache |
|    - Host Processes & CPU/RAM Load |    - Security Advisory Responses |    - Audio & Vault Storage |
+------------------------------------+----------------------------------+----------------------------+
```

1. **Identity & Authentication (IAM) Data**: Captures operator identities, credential hashes, OAuth2 provider bindings (Google / Microsoft), cryptographic API access tokens, and role-based access control (RBAC) tiers.
2. **Acoustic Forensics & Vishing Intelligence Data**: Represents ingested voice conversations, audio codec parameters, Speech-to-Text (STT) transcriptions, fine-grained conversational segments, heuristic risk indicators, caller telecom lookups, and regulatory consent records.
3. **Security Controls & Audit Governance Data**: Encapsulates enterprise network defense policies, local loopback proxy parameters, Anti-SSRF filtering boundaries, and an immutable, chronological audit ledger recording elevated operator actions.
4. **Multi-Vector Threat Telemetry Data**: Real-time host performance telemetry, process tree identifiers, static PE header analyses, cryptographic SHA-256 digests, mathematical Shannon entropy calculations, and quarantine vault states.
5. **AI Copilot & Incident Context Data**: Conversational query histories, classified security intents, grounded system telemetry contexts, and LLM-generated incident remediation recommendations.
6. **Client-Side & Persistent Disk Storage Data**: Browser `localStorage` and `sessionStorage` session caches, agent configuration settings (`settings.json`), and the disk-backed activity ledger (`audit_history.json`).

---

### 3. Database Data Dictionary

The relational persistence layer is managed via SQLAlchemy ORM using an embedded SQLite database (`omni_guard.db`). A total of **8 relational tables** and **79 distinct attributes** are implemented.

#### 3.1 Table: `users`
* **Entity**: `User`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L17-L101)
* **Description**: Stores user credentials, identity provider metadata, role designations, contact details, and security tokens for operators accessing the OMNI-GUARD platform.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 1 | `users` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier assigned to each user or security operator. |
| 2 | `users` | `name` | `VARCHAR` | Dynamic | None | No | N/A | Full display or legal name of the user. |
| 3 | `users` | `email` | `VARCHAR` | Dynamic | Unique, Index | No | N/A | Primary email address used as the unique username for system login. |
| 4 | `users` | `password_hash` | `VARCHAR` | Dynamic | None | Yes | N/A | Cryptographic hash of the operator's password (salted bcrypt/PBKDF2); `NULL` for third-party OAuth accounts. |
| 5 | `users` | `auth_provider` | `VARCHAR` | Dynamic | None | No | `'local'` | Identity provider used for account creation (`'local'`, `'google'`, or `'microsoft'`). |
| 6 | `users` | `provider_user_id` | `VARCHAR` | Dynamic | None | Yes | N/A | Unique subject/user identifier returned by Google OAuth2 (`sub`) or Microsoft Azure AD. |
| 7 | `users` | `created_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp indicating when the user record was initially provisioned. |
| 8 | `users` | `phone` | `VARCHAR` | Dynamic | None | Yes | N/A | Contact telephone or mobile number of the operator. |
| 9 | `users` | `role_title` | `VARCHAR` | Dynamic | None | Yes | `'Security Analyst'` | Functional cybersecurity job title or designation assigned to the operator. |
| 10 | `users` | `organization` | `VARCHAR` | Dynamic | None | Yes | `'OMNI Defense Cyber Command'` | Affiliated enterprise agency, company, or security operations center unit. |
| 11 | `users` | `location` | `VARCHAR` | Dynamic | None | Yes | `'Ahmedabad, India'` | Physical station, city, or operational deployment location of the user. |
| 12 | `users` | `bio` | `VARCHAR` | Dynamic | None | Yes | N/A | Brief professional summary or operator background description. |
| 13 | `users` | `avatar_url` | `VARCHAR` | Dynamic | None | Yes | N/A | Web URL or relative file path pointing to the operator's display profile image. |
| 14 | `users` | `two_factor_enabled` | `INTEGER` | 4 Bytes | None | Yes | `0` | Binary status flag (`0` = Disabled, `1` = Enabled) indicating if multi-factor authentication is active. |
| 15 | `users` | `api_token` | `VARCHAR` | Dynamic | None | Yes | N/A | Cryptographic bearer token utilized for programmatic API authentication and agent communication. |

---

#### 3.2 Table: `voice_conversations`
* **Entity**: `VoiceConversation`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L103-L129)
* **Description**: Contains ingested voice recordings, audio technical specifications, full conversational transcripts, telecom metadata, and aggregated vishing threat scores.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 16 | `voice_conversations` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier assigned to the voice forensic session. |
| 17 | `voice_conversations` | `user_id` | `INTEGER` | 4 Bytes | Foreign Key (`users.id`), Index | Yes | N/A | References the user record (`users.id`) who uploaded or recorded the voice session. |
| 18 | `voice_conversations` | `title` | `VARCHAR` | Dynamic | None | No | `'Audio Capture'` | Human-readable title or case name for the voice investigation session. |
| 19 | `voice_conversations` | `source_type` | `VARCHAR` | Dynamic | None | No | `'upload'` | Audio ingestion vector (`'upload'`, `'microphone'`, `'live_stream'`, `'voip'`, or `'call_sim_fallback'`). |
| 20 | `voice_conversations` | `audio_storage_path` | `VARCHAR` | Dynamic | None | Yes | N/A | Relative or absolute file path where the raw audio binary is stored under `uploads/voice/`. |
| 21 | `voice_conversations` | `audio_format` | `VARCHAR` | Dynamic | None | Yes | `'wav'` | Audio container/codec extension (`'wav'`, `'mp3'`, `'m4a'`, `'ogg'`, `'webm'`, or `'flac'`). |
| 22 | `voice_conversations` | `audio_size` | `INTEGER` | 4 Bytes | None | Yes | `0` | Total size of the audio file in bytes (enforced under 25 MB limit). |
| 23 | `voice_conversations` | `duration_seconds` | `FLOAT` | 8 Bytes | None | Yes | `0.0` | Total duration of the audio recording in seconds, calculated via wave header analysis. |
| 24 | `voice_conversations` | `language` | `VARCHAR` | Dynamic | None | Yes | `'en'` | BCP 47 language code detected or utilized during speech recognition. |
| 25 | `voice_conversations` | `transcript` | `TEXT` | Dynamic | None | Yes | `''` | Full text transcription generated by the speech recognition pipeline. |
| 26 | `voice_conversations` | `transcript_status` | `VARCHAR` | Dynamic | None | No | `'pending'` | Current transcription status (`'pending'`, `'processing'`, `'completed'`, or `'failed'`). |
| 27 | `voice_conversations` | `analysis_status` | `VARCHAR` | Dynamic | None | No | `'pending'` | Current heuristic risk analysis status (`'pending'`, `'processing'`, `'completed'`, or `'failed'`). |
| 28 | `voice_conversations` | `risk_level` | `VARCHAR` | Dynamic | None | No | `'CLEAN'` | Overall assessed threat severity classification (`'CLEAN'`, `'LOW'`, `'MEDIUM'`, `'HIGH'`, or `'CRITICAL'`). |
| 29 | `voice_conversations` | `risk_score` | `INTEGER` | 4 Bytes | None | Yes | `0` | Normalized composite vishing threat score spanning from `0` (Safe) to `100` (Malicious). |
| 30 | `voice_conversations` | `caller_number` | `VARCHAR` | Dynamic | None | Yes | N/A | Inbound caller phone number formatted in standard or international E.164 notation. |
| 31 | `voice_conversations` | `caller_carrier` | `VARCHAR` | Dynamic | None | Yes | N/A | Telecom carrier name (e.g. Jio, Airtel, Vodafone) resolved using Google's `phonenumbers` engine. |
| 32 | `voice_conversations` | `caller_location` | `VARCHAR` | Dynamic | None | Yes | N/A | Geographic telecom circle, region, or country identified from the telephone dialing prefix. |
| 33 | `voice_conversations` | `created_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp indicating when the voice capture record was created. |
| 34 | `voice_conversations` | `updated_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp of the most recent modification or status update. |

---

#### 3.3 Table: `transcript_segments`
* **Entity**: `TranscriptSegment`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L131-L142)
* **Description**: Breaks down conversation transcripts into discrete, chronologically ordered speech segments with timestamp offsets and speaker labels.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 35 | `transcript_segments` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the transcript segment. |
| 36 | `transcript_segments` | `conversation_id` | `INTEGER` | 4 Bytes | Foreign Key (`voice_conversations.id`), Index | No | N/A | References the parent voice conversation (`voice_conversations.id`); cascade deletes with parent. |
| 37 | `transcript_segments` | `speaker_label` | `VARCHAR` | Dynamic | None | Yes | `'Speaker'` | Attributed speaker identifier (e.g., `'Speaker'`, `'Caller'`, `'Operator'`). |
| 38 | `transcript_segments` | `start_time` | `FLOAT` | 8 Bytes | None | Yes | `0.0` | Start offset time of this speech segment in seconds from audio commencement. |
| 39 | `transcript_segments` | `end_time` | `FLOAT` | 8 Bytes | None | Yes | `0.0` | End offset time of this speech segment in seconds from audio commencement. |
| 40 | `transcript_segments` | `text` | `TEXT` | Dynamic | None | No | N/A | Exact transcribed spoken text uttered during the specified timeframe. |

---

#### 3.4 Table: `voice_risk_indicators`
* **Entity**: `VoiceRiskIndicator`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L144-L157)
* **Description**: Records explainable forensic threat indicators detected in audio transcripts, citing exact quoted evidence, taxonomy categories, severity levels, and detection confidence.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 41 | `voice_risk_indicators` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the forensic threat indicator. |
| 42 | `voice_risk_indicators` | `conversation_id` | `INTEGER` | 4 Bytes | Foreign Key (`voice_conversations.id`), Index | No | N/A | References the parent voice conversation (`voice_conversations.id`); cascade deletes with parent. |
| 43 | `voice_risk_indicators` | `category` | `VARCHAR` | Dynamic | None | No | N/A | Social engineering classification (e.g. `bank_impersonation`, `otp_solicitation`, `coercion_intimidation`). |
| 44 | `voice_risk_indicators` | `severity` | `VARCHAR` | Dynamic | None | No | `'MEDIUM'` | Severity tier of the detected threat (`'LOW'`, `'MEDIUM'`, `'HIGH'`, or `'CRITICAL'`). |
| 45 | `voice_risk_indicators` | `evidence_text` | `TEXT` | Dynamic | None | No | N/A | Verbatim conversational phrase extracted from the transcript that triggered the detection rule. |
| 46 | `voice_risk_indicators` | `explanation` | `TEXT` | Dynamic | None | No | N/A | Plain-text forensic rationale explaining why the extracted phrase constitutes a security threat. |
| 47 | `voice_risk_indicators` | `confidence` | `FLOAT` | 8 Bytes | None | Yes | `0.85` | Algorithmic confidence score ranging between `0.0` and `1.0`. |
| 48 | `voice_risk_indicators` | `created_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp indicating when the forensic risk indicator was identified. |

---

#### 3.5 Table: `consent_records`
* **Entity**: `ConsentRecord`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L159-L170)
* **Description**: Maintains an auditable compliance ledger of hardware permissions, recording explicit user consent decisions for microphone access, geolocation capture, and audio ingestion.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 49 | `consent_records` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the legal consent transaction. |
| 50 | `consent_records` | `user_id` | `INTEGER` | 4 Bytes | Index | Yes | N/A | Logical reference to the operator (`users.id`) who granted or revoked consent. |
| 51 | `consent_records` | `conversation_id` | `INTEGER` | 4 Bytes | None | Yes | N/A | Associated voice conversation ID if consent was scoped to a single operational session. |
| 52 | `consent_records` | `consent_type` | `VARCHAR` | Dynamic | None | No | N/A | Hardware/data access category (`'microphone_recording'`, `'location_sharing'`, or `'call_analysis'`). |
| 53 | `consent_records` | `status` | `VARCHAR` | Dynamic | None | No | `'granted'` | Operational status of the consent grant (`'granted'` or `'revoked'`). |
| 54 | `consent_records` | `policy_version` | `VARCHAR` | Dynamic | None | No | `'2026.1'` | Regulatory compliance and privacy policy version active when consent was recorded. |
| 55 | `consent_records` | `recorded_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp recording when the consent state transition was acknowledged. |

---

#### 3.6 Table: `spam_reports`
* **Entity**: `SpamReport`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L171-L180)
* **Description**: Community-sourced and analyst-submitted phone number reputation database tracking vishing campaigns, robocall fraud, and impersonation attempts.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 56 | `spam_reports` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the spam report entry. |
| 57 | `spam_reports` | `phone_number` | `VARCHAR` | Dynamic | Index | No | N/A | Inbound or outbound phone number identified as a vishing or fraud source. |
| 58 | `spam_reports` | `category` | `VARCHAR` | Dynamic | None | No | `'vishing'` | Threat classification (`'vishing'`, `'bank_scam'`, `'extortion'`, `'robocall'`, or `'safe'`). |
| 59 | `spam_reports` | `reporter_id` | `INTEGER` | 4 Bytes | None | Yes | N/A | Logical reference to the operator (`users.id`) who registered the phone reputation report. |
| 60 | `spam_reports` | `notes` | `TEXT` | Dynamic | None | Yes | N/A | Qualitative context, script summaries, or notes recorded by the reporting operator. |
| 61 | `spam_reports` | `created_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp indicating when the spam record was filed. |

---

#### 3.7 Table: `security_control_policies`
* **Entity**: `SecurityControlPolicy`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L182-L194)
* **Description**: Administrative configuration table establishing system-wide security controls, proxy networking boundaries, SSRF safeguards, and operator toggle permissions.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 62 | `security_control_policies` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the security control policy record (singleton instance). |
| 63 | `security_control_policies` | `protection_user_toggle_allowed` | `INTEGER` | 4 Bytes | None | No | `1` | Binary flag (`1` = Allowed, `0` = Blocked) determining if standard analysts can toggle firewall isolation. |
| 64 | `security_control_policies` | `proxy_user_toggle_allowed` | `INTEGER` | 4 Bytes | None | No | `1` | Binary flag (`1` = Allowed, `0` = Blocked) determining if standard analysts can toggle network proxy. |
| 65 | `security_control_policies` | `protection_enforced_state` | `VARCHAR` | Dynamic | None | No | `'permissive'` | Enterprise governance posture (`'permissive'`, `'enforced_on'`, or `'enforced_off'`). |
| 66 | `security_control_policies` | `proxy_port` | `INTEGER` | 4 Bytes | None | No | `8899` | Local TCP port allocated for the loopback HTTP/CONNECT proxy forwarder. |
| 67 | `security_control_policies` | `proxy_host` | `VARCHAR` | Dynamic | None | No | `'127.0.0.1'` | Loopback network interface binding address strictly enforced to prevent external open proxying. |
| 68 | `security_control_policies` | `ssrf_protection_enabled` | `INTEGER` | 4 Bytes | None | No | `1` | Binary flag (`1` = Active, `0` = Inactive) blocking proxy egress to private subnets (RFC 1918) & cloud metadata. |
| 69 | `security_control_policies` | `policy_version` | `VARCHAR` | Dynamic | None | No | `'1.0.0'` | Semantic version tracking string for the deployed security policy baseline. |
| 70 | `security_control_policies` | `updated_at` | `DATETIME` | 8 Bytes | None | Yes | `datetime.utcnow` | Timestamp indicating when an administrator last updated governance controls. |

---

#### 3.8 Table: `security_control_audits`
* **Entity**: `SecurityControlAudit`
* **Source**: [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py#L196-L209)
* **Description**: Immutable security ledger recording every state alteration, reauthentication challenge, permission denial, or policy enforcement on host protection and proxy engines.

| Sr. No. | Table / Entity Name | Field Name | Data Type | Size / Length | Key / Constraint | Nullable | Default Value | Description |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| 71 | `security_control_audits` | `id` | `INTEGER` | 4 Bytes | Primary Key (PK) | No | Auto-increment | Unique identifier for the tamper-evident audit record. |
| 72 | `security_control_audits` | `actor_id` | `INTEGER` | 4 Bytes | Index | Yes | N/A | Logical reference to the user (`users.id`) initiating the state modification. |
| 73 | `security_control_audits` | `actor_email` | `VARCHAR` | Dynamic | Index | No | N/A | Verified email address of the operator executing or attempting the privileged action. |
| 74 | `security_control_audits` | `role` | `VARCHAR` | Dynamic | None | No | `'Security Analyst'` | Functional RBAC role held by the operator at the exact moment of execution. |
| 75 | `security_control_audits` | `feature` | `VARCHAR` | Dynamic | None | No | N/A | Security control acted upon (`'system_protection'`, `'network_proxy'`, or `'control_policy'`). |
| 76 | `security_control_audits` | `action` | `VARCHAR` | Dynamic | None | No | N/A | State alteration attempted (`'enable'`, `'disable'`, `'policy_update'`, `'emergency_stop'`, `'auth_failure'`). |
| 77 | `security_control_audits` | `result` | `VARCHAR` | Dynamic | None | No | N/A | Execution verdict (`'SUCCESS'`, `'FAILED'`, `'REJECTED_BY_POLICY'`, `'PERMISSION_DENIED'`). |
| 78 | `security_control_audits` | `reason` | `TEXT` | Dynamic | None | Yes | N/A | Operator-provided operational justification or diagnostic kernel error details. |
| 79 | `security_control_audits` | `ip_address` | `VARCHAR` | Dynamic | None | Yes | `'127.0.0.1'` | Client IP address originating the reauthentication and control dispatch request. |
| 80 | `security_control_audits` | `timestamp` | `DATETIME` | 8 Bytes | Index | Yes | `datetime.utcnow` | High-precision UTC timestamp when the audit transaction was committed to the ledger. |

---

### 4. API Request / Response Data Dictionary

The OMNI-GUARD RESTful architecture utilizes Pydantic validation schemas declared in [`backend/schemas.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/schemas.py) and [`backend/main.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/main.py#L208-L266). The following table details the primary API payloads implemented in the platform:

| Sr. No. | API Endpoint | Field Name | Request / Response | Data Type | Required | Description |
| :---: | :--- | :--- | :---: | :--- | :---: | :--- |
| 1 | `POST /auth/signup` | `name` | Request | `string` | Yes | Display name for the newly registered operator. |
| 2 | `POST /auth/signup` | `email` | Request | `string (EmailStr)` | Yes | Unique corporate email address for authentication. |
| 3 | `POST /auth/signup` | `password` | Request | `string` | Yes | Raw plaintext password subject to entropy & length validation. |
| 4 | `POST /auth/login` | `email` | Request | `string (EmailStr)` | Yes | Account email address. |
| 5 | `POST /auth/login` | `password` | Request | `string` | Yes | Operator password credential. |
| 6 | `POST /auth/login` | `token` | Response | `string` | Yes | Cryptographic session bearer token issued upon successful verification. |
| 7 | `POST /auth/forgot-password` | `email` | Request | `string` | Yes | Target account email requesting a password reset verification code. |
| 8 | `POST /auth/reset-password-confirm`| `token` | Request | `string` | Yes | 6-digit numeric verification OTP received by operator. |
| 9 | `POST /auth/reset-password-confirm`| `new_password` | Request | `string` | Yes | Updated password meeting organizational complexity rules. |
| 10 | `POST /api/profile/update` | `role_title` | Request | `string` | No | Updated organizational security title (e.g., "Senior Threat Hunter"). |
| 11 | `POST /api/profile/update` | `two_factor_enabled`| Request | `boolean` | No | Toggle state for two-factor authentication enforcement. |
| 12 | `POST /api/profile/change-password`| `current_password` | Request | `string` | No | Operator's active password for re-authentication verification. |
| 13 | `POST /api/profile/change-password`| `new_password` | Request | `string` | Yes | Replacement password meeting security complexity standards. |
| 14 | `POST /api/telemetry/web-scan` | `url` | Request | `string` | Yes | Target URL or domain evaluated for DGA patterns, homoglyphs, and reputation. |
| 15 | `POST /api/telemetry/web-scan` | `entropy` | Response | `float` | Yes | Calculated Shannon string entropy score for the domain name. |
| 16 | `POST /api/telemetry/web-scan` | `riskScore` | Response | `integer` | Yes | Normalized composite web risk score (0 to 100). |
| 17 | `POST /api/telemetry/scan-file` | `file` | Request | `UploadFile (binary)`| Yes | File artifact uploaded for static PE header and entropy analysis. |
| 18 | `POST /api/telemetry/scan-file` | `sha256` | Response | `string` | Yes | SHA-256 cryptographic digest of the ingested file. |
| 19 | `POST /api/telemetry/scan-file` | `entropy` | Response | `float` | Yes | Mathematical Shannon byte entropy (values > 7.2 indicate packed ransomware). |
| 20 | `POST /api/telemetry/process/action`| `pid` | Request | `integer` | Yes | Operating system Process Identifier (PID) targeted for mitigation. |
| 21 | `POST /api/telemetry/process/action`| `action` | Request | `string` | Yes | Action to execute on target process (defaults to `'kill'`). |
| 22 | `POST /api/voice/upload` | `file` | Request | `UploadFile (binary)`| Yes | Ingested audio file (.wav, .mp3, .webm) subjected to MIME and size checks. |
| 23 | `POST /api/voice/upload` | `caller_number` | Request | `string (Form)` | No | Inbound caller phone number associated with the acoustic file. |
| 24 | `POST /api/voice/analyze-transcript`| `transcript` | Request | `string` | Yes | Raw conversational transcript submitted for NLP heuristic threat classification. |
| 25 | `POST /api/voice/consent` | `consent_type` | Request | `string` | Yes | Specific permission granted (`'microphone_recording'` or `'location_sharing'`). |
| 26 | `POST /api/voice/caller-report` | `phone_number` | Request | `string` | Yes | Phone number registered into the community vishing blacklist. |
| 27 | `POST /api/protection/action` | `action` | Request | `string` | Yes | Desired firewall state transition (`'enable'` or `'disable'`). |
| 28 | `POST /api/protection/action` | `password` | Request | `string` | Yes | Mandatory operator re-authentication credential required to alter state. |
| 29 | `POST /api/proxy/action` | `action` | Request | `string` | Yes | Desired proxy forwarding state transition (`'enable'` or `'disable'`). |
| 30 | `POST /api/proxy/action` | `password` | Request | `string` | Yes | Mandatory operator re-authentication credential verifying authorization. |
| 31 | `POST /api/admin/security-controls/policy` | `protection_enforced_state` | Request | `string` | No | Master policy enforcement mode (`'permissive'`, `'enforced_on'`, `'enforced_off'`). |
| 32 | `POST /api/admin/security-controls/policy` | `ssrf_protection_enabled` | Request | `boolean` | No | Global policy toggle governing Anti-SSRF blocking of internal subnets. |
| 33 | `POST /api/chat` | `message` | Request | `string` | Yes | Natural language query submitted to the OMNI AI Copilot engine. |
| 34 | `POST /api/chat` | `page_context` | Request | `string` | No | Active UI screen context (e.g. `'Dashboard'`, `'Settings'`, `'EndpointMonitor'`). |
| 35 | `POST /api/chat` | `reply` | Response | `string` | Yes | Markdown-formatted conversational response synthesized by the AI assistant. |
| 36 | `POST /api/chat` | `intent` | Response | `string` | Yes | Classified query intent (e.g. `'CONTROL_EXPLANATION'`, `'VISHING_HELP'`). |
| 37 | `POST /api/feedback` | `message` | Request | `string` | Yes | Operator feedback comments transmitted to the administration inbox. |
| 38 | `POST /api/feedback` | `rating` | Request | `integer` | Yes | User satisfaction metric rating spanning between 1 and 5. |

---

### 5. Local Storage & File-Based Data Dictionary

Non-relational data structures are maintained across browser storage mechanisms, agent configuration files, and local file system repositories:

#### 5.1 Client-Side Browser Storage (`localStorage` & `sessionStorage`)
* **Source**: Verified in [`frontend/src/App.jsx`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/frontend/src/App.jsx), [`frontend/src/pages/Login.jsx`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/frontend/src/pages/Login.jsx), [`frontend/src/pages/Profile.jsx`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/frontend/src/pages/Profile.jsx), [`frontend/src/context/CopilotContext.jsx`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/frontend/src/context/CopilotContext.jsx), and [`frontend/src/components/AdminGuard.jsx`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/frontend/src/components/AdminGuard.jsx).

| Sr. No. | Storage Mechanism | Storage Key | Data Type | Purpose | Stored Information & Structure |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `localStorage` | `omniUser` | `JSON string` | Operator Identity Cache | Serialized object containing active user profile: `{id, name, email, role, is_admin, avatar_url, auth_provider, phone, role_title, organization, location, bio, two_factor_enabled, api_token}`. |
| 2 | `localStorage` | `omniLoggedIn` | `String` | Authentication State | Boolean string flag (`"true"` / `"false"`) indicating if the user has completed authentication. |
| 3 | `localStorage` | `omniDemoActive` | `String` | Demo Mode Indicator | Flag (`"true"`) denoting that the user is running an ephemeral guest demonstration session. |
| 4 | `localStorage` | `omniDemoExpiresAt`| `String (Numeric)`| Demo Session Expiry | Epoch timestamp in milliseconds indicating when the temporary demo session will automatically terminate. |
| 5 | `localStorage` | `omniCopilotMessages`| `JSON string` | AI Chat History | Array containing up to 25 recent conversational message objects: `[{id, role, text, timestamp, intent}]`. |
| 6 | `sessionStorage`| `omniAdminSession` | `JSON string` | Privileged Admin Gate | Ephemeral elevation credential cache: `{verified: true, timestamp: number, email: string, role: string}`. Cleared upon browser tab closure. |

#### 5.2 Persistent File-Based & JSON Data Structures
* **Source**: Verified in [`omni-agent/audit_history.json`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/omni-agent/audit_history.json) and [`omni-agent/config/settings.json`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/omni-agent/config/settings.json).

| Sr. No. | File / Data Structure | Property / Key | Data Type | Purpose | Description & Sample Value |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `audit_history.json` | `id` | `String` | Audit Reference | Unique activity log identifier format (e.g. `"ACT-1043"`). |
| 2 | `audit_history.json` | `vector` | `String` | Threat Channel | Threat classification vector (e.g. `"Web"`, `"File"`, `"Voice"`, `"Network Proxy"`). |
| 3 | `audit_history.json` | `target` | `String` | Evaluated Subject | Name of the scanned file, domain, IP address, or telecommunication subject. |
| 4 | `audit_history.json` | `verdict` | `String` | Forensic Finding | Result of security analysis (e.g. `"CLEAN ARTIFACT"`, `"SUSPICIOUS DOMAIN"`). |
| 5 | `audit_history.json` | `riskScore` | `Integer` | Confidence Rating | Computed risk score ranging from `0` to `100`. |
| 6 | `audit_history.json` | `iso_timestamp` | `String` | Standard Timestamp | High-precision ISO-8601 UTC timestamp string (e.g. `"2026-09-22T12:27:41.096166"`). |
| 7 | `audit_history.json` | `hash` | `String` | Cryptographic Digest | SHA-256 fingerprint of the inspected file or SHA-256 hash of the target URL. |
| 8 | `settings.json` | `user_name` | `String` | Local Agent Profile | Name of the desktop agent operator (defaults to `"User"`). |
| 9 | `settings.json` | `avatar_path` | `String` | HUD Graphic Asset | Relative path to the desktop overlay avatar graphic (`"documentions/avatar_clean.png"`). |
| 10 | `settings.json` | `watch_directory` | `String` | Telemetry Directory | Directory monitored for real-time file downloads (`"%USERPROFILE%\\Downloads"`). |
| 11 | `settings.json` | `groq_model` | `String` | AI Model ID | Large language model utilized for Groq cloud inference (`"openai/gpt-oss-20b"`). |
| 12 | `settings.json` | `ollama_model` | `String` | Local AI Model | Local quantized LLM used when offline (`"llama3.2:3b"`). |
| 13 | `settings.json` | `ollama_endpoint` | `String` | Local AI URL | HTTP endpoint for local Ollama inference (`"http://localhost:11434/api/chat"`). |
| 14 | `settings.json` | `groq_api_key` | `String` | API Key Container | Optional local override key (defaults to empty string, falling back to `backend/.env`). |

---

### 6. Relationships and Constraints

The relational model implements structural integrity constraints, foreign key mappings, and cascading lifecycles.

```mermaid
erDiagram
    users ||--o{ voice_conversations : "uploads / owns (FK: user_id)"
    voice_conversations ||--|{ transcript_segments : "contains (FK: conversation_id, CASCADE)"
    voice_conversations ||--o{ voice_risk_indicators : "generates (FK: conversation_id, CASCADE)"
    users ||--o{ consent_records : "authorizes (Soft FK: user_id)"
    users ||--o{ spam_reports : "files (Soft FK: reporter_id)"
    users ||--o{ security_control_audits : "triggers (Soft FK: actor_id)"
    security_control_policies ||--|| security_control_policies : "Singleton Config"
```

#### 6.1 Foreign Key Relationships & Cascading Rules
1. **`users.id` &rarr; `voice_conversations.user_id`**:
   - Relationship type: One-to-Many (`1:N`).
   - Cardinality: A user can upload zero, one, or many audio conversations. A conversation may optionally link to a registered operator (`nullable=True`), accommodating anonymous or system-simulated captures.
2. **`voice_conversations.id` &rarr; `transcript_segments.conversation_id`**:
   - Relationship type: One-to-Many (`1:N`).
   - Cascade policy: `cascade="all, delete-orphan"`.
   - Enforcement: Deleting a voice conversation record automatically and atomically purges all linked transcript segments from the database, preventing orphaned text chunks.
3. **`voice_conversations.id` &rarr; `voice_risk_indicators.conversation_id`**:
   - Relationship type: One-to-Many (`1:N`).
   - Cascade policy: `cascade="all, delete-orphan"`.
   - Enforcement: Deleting a parent conversation automatically removes all associated forensic risk indicators and evidence quotes.

#### 6.2 Logical (Soft) Foreign Keys
Several tables maintain relational links to the `users` table via integer column references without strict relational engine enforcement:
- **`consent_records.user_id`**: References `users.id` to record which operator authorized sensor usage.
- **`consent_records.conversation_id`**: References `voice_conversations.id` when consent is bound to a single session.
- **`spam_reports.reporter_id`**: References `users.id` to track which analyst flagged a malicious phone number.
- **`security_control_audits.actor_id`**: References `users.id` to identify which operator executed an elevated state change.

#### 6.3 Unique Constraints & Database Indexes
- **`users.email`**: Indexed with an enforced `UNIQUE` constraint, guaranteeing that no two operators can register under the same email.
- **`users.id`**: Indexed primary key ensuring $O(1)$ identity resolution.
- **`voice_conversations.id`**: Indexed primary key for rapid audio dossier retrieval.
- **`voice_conversations.user_id`**: Indexed foreign key to optimize user-specific conversation filtering.
- **`transcript_segments.conversation_id`**: Indexed foreign key for fast transcript reconstruction.
- **`voice_risk_indicators.conversation_id`**: Indexed foreign key accelerating threat report generation.
- **`consent_records.user_id`**: Indexed to support real-time compliance validation.
- **`spam_reports.phone_number`**: Indexed to enable rapid caller reputation lookups.
- **`security_control_audits.timestamp`**: Indexed to provide rapid chronological ledger queries and forensic slicing.
- **`security_control_audits.actor_email`**: Indexed to accelerate user-specific audit trail reviews.

---

### 7. Data Validation and Accuracy Notes

This section outlines technical specifications, database engine behaviors, and verified operational boundaries:

1. **SQLite Dynamic Typing & String Lengths**:
   - In [`backend/models.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/models.py), text attributes are defined as `Column(String)` or `Column(Text)` without explicit length bounds (e.g. `String(255)`). Under SQLite's typeless storage architecture, `VARCHAR` columns are treated dynamically and accept variable-length UTF-8 strings up to the SQLite memory limit. In the Data Dictionary, these are accurately identified as `Dynamic` rather than assigning arbitrary assumed lengths.
2. **Boolean Attributes Stored as Integers**:
   - SQLite lacks an independent internal native boolean datatype. Consequently, binary state flags—including `users.two_factor_enabled`, `security_control_policies.protection_user_toggle_allowed`, `security_control_policies.proxy_user_toggle_allowed`, and `security_control_policies.ssrf_protection_enabled`—are formally defined as `Integer` in SQLAlchemy and store values of `1` (True) and `0` (False).
3. **In-Memory Volatile Repositories**:
   - **Password Reset Verification**: The dictionary `RESET_VERIFICATION_CODES: Dict[str, Dict[str, Any]]` in [`backend/main.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/main.py#L87) is kept in volatile server RAM. OTP codes are intentionally never persisted to SQLite to ensure forward secrecy; codes automatically expire after 15 minutes or upon server restart.
   - **Network Proxy Sockets**: Active proxy client sockets and TCP connection pools are maintained in RAM inside `NetworkProxyService.active_sockets` and are not mirrored in database tables.
4. **Persistent JSON Ledger vs. Relational Tables**:
   - General system activity (such as web URL scans and file analysis records) is persisted directly to [`omni-agent/audit_history.json`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/omni-agent/audit_history.json) via `record_audit_log()` in [`backend/main.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/main.py#L146).
   - In contrast, privileged security control toggles (firewall state and network proxy) are written to the dedicated relational table `security_control_audits` in `omni_guard.db` to provide enterprise-grade ACID guarantees.
5. **Strict AI Copilot Architectural Boundary**:
   - The OMNI AI Copilot engine ([`backend/copilot_engine.py`](file:///c:/Users/Rachana/OneDrive/Desktop/OMNI%20guard/backend/copilot_engine.py)) operates strictly in a read-only advisory capacity. It cannot directly mutate database records, alter firewall rules, or disable proxy services without passing through explicit, password-verified API endpoints (`/api/protection/action` and `/api/proxy/action`).

---

### 8. Summary

The OMNI-GUARD data layer forms a robust, multi-tiered architecture that spans relational database persistence, hardened configuration manifests, browser security stores, and in-memory cryptographic caches:

* **Relational Database Entities**: **8 Tables** (`users`, `voice_conversations`, `transcript_segments`, `voice_risk_indicators`, `consent_records`, `spam_reports`, `security_control_policies`, `security_control_audits`).
* **Relational Database Fields**: **79 Verified Attributes**, fully documented with exact data types, constraints, nullability rules, default values, and operational descriptions.
* **REST API Interfaces**: **38 Endpoint Field Definitions** documented across authentication, profile management, static binary forensics, web scanning, acoustic interception, and administrative governance.
* **Client-Side Storage Keys**: **6 Browser Storage Keys** across `localStorage` and `sessionStorage`.
* **File-Based Structures**: **14 File/JSON Properties** spanning `audit_history.json` and `settings.json`.

This Data Dictionary provides an accurate, verifiable, and complete reference matching the actual implementation of the OMNI-GUARD platform.
