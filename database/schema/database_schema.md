# OMNI-GUARD Database Schema Specification

This document details the PostgreSQL schema for the OMNI-GUARD cybersecurity platform.

---

## 1. Table: `users`
Root entity for user authentication, roles, and authorization.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique identifier for operator/user. |
| `name` | `VARCHAR(255)` | NOT NULL | User's full display name. |
| `email` | `VARCHAR(255)` | NOT NULL, UNIQUE, Indexed | User login email. |
| `password_hash`| `VARCHAR(255)` | NULL | Argon2id cryptographically hashed passphrase. |
| `role` | `VARCHAR(50)` | NOT NULL, DEFAULT `'user'`, Indexed | Role code (`admin`, `user`). |
| `role_title` | `VARCHAR(100)` | DEFAULT `'Security Analyst'` | Descriptive title (`Super Admin`, etc.). |
| `account_status`| `VARCHAR(50)` | NOT NULL, DEFAULT `'active'`, Indexed | Status (`active`, `suspended`, `deactivated`). |
| `is_verified` | `INTEGER` | NOT NULL, DEFAULT `1` | `1` if email is verified, `0` otherwise. |
| `auth_provider`| `VARCHAR(50)` | NOT NULL, DEFAULT `'local'` | Authentication source (`local`, `google`, `microsoft`). |
| `provider_user_id`| `VARCHAR(255)` | NULL | Remote OAuth unique user ID. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp of registration. |
| `updated_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp of last modification. |
| `last_login_at`| `TIMESTAMP` | NULL | Timestamp of last successful session creation. |
| `phone` | `VARCHAR(50)` | NULL | Contact phone number. |
| `organization` | `VARCHAR(255)` | DEFAULT `'OMNI Defense Cyber Command'` | User organizational affiliation. |
| `location` | `VARCHAR(255)` | DEFAULT `'Ahmedabad, India'` | User geographic station. |
| `bio` | `TEXT` | NULL | Operator biography or notes. |
| `avatar_url` | `VARCHAR(500)` | NULL | Profile image URL. |
| `two_factor_enabled`| `INTEGER` | NOT NULL, DEFAULT `0` | Multi-factor flag (`1`=enabled, `0`=disabled). |
| `api_token` | `VARCHAR(255)` | NULL | Developer/API service key. |

---

## 2. Table: `user_settings`
1-to-1 persistent preferences for individual users.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique settings ID. |
| `user_id` | `INTEGER` | NOT NULL, UNIQUE, FK -> `users.id` ON DELETE CASCADE | Target user account. |
| `theme` | `VARCHAR(50)` | NOT NULL, DEFAULT `'cyberpunk'` | UI color theme preference. |
| `ai_depth` | `VARCHAR(50)` | NOT NULL, DEFAULT `'technical'` | AI copilot depth mode. |
| `ai_model` | `VARCHAR(100)` | NOT NULL, DEFAULT `'llama-3.3-70b-versatile'` | Target LLM model identifier. |
| `auto_quarantine`| `INTEGER` | NOT NULL, DEFAULT `1` | Automatically quarantine threat files. |
| `quarantine_threshold`| `INTEGER`| NOT NULL, DEFAULT `75` | Risk score threshold (0-100). |
| `in_app_alerts` | `INTEGER` | NOT NULL, DEFAULT `1` | In-app push notification toggle. |
| `email_alerts` | `INTEGER` | NOT NULL, DEFAULT `1` | Email alert notification toggle. |
| `alert_recipient`| `VARCHAR(255)`| NULL | Override alert destination email. |
| `audit_retention_days`| `INTEGER`| NOT NULL, DEFAULT `90` | Number of days to retain audit logs. |
| `strict_tls` | `INTEGER` | NOT NULL, DEFAULT `1` | Enforce strict SSL/TLS certificates. |
| `enforce_mfa` | `INTEGER` | NOT NULL, DEFAULT `0` | Mandatory MFA challenge toggle. |
| `updated_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp of last preference update. |

---

## 3. Table: `security_scans`
Detailed records of Web Protection, File Protection, and Endpoint scans.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique scan record ID. |
| `user_id` | `INTEGER` | NOT NULL, FK -> `users.id` ON DELETE CASCADE, Indexed | Owner of the scan request. |
| `scan_type` | `VARCHAR(50)` | NOT NULL, Indexed | Type (`url`, `file`, `voice`, `endpoint`). |
| `target` | `TEXT` | NOT NULL | Scanned URL, filename, or target entity. |
| `verdict` | `VARCHAR(100)` | NOT NULL | Evaluation (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`). |
| `risk_score` | `INTEGER` | NOT NULL, DEFAULT `0` | Calculated risk score (0 to 100). |
| `status` | `VARCHAR(50)` | NOT NULL, DEFAULT `'completed'` | Status (`completed`, `quarantined`, `failed`). |
| `hash_val` | `VARCHAR(255)` | NULL, Indexed | SHA-256 fingerprint for scanned files/URLs. |
| `request_metadata`| `TEXT / JSONB` | NULL | Full diagnostic request metadata. |
| `findings` | `TEXT / JSONB` | NULL | Breakdown of security heuristics & detection rules. |
| `error_message` | `TEXT` | NULL | Failure message if scan failed. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()`, Indexed | Timestamp when scan was requested. |
| `completed_at` | `TIMESTAMP` | NULL | Timestamp when scan completed. |

---

## 4. Table: `notifications`
User-scoped alerts, warnings, and system notifications.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique notification ID. |
| `user_id` | `INTEGER` | NOT NULL, FK -> `users.id` ON DELETE CASCADE, Indexed | Recipient user ID. |
| `title` | `VARCHAR(255)` | NOT NULL | Brief summary header. |
| `message` | `TEXT` | NULL | Full notification body text. |
| `notification_type`| `VARCHAR(50)`| NOT NULL, DEFAULT `'info'` | Category (`info`, `warning`, `danger`, `success`).|
| `is_read` | `INTEGER` | NOT NULL, DEFAULT `0` | `1` if acknowledged/read, `0` if unread. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()`, Indexed | Dispatch timestamp. |

---

## 5. Table: `audit_logs`
Immutable compliance and security trail for operator actions.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique audit entry ID. |
| `actor_user_id`| `INTEGER` | NULL, FK -> `users.id` ON DELETE SET NULL, Indexed | Operator ID performing the action. |
| `actor_email` | `VARCHAR(255)` | NOT NULL, Indexed | Verified email of the actor. |
| `action` | `VARCHAR(100)` | NOT NULL, Indexed | Operation performed (`USER_LOGIN`, `SCAN_RUN`, etc.). |
| `target_type` | `VARCHAR(100)` | NULL | Affected resource type (`user`, `scan`, `policy`). |
| `target_id` | `VARCHAR(255)` | NULL | Affected resource primary key. |
| `severity` | `VARCHAR(50)` | NOT NULL, DEFAULT `'INFO'` | Severity (`INFO`, `WARNING`, `SECURITY`, `CRITICAL`). |
| `details` | `TEXT` | NULL | Action metadata, diffs, or diagnostic payload. |
| `ip_address` | `VARCHAR(100)` | DEFAULT `'127.0.0.1'` | Client source IP. |
| `user_agent` | `VARCHAR(255)` | NULL | Client browser/HTTP user agent. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()`, Indexed | Creation timestamp. |

---

## 6. Table: `voice_conversations`
Call audio records, transcripts, and vishing threat assessments.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique conversation record ID. |
| `user_id` | `INTEGER` | NULL, FK -> `users.id` ON DELETE CASCADE, Indexed | Owner of the call session. |
| `title` | `VARCHAR(255)` | NOT NULL, DEFAULT `'Audio Capture'` | Session label or caller title. |
| `source_type` | `VARCHAR(50)` | NOT NULL, DEFAULT `'upload'` | Audio source (`upload`, `microphone`, `live_stream`).|
| `audio_storage_path`| `VARCHAR(500)`| NULL | Filesystem path to encrypted raw audio file. |
| `audio_format` | `VARCHAR(20)` | DEFAULT `'wav'` | Codec/container (`wav`, `mp3`, `ogg`). |
| `audio_size` | `INTEGER` | DEFAULT `0` | Size of raw audio in bytes. |
| `duration_seconds`| `DOUBLE PRECISION`| DEFAULT `0.0` | Recorded duration in seconds. |
| `language` | `VARCHAR(50)` | DEFAULT `'en'` | Detected audio language code. |
| `transcript` | `TEXT` | DEFAULT `''` | Full concatenated speech-to-text transcript. |
| `transcript_status`| `VARCHAR(50)`| NOT NULL, DEFAULT `'pending'` | Speech-to-text pipeline status. |
| `analysis_status`| `VARCHAR(50)`| NOT NULL, DEFAULT `'pending'` | Forensic analysis pipeline status. |
| `risk_level` | `VARCHAR(50)` | NOT NULL, DEFAULT `'CLEAN'` | Assessed level (`CLEAN`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| `risk_score` | `INTEGER` | DEFAULT `0` | Scam probability score (0 to 100). |
| `caller_number`| `VARCHAR(50)` | NULL | Intercepted caller telephone number. |
| `caller_carrier`| `VARCHAR(100)`| NULL | Resolved telecommunications carrier. |
| `caller_location`| `VARCHAR(255)`| NULL | Geo-IP or telephony location string. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp recorded. |
| `updated_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp updated. |

---

## 7. Table: `transcript_segments`
Time-indexed conversational snippets with speaker diarization.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique segment ID. |
| `conversation_id`| `INTEGER` | NOT NULL, FK -> `voice_conversations.id` ON DELETE CASCADE, Indexed | Parent conversation. |
| `speaker_label`| `VARCHAR(100)`| DEFAULT `'Speaker'` | Diarization tag (`Speaker 1`, `Operator`, `Target`). |
| `start_time` | `DOUBLE PRECISION`| DEFAULT `0.0` | Segment start offset in seconds. |
| `end_time` | `DOUBLE PRECISION`| DEFAULT `0.0` | Segment end offset in seconds. |
| `text` | `TEXT` | NOT NULL | Utterance transcription text. |

---

## 8. Table: `voice_risk_indicators`
Extracted social engineering evidence (e.g. OTP solicitation, urgency, bank impersonation).

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique indicator ID. |
| `conversation_id`| `INTEGER` | NOT NULL, FK -> `voice_conversations.id` ON DELETE CASCADE, Indexed | Parent conversation. |
| `category` | `VARCHAR(100)`| NOT NULL | Threat type (`bank_impersonation`, `otp_solicitation`).|
| `severity` | `VARCHAR(50)` | NOT NULL, DEFAULT `'MEDIUM'` | Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| `evidence_text`| `TEXT` | NOT NULL | Transcript quote triggering the heuristic. |
| `explanation` | `TEXT` | NOT NULL | Forensic rationale. |
| `confidence` | `DOUBLE PRECISION`| DEFAULT `0.85` | Model confidence probability. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Detection timestamp. |

---

## 9. Table: `consent_records`
Privacy compliance audit records for sensor and microphone utilization.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique consent ID. |
| `user_id` | `INTEGER` | NULL, FK -> `users.id` ON DELETE SET NULL, Indexed | Consenting user account. |
| `conversation_id`| `INTEGER` | NULL, FK -> `voice_conversations.id` ON DELETE SET NULL | Associated audio record. |
| `consent_type` | `VARCHAR(100)`| NOT NULL | Type (`microphone_recording`, `call_analysis`). |
| `status` | `VARCHAR(50)` | NOT NULL, DEFAULT `'granted'` | Status (`granted`, `revoked`). |
| `policy_version`| `VARCHAR(50)`| NOT NULL, DEFAULT `'2026.1'` | Governing terms version. |
| `recorded_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Signature timestamp. |

---

## 10. Table: `spam_reports`
Crowdsourced threat intelligence and suspected phishing/vishing numbers.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique report ID. |
| `phone_number` | `VARCHAR(50)` | NOT NULL, Indexed | Reported calling number. |
| `category` | `VARCHAR(50)` | NOT NULL, DEFAULT `'vishing'` | Category (`vishing`, `bank_scam`, `robocall`). |
| `reporter_id` | `INTEGER` | NULL, FK -> `users.id` ON DELETE SET NULL | Operator submitting the report. |
| `notes` | `TEXT` | NULL | Context or transcript excerpt. |
| `created_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Timestamp submitted. |

---

## 11. Table: `security_control_policies`
System defense parameters and enforced protection configuration.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Singleton policy ID. |
| `protection_user_toggle_allowed`| `INTEGER`| NOT NULL, DEFAULT `1` | Allow standard users to toggle protection (`0`=locked).|
| `proxy_user_toggle_allowed`| `INTEGER` | NOT NULL, DEFAULT `1` | Allow users to toggle local security proxy. |
| `protection_enforced_state`| `VARCHAR(50)`| NOT NULL, DEFAULT `'permissive'` | State (`permissive`, `enforced_on`, `enforced_off`). |
| `proxy_port` | `INTEGER` | NOT NULL, DEFAULT `8899` | Local inspection proxy listening port. |
| `proxy_host` | `VARCHAR(100)`| NOT NULL, DEFAULT `'127.0.0.1'` | Local inspection proxy interface. |
| `ssrf_protection_enabled`| `INTEGER` | NOT NULL, DEFAULT `1` | Block internal IPv4/IPv6 private ranges. |
| `policy_version`| `VARCHAR(50)`| NOT NULL, DEFAULT `'1.0.0'` | Policy revision string. |
| `updated_at` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()` | Last policy modification timestamp. |

---

## 12. Table: `security_control_audits`
Audit trail of changes made to firewall, proxy, and defense policies.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | Primary Key, Auto-increment | Unique audit ID. |
| `actor_id` | `INTEGER` | NULL, FK -> `users.id` ON DELETE SET NULL, Indexed | Actor user ID. |
| `actor_email` | `VARCHAR(255)` | NOT NULL, Indexed | Verified actor email. |
| `role` | `VARCHAR(100)` | NOT NULL, DEFAULT `'Security Analyst'` | Actor administrative role. |
| `feature` | `VARCHAR(100)` | NOT NULL | Feature changed (`system_protection`, `proxy`). |
| `action` | `VARCHAR(100)` | NOT NULL | Operation (`enable`, `disable`, `update`). |
| `result` | `VARCHAR(50)` | NOT NULL | Result (`SUCCESS`, `FAILED`, `REJECTED`). |
| `reason` | `TEXT` | NULL | Context or policy failure reason. |
| `ip_address` | `VARCHAR(100)` | DEFAULT `'127.0.0.1'` | Client IP. |
| `timestamp` | `TIMESTAMP` | NOT NULL, DEFAULT `NOW()`, Indexed | Audit event timestamp. |
