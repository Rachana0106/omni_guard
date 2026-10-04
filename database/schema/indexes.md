# OMNI-GUARD Database Indexes & Performance Optimization

This document documents the B-Tree indexes and performance constraints configured in PostgreSQL.

---

## 1. Index Strategy

Indexes in OMNI-GUARD are designed around three high-frequency access patterns:
1. **User Scoping & Per-User Data Isolation**: Filtering child records by `user_id` on dashboard load.
2. **Authentication & Identity Resolution**: Point queries on `email`, `id`, and session tokens.
3. **Audit, Filtering & Time Slicing**: Range scans on `created_at` or `timestamp` ordered descending (`DESC`).

---

## 2. Table-by-Table Index Registry

| Table | Index Name | Columns | Type / Unique | Query Optimization Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `users` | `ix_users_id` | `id` | B-Tree (PK) | Primary key lookups. |
| `users` | `ix_users_email` | `email` | B-Tree (UNIQUE) | Fast O(1) login & registration email deduplication. |
| `users` | `ix_users_role` | `role` | B-Tree | Admin vs standard user authorization filtering. |
| `users` | `ix_users_account_status` | `account_status` | B-Tree | Active vs suspended account checks. |
| `user_settings` | `ix_user_settings_id` | `id` | B-Tree (PK) | Primary key lookups. |
| `user_settings` | `ix_user_settings_user_id` | `user_id` | B-Tree (UNIQUE) | Strict 1-to-1 profile preferences resolution. |
| `security_scans` | `ix_security_scans_id` | `id` | B-Tree (PK) | Scan detail lookup. |
| `security_scans` | `ix_security_scans_user_id` | `user_id` | B-Tree | **Crucial for user data isolation**: speeds up personal history queries. |
| `security_scans` | `ix_security_scans_scan_type`| `scan_type` | B-Tree | Fast filtering by `url`, `file`, `voice`. |
| `security_scans` | `ix_security_scans_hash_val` | `hash_val` | B-Tree | Threat reputation cache lookups by SHA-256. |
| `security_scans` | `ix_security_scans_created_at`| `created_at DESC`| B-Tree | Chronological dashboard scan timeline queries. |
| `notifications` | `ix_notifications_id` | `id` | B-Tree (PK) | Primary key lookups. |
| `notifications` | `ix_notifications_user_id` | `user_id` | B-Tree | User-specific alert tray queries. |
| `notifications` | `ix_notifications_created_at`| `created_at DESC`| B-Tree | Recent notification ordering. |
| `audit_logs` | `ix_audit_logs_id` | `id` | B-Tree (PK) | Primary key lookups. |
| `audit_logs` | `ix_audit_logs_actor_email` | `actor_email` | B-Tree | Compliance operator search. |
| `audit_logs` | `ix_audit_logs_action` | `action` | B-Tree | Filter by activity category. |
| `audit_logs` | `ix_audit_logs_created_at` | `created_at DESC`| B-Tree | Forensic timeline reconstruction. |
| `voice_conversations`| `ix_voice_conv_user_id` | `user_id` | B-Tree | User call archive loading. |
| `transcript_segments`| `ix_ts_conversation_id` | `conversation_id`| B-Tree | Loading ordered transcript lines for a call. |
| `voice_risk_indicators`| `ix_vri_conversation_id`| `conversation_id`| B-Tree | Loading threat markers for audio inspection. |
| `consent_records` | `ix_consent_user_id` | `user_id` | B-Tree | User consent verification. |
| `spam_reports` | `ix_spam_phone_number` | `phone_number` | B-Tree | Phone number lookup during incoming call check. |
| `security_control_audits`| `ix_sca_timestamp` | `timestamp DESC` | B-Tree | Firewall/policy audit history stream. |
