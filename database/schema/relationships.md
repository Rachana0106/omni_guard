# OMNI-GUARD Database Relationships & Referential Integrity

This document outlines the entity relationships, cascade policies, and foreign key rules across OMNI-GUARD.

---

## 1. Entity-Relationship Overview

```
                      +-------------------+
                      |       users       |
                      +---------+---------+
                                |
     +--------------------------+-----------------------------+
     | 1-to-1                   | 1-to-Many                   | 1-to-Many
     v                          v                             v
+----+-------------+     +------+-----------+          +-------+-----------+
|  user_settings   |     |  security_scans  |          |   notifications   |
| (ON DELETE CASC) |     | (ON DELETE CASC) |          | (ON DELETE CASC)  |
+------------------+     +------------------+          +-------------------+
                                |
     +--------------------------+-----------------------------+
     | 1-to-Many                | 1-to-Many                   | 1-to-Many
     v                          v                             v
+----+-------------------+  +---+--------------------+  +-----+--------------+
| voice_conversations    |  |     audit_logs         |  |   consent_records  |
| (ON DELETE CASCADE)    |  | (ON DELETE SET NULL)   |  | (ON DELETE SET NULL)|
+----+-------------------+  +------------------------+  +--------------------+
     |
     +--------------------------------+
     | 1-to-Many                      | 1-to-Many
     v                                v
+----+---------------------+     +----+------------------------+
|   transcript_segments    |     |    voice_risk_indicators    |
|   (ON DELETE CASCADE)    |     |     (ON DELETE CASCADE)     |
+--------------------------+     +-----------------------------+
```

---

## 2. Foreign Key Cascade Behaviors

| Child Table | Foreign Key Column | Referenced Table | On Delete Action | Security / Integrity Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `user_settings` | `user_id` | `users(id)` | **CASCADE** | Personal settings are tightly bound to the user profile. Deleting the user purges their settings. |
| `security_scans` | `user_id` | `users(id)` | **CASCADE** | Scan telemetry belongs to the user and is erased under GDPR right-to-be-forgotten upon account deletion. |
| `notifications` | `user_id` | `users(id)` | **CASCADE** | Unread/read in-app alerts are obsolete once the user account ceases to exist. |
| `voice_conversations` | `user_id` | `users(id)` | **CASCADE** | Audio files and recordings belonging to an operator are purged with the user. |
| `transcript_segments` | `conversation_id` | `voice_conversations(id)` | **CASCADE** | Child speech-to-text segments must never exist without their parent conversation. |
| `voice_risk_indicators`| `conversation_id`| `voice_conversations(id)` | **CASCADE** | Social engineering markers must be deleted if the parent conversation is purged. |
| `audit_logs` | `actor_user_id` | `users(id)` | **SET NULL** | **CRITICAL COMPLIANCE RULE**: Audit logs are immutable historical records. Deleting a user retains the log with `actor_user_id = NULL` and preserves `actor_email`. |
| `consent_records` | `user_id` | `users(id)` | **SET NULL** | Legal consent logs are preserved for compliance auditing even if the account is deactivated. |
| `consent_records` | `conversation_id` | `voice_conversations(id)` | **SET NULL** | Retains legal consent validity if the audio file itself is scrubbed under retention policies. |
| `spam_reports` | `reporter_id` | `users(id)` | **SET NULL** | Threat intelligence remains valuable to the community even after a reporting operator leaves. |
| `security_control_audits`| `actor_id` | `users(id)` | **SET NULL** | Firewall and policy modification history must remain intact for forensic investigations. |
