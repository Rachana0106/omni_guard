# OMNI-GUARD — Database, User Management & Admin Governance Architecture

## 1. System Overview

**OMNI-GUARD** is an enterprise-grade, multi-vector autonomous cybersecurity platform designed to protect operators across four defensive perimeters:
- **Web Protection & Phishing Sentinel**: Heuristic URL dissection, homoglyph parsing, domain entropy profiling, and SSL certificate verification.
- **File Protection & Static Dissection**: Shannon entropy profiling, SHA-256 cryptographic verification, header inspection, and YARA-based static signature analysis.
- **Voice Protection & Vishing Sentinel**: Autonomous call transcription, telecommunication carrier threat profiling, NLP-based social engineering coercion analysis, and caller reputation scoring.
- **Endpoint Protection & Host Telemetry**: Real-time process monitoring, hardware resource gauges (CPU/RAM), firewall IP blacklisting, and network proxy traffic interception.

This document describes the unified relational database architecture, Role-Based Access Control (RBAC) system, strict per-user data isolation mechanisms, and executive governance console.

---

## 2. Technology Stack & Database Engine

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Primary Relational Database** | **PostgreSQL** (Production / Hosted via Supabase/Neon/Self-Hosted) | ACID-compliant relational data store with robust foreign key constraints and transactional integrity. |
| **Development Engine** | **SQLite 3.x** (Zero-configuration local development fallback) | Embedded relational database with thread-safe connection pooling and WAL mode. |
| **Object-Relational Mapper (ORM)** | **SQLAlchemy 2.0** | Type-safe declarative models, connection pooling (`pool_pre_ping=True`, `pool_size=10`), and relationship mapping. |
| **Schema Migrations** | **Alembic 1.20+** | Version-controlled database schema migrations with automated upgrade/downgrade rollbacks. |
| **Backend Framework** | **FastAPI 0.115+** | High-performance asynchronous REST API gateway. |
| **Password Cryptography** | **Argon2id (via Passlib)** | Winner of the Password Hashing Competition; memory-hard, GPU-resistant credential hashing. |
| **Token Specification** | **JWT (JSON Web Tokens via PyJWT)** | HMAC-SHA256 digitally signed bearer tokens carrying authenticated claims (`sub`, `email`, `role`, `is_admin`, `exp`). |
| **Frontend Framework** | **React 18 + Vite** | Responsive single-page application with real-time SOC cyber dashboards. |

---

## 3. Database Schema & Entity-Relationship Model

```mermaid
erDiagram
    USERS ||--o{ USER_SETTINGS : "has 1:1"
    USERS ||--o{ SECURITY_SCANS : "owns 1:N"
    USERS ||--o{ VOICE_CONVERSATIONS : "owns 1:N"
    USERS ||--o{ NOTIFICATIONS : "receives 1:N"
    USERS ||--o{ AUDIT_LOGS : "triggers 1:N"
    VOICE_CONVERSATIONS ||--o{ TRANSCRIPT_SEGMENTS : "contains 1:N"
    VOICE_CONVERSATIONS ||--o{ VOICE_RISK_INDICATORS : "triggers 1:N"

    USERS {
        int id PK
        string email UK
        string name
        string password_hash
        string role
        string role_title
        string account_status
        int is_verified
        string auth_provider
        string provider_user_id
        string phone
        string organization
        string location
        string bio
        string avatar_url
        int two_factor_enabled
        string api_token
        datetime last_login_at
        datetime created_at
        datetime updated_at
    }

    USER_SETTINGS {
        int id PK
        int user_id FK
        string theme
        string ai_depth
        string ai_model
        int auto_quarantine
        int quarantine_threshold
        int in_app_alerts
        int email_alerts
        string alert_recipient
        int audit_retention_days
        int strict_tls
        int enforce_mfa
        datetime updated_at
    }

    SECURITY_SCANS {
        int id PK
        int user_id FK
        string scan_type
        string target
        string verdict
        int risk_score
        string status
        string hash_val
        text request_metadata
        text findings
        text error_message
        datetime created_at
        datetime completed_at
    }

    AUDIT_LOGS {
        int id PK
        int actor_user_id FK
        string actor_email
        string action
        string target_type
        string target_id
        string severity
        text details
        string ip_address
        string user_agent
        datetime created_at
    }

    NOTIFICATIONS {
        int id PK
        int user_id FK
        string title
        text message
        string notification_type
        int is_read
        datetime created_at
    }
```

### Table Specifications:

#### 1. `users` Table
Stores authenticated platform operators and administrative personnel.
- **Constraints**: `email` is unique and indexed; `password_hash` stores only salted Argon2id hashes.
- **Statuses**: `active`, `suspended`, `deactivated`.
- **Roles**: `user`, `admin`, `Super Admin`, `Incident Responder`, `Security Analyst`, `Compliance Auditor`.

#### 2. `user_settings` Table
Maintains persistent individual preferences for each operator.
- Automatically provisioned upon registration.
- Controls AI threat model selection (`llama-3.3-70b-versatile`), heuristic depth, automated quarantine score thresholds, in-app and email notification flags.

#### 3. `security_scans` Table
Stores forensic telemetry results across all security vectors.
- Strict multi-tenant user ownership: every record references `user_id` as a foreign key with cascade deletion.
- Captures `scan_type` (`url`, `file`, `voice`, `endpoint`), `verdict` (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`), `risk_score` (0–100), `hash_val` (SHA-256), and raw structured JSON `findings`.

#### 4. `audit_logs` Table
Immutable security governance audit trail.
- Records user registrations, authentication successes/failures, password rotations, role escalations, account suspensions, system lockdowns, and process termination signals.
- Stores actor identity, IP address, severity level (`INFO`, `WARNING`, `SECURITY`, `CRITICAL`), and non-sensitive operational details.

#### 5. `notifications` Table
In-app alerts and notifications delivered strictly to the authorized user account.

---

## 4. User Data Isolation Architecture

Data isolation is enforced strictly on the server side:

```
[Incoming Request]
       │
       ▼
Extract Bearer Token (Authorization: Bearer <token>)
       │
       ▼
Verify JWT Signature & Expiration (PyJWT + SECRET_KEY)
       │
       ▼
Extract Subject Claim (sub = user_id)
       │
       ▼
Query Database for Active User Record
       │
       ├─ Account status == "suspended"? ──> 403 Forbidden (Blocked)
       └─ Account status == "active"
              │
              ▼
Filter Database Queries strictly by:
WHERE security_scans.user_id = current_user.id
```

### Verification Guarantee:
- When **User A** creates scans, they are assigned `user_id = User A`.
- When **User B** signs up, User B's dashboard queries `WHERE user_id = User B.id`. User B sees `0` scans, `0` threats, and an empty recent alert feed.
- User A continues to see only User A's scans.
- No user can supply an arbitrary `user_id` query parameter or body attribute to access another operator's data.

---

## 5. Role-Based Access Control (RBAC) & Admin Governance

OMNI-GUARD implements a 5-tier clearance model:

| Clearance Level | Role Name | Allowed Permissions |
| :--- | :--- | :--- |
| **Level 5 (Root)** | **Super Admin / Admin** | Platform daemon controls, user IAM management, direct password rotation, emergency lockdown, host process termination, firewall rules, cryptographic audit log export. |
| **Level 4 (Tactical)** | **Incident Responder** | Emergency SOC lockdown authority, quarantine vault override & malware isolation, forensic deep analysis, autonomous threat telemetry. |
| **Level 3 (Operational)**| **Security Analyst** | Autonomous threat scans, quarantine vault inspection, operational threat report viewing. |
| **Level 2 (Inspection)** | **Compliance Auditor** | Cryptographic audit trail export, read-only threat reports, compliance checklists. |
| **Level 1 (Standard)** | **Standard Operator / User** | Autonomous threat scans, personal quarantine vault, user profile & settings. |

### Administrative Safeguards:
1. **Server-Side Enforcement**: Endpoints under `/api/admin/*` require the `require_admin` FastAPI dependency. Unprivileged tokens receive `403 Forbidden`.
2. **Last-Admin Protection**: The system prevents an administrator from deleting, suspending, or demoting the last active administrator account in the database.
3. **Self-Harm Prevention**: Administrators cannot suspend or delete their own active account.
4. **Audit Trail**: Every administrative action is automatically committed to the `audit_logs` table with the actor's identity and timestamp.

---

## 6. REST API Endpoints Reference

### Authentication Endpoints
- `POST /auth/signup` — Registers a new user, hashes password with Argon2id, initializes settings, and returns JWT.
- `POST /auth/login` — Authenticates email/password, checks account status, updates `last_login_at`, and returns JWT.
- `POST /auth/logout` — Records logout event in audit log.
- `GET /auth/me` — Returns the authenticated user's profile and theme from database.
- `POST /auth/demo` — Provisions or authenticates an isolated demo operator session with real JWT credentials.

### User & Dashboard Endpoints
- `GET /api/dashboard/summary` — Returns user-isolated telemetry statistics (`totalScans`, `threatsDetected`, `recentAlerts`).
- `GET /api/history` — Returns chronological scan audit history filtered strictly by `current_user.id`.
- `GET /api/settings` — Returns user operational configurations from `user_settings` table.
- `POST /api/settings` — Updates operational configurations in database for the authenticated user.
- `GET /api/profile` — Retrieves complete operator profile.
- `POST /api/profile/update` — Updates operator profile fields with validation and ownership enforcement.
- `POST /api/profile/change-password` — Validates current password and updates hash with complexity enforcement.

### Administrative Governance Endpoints
- `POST /api/admin/verify-access` — Challenges administrator password and issues Level 5 verified admin JWT token.
- `GET /api/admin/users` — Returns list of all registered operators with database-backed roles and account statuses.
- `GET /api/admin/users/{user_id}` — Returns permitted profile and scan history for a specific operator.
- `POST /api/admin/user/create` — Directly provisions a new operator account with assigned clearance role.
- `POST /api/admin/user/reset-password` — Directly assigns a new password for any operator.
- `DELETE /api/admin/user/{user_id}` — Permanently deletes an operator account (with last-admin protection).
- `POST /api/admin/user/role` — Reassigns clearance tier and rights for an operator.
- `POST /api/admin/user/status` — Toggles an account between `Active` and `Suspended`.
- `GET /api/admin/metrics` — Returns verified database metrics (total users, active, suspended, scan distribution).
- `GET /api/admin/governance-audit` — Returns chronological audit logs from `audit_logs` table.
- `POST /api/admin/change-master-password` — Rotates the executive administrator master passphrase.

---

## 7. Setup & Local Development Guide

### Prerequisites:
- Python 3.10+ (with virtual environment in `backend/.venv`)
- Node.js 18+ and npm (for `frontend/`)
- Optional for production: PostgreSQL 14+ (Local dev runs out of the box with SQLite fallback)

### Step 1: Environment Configuration
Create or inspect `backend/.env`:
```ini
# Database Connection URL:
# For local SQLite development (default):
DATABASE_URL=sqlite:///./omni_guard.db

# For PostgreSQL in staging / production:
# DATABASE_URL=postgresql://omni_user:OmniSuperSecure2026!@localhost:5432/omni_guard

# Cryptographic Token Secrets:
SECRET_KEY=omni_guard_prod_secret_token_64chars_key_secure_2026_xyz
JWT_SECRET=omni_guard_prod_secret_token_64chars_key_secure_2026_xyz
ACCESS_TOKEN_EXPIRE_MINUTES=4320

# Initial Super Admin Provisioning:
ADMIN_NAME=Rachana
ADMIN_EMAIL=admin@omni-guard.local
ADMIN_PASSWORD=OmniAdmin@2026!
```

### Step 2: Database Initialization & Migrations
Run database migrations using Alembic:
```bash
cd backend
& ".\.venv\Scripts\python.exe" -m alembic upgrade head
```

### Step 3: Seed Initial Administrator
Provision the root Super Admin account:
```bash
& ".\.venv\Scripts\python.exe" seed_admin.py
```

### Step 4: Run Automated Verification Tests
Execute the 16-point automated test suite:
```bash
& ".\.venv\Scripts\python.exe" -m pytest tests/test_auth_and_isolation.py -v
```

### Step 5: Start the Backend Server
```bash
& ".\.venv\Scripts\python.exe" -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

### Step 6: Start the Frontend Application
In a separate terminal:
```bash
cd frontend
npm run dev
```
Open your browser at `http://localhost:5173`.

---

## 8. Security Review & Limitations

- **Password Storage**: Passwords are never stored in plaintext. Passlib's Argon2id implementation handles salted hashing with automatic work-factor scaling.
- **SQL Injection Prevention**: SQLAlchemy parameterized queries and ORM object bindings prevent raw string concatenation.
- **IDOR Protection**: All resource reads, updates, and deletes derive ownership strictly from the verified JWT claims (`current_user.id`), not client-submitted IDs.
- **Administrative Rate Limiting**: Administrative actions and login challenges record failure attempts in audit logs for automated intrusion detection.
- **Limitations & Future Enhancements**:
  1. Add Redis-backed token revocation / blacklisting for instantaneous logout across distributed clusters.
  2. Implement WebAuthn / FIDO2 physical security keys for hardware-backed Level 5 administrative clearance.
  3. Configure automated PostgreSQL replication with WAL archiving for disaster recovery in multi-region deployments.
