# OMNI GUARD — COMPLETE PRODUCTION & HOSTING READINESS AUDIT

**Audit Date:** 2026-12-01  
**Project Root:** `D:\OMNI guard\OMNI guard`  
**Audit Mode:** Strict Read-Only Inspection & Non-Destructive Testing (no project source files, configurations, or database records were modified)

---

## A. Executive Summary

OMNI Guard is a feature-rich cybersecurity platform comprising a React + Vite frontend (`frontend/`), a Python + FastAPI backend (`backend/`), a SQLAlchemy + Alembic database layer (`database/`), a Chrome extension (`chrome-extension/`), and a local Windows endpoint monitoring agent (`omni-agent/`).

While core local functionality works well — **56 of 58 backend pytest tests pass**, the **Vite production bundle compiles cleanly (`1.13s`)**, and **all 37 local SQLite tables pass `PRAGMA integrity_check`** — the project is **NOT READY FOR PUBLIC HOSTING** in its current state.

Critical hosting blockers include:
1. **74 hardcoded `http://localhost:8000` URLs** across 15 frontend files (bypassing `VITE_API_BASE_URL` / `API_BASE`).
2. **Active SQLite database (`sqlite:///./omni_guard.db`)** with `ENVIRONMENT` and `STRICT_POSTGRES_MODE` unset in `backend/.env`, plus **Alembic schema drift** (`alembic check` fails) and a broken `backend/alembic.ini` pointing to a non-existent `backend/alembic/` directory.
3. **Default cryptographic secrets** (`SECRET_KEY` and `JWT_SECRET`) matching `.env.example` values in `backend/.env`.
4. **Missing Vercel SPA rewrite config** (`vercel.json` / `_redirects` absent), causing 404s on deep links (`/dashboard`, `/auth-success`, `/admin`, etc.).
5. **102 ESLint errors** (`npm run lint` fails) and **9 npm dependency vulnerabilities** (1 critical, 5 high, 3 moderate).
6. **Architectural incompatibilities with Render Free / Supabase Free**, including local-process agent management (`/api/agent/launch`, `/api/agent/stop`, `/api/agent/restart`), in-memory rate limits / verification codes, and absent WebSocket endpoints.

---

## B. Technology Stack (Verified from Manifests & Runtime)

| Layer | Expected | Actual Implemented (Verified) |
| :--- | :--- | :--- |
| **Frontend** | React + Vite | React `^19.2.8`, React DOM `^19.2.8`, React Router `^8.3.0`, Vite `^8.2.0`, Tailwind CSS `^4.3.3` (`@tailwindcss/vite`), Lucide React `^1.33.0`, ESLint `^10.8.0` |
| **Backend** | Python + FastAPI | Python `3.12.10`, FastAPI `0.141.1`, Starlette `1.6.0`, Uvicorn `0.52.4`, Gunicorn `>=23.0.0`, Pydantic `2.13.4`, Authlib `1.7.2`, Groq `1.7.0`, HTTPX `0.28.1` |
| **Database** | PostgreSQL | **SQLite (`backend/omni_guard.db`)** active locally (`DATABASE_URL=sqlite:///./omni_guard.db`). PostgreSQL drivers (`psycopg[binary]>=3.2.0`, `psycopg2-binary>=2.9.10`) are installed for production. |
| **ORM & Migrations** | SQLAlchemy + Alembic | SQLAlchemy `2.0.52`, Alembic `>=1.14.0` (authoritative scripts in `database/migrations/`, head `9d0e1f2a3b4c`) |
| **Authentication** | JWT + Argon2id | `PyJWT 2.13.0` (`HS256`, `jti` + `iat` + `exp`), `pwdlib 0.3.1` / `argon2-cffi 25.1.0`, Starlette `SessionMiddleware` for OAuth state |
| **Real-Time** | WebSockets | **Not implemented as WebSockets** (`0` `WebSocketRoute`s on `main.app`). Uses **Server-Sent Events (SSE)** at `GET /api/threats/stream` + HTTP polling (`setInterval`). |
| **Endpoint Agent** | Windows Agent | Python `omni-agent/agent.py` v`2.4.0` using `watchdog` (via `monitor.py`), `psutil`, `requests`, local `analyzer.py`, Windows Defender integration, offline JSON queue (`pending_events.json`). |

---

## C. Architecture Overview

1. **Frontend (`frontend/`)**: Single-page React 19 application served locally on `http://127.0.0.1:5174`. Uses `localStorage` (`omniToken`, `omniLoggedIn`, `omniUser`) for session persistence, `ProtectedRoute` (`App.jsx:29-57`) + `AdminGuard` (`components/AdminGuard.jsx`) for client-side route guards, and `EventSource` (`RealtimeContext.jsx:68`) for live threat notifications.
2. **Backend (`backend/`)**: Monolithic `main.py` (7,707 lines) plus 3 mounted `APIRouter`s (`malware_analysis_router`, `threat_center_router`, `email_intelligence_router`), exposing **156 OpenAPI HTTP paths**. Loads database engine/session configuration dynamically from `database/config/database_config.py` (`backend/database.py:11-36`).
3. **Database (`database/`)**: `database/config/database_config.py` reads `DATABASE_URL` and `STRICT_POSTGRES_MODE`. When `STRICT_POSTGRES_MODE=false` (default), it falls back to `sqlite:///.../backend/omni_guard.db`.
4. **Windows Agent (`omni-agent/`)**: Standalone Python daemon on Windows that monitors user folders (`Downloads`, `Desktop`, `Documents`), authenticates via `X-Agent-Key` / `X-Agent-Token` (SHA-256 hashed in `endpoint_agents`), sends heartbeats every 15s (`POST /api/agent/heartbeat`), and reports filesystem events (`POST /api/agent/events`).

---

## D. Frontend Health

| Check | Status | Details & Evidence |
| :--- | :--- | :--- |
| Dependency installation | **PASS** | `node_modules/` present and matches `frontend/package.json` |
| Production build (`npm run build`) | **PASS (Warning)** | `vite build` succeeded in `1.13s` (`dist/assets/index-BAV5F7Lg.js` = `686.87 kB` — chunk >500 kB warning) |
| Linter (`npm run lint`) | **FAIL** | `eslint .` exited with code `1`: **117 problems (102 errors, 15 warnings)** across `public/sw.js`, `App.jsx`, `AdminGuard.jsx`, `PasswordVerificationModal.jsx`, `VoiceProtection.jsx`, `WebProtection.jsx`, `urlValidator.js`, etc. |
| Production API URL config | **FAIL** | `frontend/.env` sets `VITE_API_BASE_URL=http://localhost:8000`, AND **74 `fetch` calls across 15 files hardcode `http://localhost:8000`** (`AdminPanel.jsx`: 27, `Profile.jsx`: 9, `Login.jsx`: 7, `Dashboard.jsx`: 6, `SecurityControlCards.jsx`: 4, `AdminGuard.jsx`: 3, `EndpointMonitor.jsx`: 3, `ForgotPassword.jsx`: 3, `Settings.jsx`: 3, `FileProtection.jsx`: 2, `History.jsx`: 2, `WebProtection.jsx`: 2, `CopilotContext.jsx`: 1, `Feedback.jsx`: 1, `api.js` fallback: 1). |
| SPA Routing / Vercel Rewrite | **FAIL** | Neither `frontend/vercel.json` nor `frontend/public/_redirects` exists. Direct navigation/refresh on `/dashboard`, `/auth-success`, `/admin`, etc. will 404 on Vercel. |
| Hardcoded secrets in `frontend/src` | **PASS** | No API keys (`gsk_`, `AIza`, `sk-`) or admin passwords found in `frontend/src/`. |
| Route protection | **PASS** | `ProtectedRoute` (`App.jsx:29-57`) checks `omniLoggedIn` + `omniToken`; `AdminGuard` enforces server-verified admin session. |
| Dependency security (`npm audit`) | **FAIL** | **9 vulnerabilities** reported (1 Critical, 5 High, 3 Moderate). |

---

## E. Backend Health

| Check | Status | Details & Evidence |
| :--- | :--- | :--- |
| Import & startup (`uvicorn main:app`) | **PASS** | Starts cleanly on `127.0.0.1:8000` (`Application startup complete`). Note non-fatal startup warning: `[OMNI-CORE] Warning: AIManager could not be loaded: No module named 'ai'`. |
| Router registration | **PASS** | `malware_analysis_router`, `threat_center_router`, `email_intelligence_router` all mounted on `main.app` (156 total OpenAPI paths). |
| Python dependency check (`pip check`) | **PASS** | `No broken requirements found.` |
| Middleware & CORS | **PARTIAL** | `CORSMiddleware` configured outermost; `SessionMiddleware` uses `https_only=is_production`; `security_headers_and_limits_middleware` sets `nosniff`, `DENY`, `CSP`, `HSTS` (in prod), and `no-store` on `/auth/`. However, payload limit in `main.py:435` caps **all** non-`/api/telemetry/scan-file` routes at **2 MB**, including `/api/malware-analysis/upload`, `/api/voice/upload`, and `/api/email/upload`. |
| Error handling & debug mode | **PASS** | Swagger/ReDoc/OpenAPI disabled when `ENVIRONMENT=production` (`main.py:326-328`). |
| Path dependency on `../database` | **WARN** | `backend/database.py:11-16` searches `../database/config/database_config.py`. Setting Render Root Directory to `backend/` alone will fail unless Root Directory is repo root. |

---

## F. Database Health

| Check | Status | Details & Evidence |
| :--- | :--- | :--- |
| Intended vs Actual Engine | **FAIL** | Intended: PostgreSQL. Actual local `.env`: `DATABASE_URL=sqlite:///./omni_guard.db`, `ENVIRONMENT=None`, `STRICT_POSTGRES_MODE=None`. |
| Live PostgreSQL connectivity | **BLOCKED** | No live PostgreSQL / Supabase `DATABASE_URL` configured in `backend/.env` to test against. |
| SQLite integrity (`PRAGMA integrity_check`) | **PASS** | `ok`; 37 tables present (36 SQLAlchemy model tables + `alembic_version` at `9d0e1f2a3b4c`), 729 users (includes test artifacts), 1 admin-role user, 0 duplicate emails. |
| Alembic configuration | **FAIL** | `backend/alembic.ini` (`script_location = %(here)s/alembic`) points to a **non-existent** directory (`backend/alembic/` does not exist). Authoritative config is `database/alembic.ini`. |
| Alembic schema sync (`alembic check`) | **FAIL** | `alembic -c database/alembic.ini check` exited with code `1`, detecting schema drift (missing indexes, nullability/type mismatches, and tables created via `Base.metadata.create_all` without migrations such as `oauth_handoff_codes`, `revoked_tokens`, `email_*`, etc.). |
| Foreign keys & user deletion safety | **PASS** | User-owned tables use `ondelete="CASCADE"`; `audit_logs`, `spam_reports`, `consent_records` use `ondelete="SET NULL"` (`models.py`), preventing accidental deletion of unrelated records or audit trails. |
| PgBouncer / Supabase Pooler readiness | **WARN** | `database/config/database_config.py:80-90` defaults to `DB_POOL_SIZE=15`, `DB_MAX_OVERFLOW=25` (40 connections per worker), which can exhaust Supabase Free connection limits and may hit prepared-statement issues on port `6543` unless configured for PgBouncer transaction pooling. |

---

## G. Authentication and Authorization

| Flow | Verification Method | Status | Notes |
| :--- | :--- | :--- | :--- |
| Normal Signup & Duplicate Prevention | Automated (`pytest`) | **PASS** | Password complexity validated (`validate_password`), Argon2id hashing (`pwdlib`), duplicate email returns `400`. |
| Email Verification & Resend Cooldown | Automated (`pytest`) | **PASS** | 6-digit code verification updates `is_verified=1`; single-use; resend enforces 60s cooldown (`429`). *Limitation: codes stored in-memory (`EMAIL_VERIFICATION_CODES`).* |
| Normal Login & JWT Issuance | Automated (`pytest`) | **PASS** | `HS256` JWT with `sub`, `exp` (24h), `iat`, `jti`. |
| Token Refresh & Logout Revocation | Automated (`pytest`) | **PASS** | `POST /auth/refresh` issues fresh JWT; `POST /auth/logout` persists `jti` to `revoked_tokens` table; revoked tokens rejected (`401`). |
| Forgot Password & Reset | Automated (`pytest`) | **PASS** | 3-phase flow; `/auth/reset-password-confirm` revokes all prior tokens via `user_cutoff:{user.id}` in `revoked_tokens`. *Limitation: reset codes stored in-memory.* |
| Google OAuth Initiation, State & Handoff | Automated (Mocked) + Live HTTP redirect check | **PARTIAL** | Loopback canonicalization (`127.0.0.1` -> `localhost`) and `accounts.google.com` redirect verified live; DB-backed `oauth_handoff_codes` (`sha256`, single-use, TTL) verified with mocked Google responses. **Live browser Google OAuth sign-in NOT TESTED** (Chrome `DevToolsActivePort` disabled). |
| Admin Consolidation & RBAC | Automated (`pytest`) | **PASS** | Single `admin@omni-guard.local` enforced (`test_single_admin_consolidation_and_auth` passes); non-admin users blocked from `/api/admin/*`. Two legacy test files (`test_reports.py`, `test_user_and_admin_flows.py`) still reference the removed 3-admin setup. |

---

## H. API Connectivity

- **Static Contract Audit (`audit_openapi_match.py`)**: All **35** backend API/SSE paths referenced in `frontend/src/` matched against the **156** OpenAPI paths on `main.app` (no missing backend routes or method mismatches detected for active UI calls).
- **Production Connectivity Blocker**: Because **74 frontend `fetch` calls hardcode `http://localhost:8000`**, frontend-to-backend connectivity will **fail completely** when hosted on Vercel + Render unless refactored to use `API_BASE` (`import.meta.env.VITE_API_BASE_URL`).

---

## I. WebSocket Health

- **Status:** **FAIL / NOT IMPLEMENTED (Replaced by SSE)**
- `main.app` has **0 `WebSocketRoute`s** (the `WebSocket, WebSocketDisconnect` imports in `main.py:26` are unused).
- Live notifications instead use **Server-Sent Events (`GET /api/threats/stream?token=...`)** in `RealtimeContext.jsx:68` backed by an **in-memory** `sse_manager` (`endpoint_service.py`), plus HTTP polling.
- **Hosting Impact**:
  - Single-worker Render Free will hold open SSE connections, but **Render Free spins down after 15 minutes of inactivity** and restarts on deploys, dropping all SSE connections and clearing `sse_manager`.
  - Multi-worker Gunicorn/Uvicorn (`--workers > 1`) would break in-memory `sse_manager` event delivery across workers.
  - Passing JWT in the query string (`?token=...`) exposes tokens in server/proxy access logs.

---

## J. Windows Agent Health

| Check | Status | Details |
| :--- | :--- | :--- |
| Remote backend support | **PASS (Code)** | `omni-agent/agent.py` supports `--backend <URL>` / `OMNI_BACKEND_URL` / `agent_config.json` `backend_url`, exponential backoff, and offline queue (`pending_events.json`, max 500). |
| Local config readiness for cloud | **FAIL** | `omni-agent/config/agent_config.json` currently points to `http://127.0.0.1:8000` with a local SQLite-enrolled `agent_token`. Must be re-enrolled (`--enroll --token <JWT> --backend https://<render-url>`) once hosted. |
| Dashboard Start/Stop/Restart buttons | **FAIL (Cloud)** | `/api/agent/launch`, `/api/agent/stop`, `/api/agent/restart` attempt to spawn/kill local OS processes on the backend server — impossible from a Linux Render container to a user's Windows PC. |
| Live agent test (`test_endpoint_agent.py`) | **PASS** | Enrollment, heartbeat, watchdog file events, and revocation pass in pytest. |

---

## K. Data Integrity

- **PASS (Local SQLite)**: `PRAGMA integrity_check` = `ok`; 0 duplicate emails; foreign keys use `CASCADE` for user-owned data and `SET NULL` for audit/moderation records.
- **WARN (Test Pollution in Dev DB)**: `backend/omni_guard.db` contains **729 user rows** accumulated from test runs against the default DB; do **not** migrate this dirty dev DB directly to production Supabase without cleaning test accounts or starting fresh + running `seed_admin.py`.
- **PostgreSQL / Production Data Integrity**: **BLOCKED** (not tested against live PostgreSQL).

---

## L. Security Findings

| Severity | Finding | Location |
| :--- | :--- | :--- |
| **CRITICAL** | `SECRET_KEY` and `JWT_SECRET` in `backend/.env` use the default `.env.example` strings; `security.py:12` also has a hardcoded fallback secret. | `backend/.env`, `backend/security.py:12` |
| **HIGH** | `ENVIRONMENT` and `STRICT_POSTGRES_MODE` are unset in `backend/.env`; production deployment without these risks running SQLite on ephemeral Render disk or exposing `/docs`. | `backend/.env`, `database/config/database_config.py:43-51` |
| **HIGH** | **9 npm dependency vulnerabilities** (1 Critical, 5 High, 3 Moderate) in `frontend/`. | `frontend/package-lock.json` |
| **HIGH** | SSE `/api/threats/stream?token=...` passes user JWT in URL query parameters (`RealtimeContext.jsx:68`), risking token leakage in proxy/Render logs. | `frontend/src/context/RealtimeContext.jsx:68` |
| **MEDIUM** | In-memory `AUTH_RATE_LIMITS`, `EMAIL_VERIFICATION_CODES`, and `RESET_VERIFICATION_CODES` reset on server restart and do not share state across workers. | `backend/main.py` |
| **MEDIUM** | `database/config/database_config.py:97` includes raw `DATABASE_URL` in exception message if engine init fails in strict mode (risk of credential leakage in logs). | `database/config/database_config.py:97` |
| **LOW** | `omni-agent/config/agent_config.json` stores `agent_token` in plaintext on disk. | `omni-agent/config/agent_config.json` |

---

## M. Deployment Compatibility (Vercel Free + Render Free + Supabase Free)

| Target | Compatibility | Key Limitations & Required Changes |
| :--- | :--- | :--- |
| **Vercel Free (Frontend)** | **COMPATIBLE AFTER FIXES** | Must replace all **74 hardcoded `http://localhost:8000`** calls with `API_BASE` (`VITE_API_BASE_URL`), add `frontend/vercel.json` SPA rewrites, and resolve ESLint/npm audit issues. |
| **Render Free (Backend)** | **PARTIAL / LIMITED** | 1) Ephemeral disk: uploaded files (`uploads/`, `quarantine_samples/`) and SQLite data are wiped on every deploy/restart. 2) Sleeping: 15-min inactivity spin-down breaks idle SSE streams and causes ~30-60s cold starts (a 15s agent heartbeat keeps it awake but consumes the 750 free hrs/month budget). 3) Root directory must be repo root (because `backend/database.py` imports `../database/`). 4) Must run single Uvicorn worker (`--workers 1`) unless `sse_manager`, rate limits, and verification codes move to Redis/DB. |
| **Supabase Free (PostgreSQL)** | **COMPATIBLE AFTER FIXES** | Must set `DATABASE_URL` (with `?sslmode=require`), `STRICT_POSTGRES_MODE=true`, tune `DB_POOL_SIZE` (e.g., `5` instead of `15`/`25` overflow), fix Alembic migrations (`database/migrations/`) to match `models.py`, and note Supabase Free pauses projects after 7 days of zero traffic. |

---

## N. Failed Tests and Missing Features

1. **Frontend Lint (`npm run lint`)**: **FAIL** — 102 errors, 15 warnings.
2. **Alembic Schema Check (`alembic -c database/alembic.ini check`)**: **FAIL** — schema drift between `models.py` and `database/migrations/` (`9d0e1f2a3b4c`).
3. **`backend/tests/test_reports.py::test_ownership_isolation_and_admin_access`**: **FAIL** (`assert 404 == 200` at line 215 — legacy admin fixture mismatch after single-admin consolidation).
4. **`backend/tests/test_user_and_admin_flows.py::test_complete_user_a_user_b_and_admin_flows`**: **FAIL** (`AssertionError` at line 132 — expects legacy 3-admin accounts `rachanamakwana204@gmail.com` etc. that were consolidated into `admin@omni-guard.local`).
5. **Missing Features / Configs**:
   - `frontend/vercel.json` (SPA rewrite) missing.
   - `backend/alembic/` missing (stale `backend/alembic.ini`).
   - WebSocket endpoints absent (0 `WebSocketRoute`s).
   - Live PostgreSQL & live browser Google OAuth **BLOCKED / NOT TESTED** in this environment.

---

## O. Hosting Readiness Scorecard

| Component | Status | Summary |
| :--- | :--- | :--- |
| Frontend Build & Bundle | **PASS** | `vite build` succeeds (`1.13s`), no exposed secrets |
| Frontend Code Quality & Prod URLs | **FAIL** | 74 hardcoded `localhost:8000` URLs, 102 ESLint errors, no `vercel.json`, 9 npm vulns |
| Backend Startup & Routes | **PASS** | 156 OpenAPI routes, `pip check` clean, security headers & SSRF guards active |
| Database & Migrations | **FAIL** | SQLite active locally, `alembic check` fails, `backend/alembic.ini` broken, PostgreSQL untested |
| Authentication & Authorization | **PASS** | Signup, verification, login, refresh, logout revocation, password reset, single-admin RBAC pass |
| Live Browser Google OAuth | **NOT TESTED** | Mocked OAuth tests pass; live browser OAuth blocked (no Chrome DevTools port) |
| WebSockets / Real-Time | **PARTIAL** | Uses SSE (`/api/threats/stream`) + in-memory manager; 0 WebSocket routes |
| Windows Endpoint Agent | **PARTIAL** | Remote `--backend` supported, but local config uses `127.0.0.1` and cloud cannot launch/stop local agent |
| Data Integrity (Local SQLite) | **PASS** | `PRAGMA integrity_check: ok`, safe FKs (`CASCADE`/`SET NULL`), 0 duplicate emails |
| PostgreSQL Production Verification | **BLOCKED** | No live Supabase/PostgreSQL credentials configured |

---

## P. Hosting Readiness Decision

### **3. NOT READY — FIX REQUIRED**

**Reasoning:** Although the backend API, authentication/revocation system, and Vite build are fundamentally sound, deploying the repository as-is to Vercel + Render + Supabase will immediately break in production due to **74 hardcoded `http://localhost:8000` calls in the frontend**, **missing Vercel SPA routing (`vercel.json`)**, **Alembic schema drift**, **default JWT/Session secrets**, and **unset production PostgreSQL enforcement (`STRICT_POSTGRES_MODE`)**.

---

## Q. Prioritized Action Plan

### Critical Blockers (Must Fix Before Hosting)
1. **Replace all 74 hardcoded `http://localhost:8000` URLs** in `frontend/src/` with `API_BASE` imported from `src/services/api.js`.
2. **Add `frontend/vercel.json`** with SPA fallback rewrite (`"source": "/(.*)", "destination": "/index.html"`).
3. **Generate strong 64+ char random `SECRET_KEY` and `JWT_SECRET`** in Render environment variables and remove insecure hardcoded fallback in `backend/security.py:12` when `ENVIRONMENT=production`.
4. **Provision Supabase PostgreSQL, fix Alembic migrations** (`database/migrations/`), remove broken `backend/alembic.ini` (or point it to `../database/migrations`), and run `alembic -c database/alembic.ini upgrade head` against a **clean** PostgreSQL database (do not migrate 729 dev/test user rows).
5. **Set `ENVIRONMENT=production`, `STRICT_POSTGRES_MODE=true`, `FRONTEND_URL`, `BACKEND_URL`, and `CORS_ORIGINS`** on Render.

### High-Priority Issues
6. **Fix the 9 npm vulnerabilities** (`npm audit fix`) and **102 ESLint errors** in `frontend/`.
7. **Adjust `DB_POOL_SIZE` / `DB_MAX_OVERFLOW`** for Supabase Free limits and verify `psycopg3` compatibility with Supabase port `6543` vs `5432`.
8. **Update `frontend/.env.production` / Vercel env** with `VITE_API_BASE_URL=https://<your-render-backend>.onrender.com`.
9. **Add `GOOGLE_REDIRECT_URI=https://<your-render-backend>.onrender.com/auth/google/callback`** in Google Cloud Console and Render env, then test live browser Google OAuth.
10. **Raise upload size limit in `main.py:435`** for `/api/malware-analysis/upload`, `/api/voice/upload`, and `/api/email/upload` (currently capped at 2 MB).

### Medium-Priority Improvements
11. **Move `EMAIL_VERIFICATION_CODES`, `RESET_VERIFICATION_CODES`, and rate-limit buckets** from in-memory dicts to PostgreSQL or Redis so Render restarts/sleeping do not drop active codes.
12. **Sanitize `database/config/database_config.py:97`** so `DATABASE_URL` credentials are never printed in exception messages.
13. **Update legacy tests** (`test_reports.py`, `test_user_and_admin_flows.py`) to align with single-admin consolidation (`admin@omni-guard.local`).
14. **Re-enroll `omni-agent`** against the hosted Render URL (`python agent.py --enroll --token <JWT> --backend https://<render-url>`) and hide/disable server-side `Start/Stop/Restart` OS process buttons when running in cloud mode.

### Optional Improvements
15. **Code-split frontend chunks** (`vite build` currently emits a `686.87 kB` JS bundle) using `React.lazy` / `Suspense`.
16. **Replace SSE query-string `?token=`** with short-lived single-use stream tickets or `Authorization` headers via `fetch` streaming.
17. **Move file uploads (`uploads/`, `quarantine_samples/`) to S3/Supabase Storage** instead of ephemeral Render local disk.

---

## R. Deployment Checklist

1. **Supabase**: Create project -> copy Direct (`5432`, `MIGRATION_DATABASE_URL`) and Pooler (`6543`, `DATABASE_URL`) URLs with `?sslmode=require` -> run `alembic -c database/alembic.ini upgrade head` -> run `python backend/seed_admin.py` with production `ADMIN_EMAIL` / `ADMIN_PASSWORD`.
2. **Render (Web Service)**: Set Root Directory = `.` (repo root) -> Build Command = `pip install -r backend/requirements.txt` -> Start Command = `uvicorn backend.main:app --host 0.0.0.0 --port $PORT --workers 1` -> set `ENVIRONMENT=production`, `STRICT_POSTGRES_MODE=true`, `DATABASE_URL`, `SECRET_KEY`, `JWT_SECRET`, `FRONTEND_URL`, `BACKEND_URL`, `CORS_ORIGINS`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GROQ_API_KEY`, `SMTP_*`.
3. **Vercel**: Set Root Directory = `frontend` -> Build Command = `npm run build` -> Output Directory = `dist` -> set `VITE_API_BASE_URL=https://<render-service>.onrender.com` -> ensure `vercel.json` SPA rewrites are present.
4. **Google Cloud OAuth Console**: Add Vercel origin to Authorized JavaScript Origins and `https://<render-service>.onrender.com/auth/google/callback` to Authorized Redirect URIs.
5. **Post-Deploy Verification**: Verify `/health`, `/api/database/health`, signup/login/refresh/logout, live browser Google OAuth, SPA route refresh (`/dashboard`), and re-enroll `omni-agent` with `--backend https://<render-service>.onrender.com`.
