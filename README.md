# OMNI-GUARD — Enterprise Cybersecurity & Threat Defense Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![React](https://img.shields.io/badge/React-18.x-61DAFB.svg)](https://react.dev)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com)
[![Vite](https://img.shields.io/badge/Vite-5.x-646CFF.svg)](https://vitejs.dev)

**OMNI-GUARD** is an end-to-end autonomous cyber defense and endpoint management platform designed for modern security operations. It integrates real-time threat telemetry, AI copilot assistance, dynamic system defense policies, and localized network proxy controls with audit logging.

---

## Key Features

### 1. Dynamic System Protection
- **Hardware & Network Isolation**: Automated host isolation using scoped firewall rules (`OMNI-GUARD-FILTER`).
- **Emergency Lockdown**: Instantly severs outbound network connections while maintaining local management tunnels.
- **Biometric / Re-authentication Gate**: Elevating security defenses requires credential verification to protect against physical or session hijacking.

### 2. Intelligent Network Proxy
- **Local Loopback Filtering**: Secure HTTP/CONNECT forward proxy operating on loopback (`127.0.0.1:8899`).
- **Anti-SSRF Enforcement**: Blocks unauthorized requests targeting cloud metadata (`169.254.169.254`) and internal subnets.
- **Domain Blacklisting & Logging**: Policy-driven domain filtering with detailed traffic auditing.

### 3. AI Security Copilot
- **Automated Incident Explanations**: Understand threat indicators, CVE exposures, and active isolation rules through conversational AI.
- **Strict Boundary Control**: Read-only AI advisory role ensuring state changes require explicit user authorization.

### 4. Identity, RBAC & Audit Ledger
- **Multi-Provider Auth**: Google OAuth2, Microsoft Azure AD, and Master Admin credentials.
- **Tamper-Evident Ledger**: Full chronological records of protection status toggles, proxy updates, and policy shifts.
- **Administrative Governance**: Enforce mandatory reauthentication intervals and system-wide security defaults.

### 5. Desktop Endpoint Agent (`omni-agent`)
- Real-time CPU, RAM, and network process telemetry.
- Voice protection, background threat monitoring, and desktop avatar notifications.

---

## Architecture Overview

```
OMNI guard/
├── backend/                  # FastAPI Application
│   ├── main.py               # REST API endpoints & WebSocket handlers
│   ├── system_protection.py  # Host firewall & network isolation manager
│   ├── proxy_service.py      # Async HTTP/CONNECT loopback proxy
│   ├── models.py             # SQLAlchemy database models
│   ├── schemas.py            # Pydantic validation schemas
│   ├── copilot_engine.py     # Groq LLM security assistant
│   └── tests/                # Automated pytest test suite
├── frontend/                 # React + Vite Application
│   ├── src/pages/            # Dashboard, Settings, EndpointMonitor, AdminPanel
│   ├── src/components/       # Reauth Modals, Security Control Cards, Charts
│   └── src/context/          # Auth, Theme, and Notification contexts
├── omni-agent/               # Lightweight Endpoint Agent
│   ├── agent.py              # Background system telemetry collector
│   └── security/             # Host monitoring routines
└── docs/                     # Specifications and technical documentation
```

---

## Quickstart Guide

### Prerequisites
- **Node.js** 18+ and **npm**
- **Python** 3.10+
- **Git**

---

### Backend Setup

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Configure environment variables:
   ```bash
   cp .env.example .env
   # Edit .env with your Google OAuth, Groq API key, and application secrets
   ```

5. Run the FastAPI development server:
   ```bash
   uvicorn main:app --host 0.0.0.0 --port 8000 --reload
   ```
   *Swagger API docs available at `http://localhost:8000/docs`*

---

### Frontend Setup

1. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```

2. Install dependencies:
   ```bash
   npm install
   ```

3. Launch the Vite development server:
   ```bash
   npm run dev
   ```
   *Application available at `http://localhost:5173`*

---

### Running Automated Tests

Run backend security control and firewall tests:
```bash
cd backend
pytest tests/ -v
```

---

## Security & Compliance
- Never commit actual `.env` files or API secrets.
- Re-authentication is required for high-privilege operations (firewall isolation, proxy policy changes).
- Designed in alignment with Zero-Trust architecture principles.

---

## License
Distributed under the MIT License.
