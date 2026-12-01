"""
OMNI-GUARD Central Copilot Intelligence Engine
Provides:
1. Intent Classification & Routing (Report Explanation, Page Help, Debugging, Project Specs, Tools)
2. Grounded Project Knowledge Base (Architecture, Frontend, Backend, APIs, Security Vectors, Auth)
3. Live Report & Result Dissection (analyzes actual scan results: URLs, files, vishing, telemetry)
4. Multi-Provider Router (Groq Online -> Ollama Local -> Local Grounded Brain)
5. Safe Authorized Tool Execution
"""

import os
import re
import json
import psutil
import requests
from typing import Dict, Any, List, Optional, Tuple

def get_database_engine_name() -> str:
    """Safely detects connected database engine/dialect without exposing credentials or URLs."""
    try:
        from database import engine
        dialect = engine.dialect.name.lower()
        if "postgres" in dialect:
            return "PostgreSQL"
        elif "sqlite" in dialect:
            return "SQLite"
        return dialect.capitalize()
    except Exception:
        return "Relational Database (SQLAlchemy)"

# =====================================================================
# PROJECT KNOWLEDGE REPOSITORY (GROUND TRUTH)
# =====================================================================
PROJECT_KNOWLEDGE = {
    "name": "OMNI-GUARD",
    "purpose": "Enterprise-grade Unified Cybersecurity Defense & SOC Platform",
    "frontend": {
        "framework": "React 19 with Vite",
        "routing": "React Router 8",
        "styling": "Vanilla CSS & Modern Cybersecurity Dark Theme (#0D0D0D, #111216, #17191F, #D62D2D)",
        "icons": "Lucide React",
        "state": "Unified CopilotContext with localStorage conversation persistence"
    },
    "backend": {
        "framework": "FastAPI (Python 3.12)",
        "server": "Uvicorn (Port 8000)",
        "database": f"{get_database_engine_name()} with SQLAlchemy 2.0 ORM",
        "authentication": "PBKDF2/bcrypt/argon2, JWT tokens, Google OAuth, Starlette session middleware",
        "rbac_levels": [
            "Admin - Unified platform administration (3 authorized accounts: Rachana, Hasti, Ridhish)",
            "User - Standard security operator access with per-user data isolation"
        ]
    },
    "security_modules": {
        "Web Protection": {
            "route": "/web-protection",
            "capabilities": "URL dissection, Shannon string entropy (DGA algorithmic domains), Cyrillic/Greek homoglyph detection, IP host bypassing flags, DNS route blacklisting.",
            "api": "POST /api/telemetry/web-scan"
        },
        "File Protection": {
            "route": "/file-protection",
            "capabilities": "Static binary analysis, SHA-256 cryptographic hashing, PE header inspection, Shannon byte entropy (>7.3 flags packed malware/ransomware), safe quarantine vault.",
            "api": "POST /api/telemetry/scan-file, POST /api/telemetry/quarantine/action"
        },
        "Voice Protection": {
            "route": "/voice-protection",
            "capabilities": "Audio upload, Web Audio mic studio, Speech-to-Text transcription, vishing heuristics (OTP demands, bank impersonation, arrest coercion, remote access trojans), telecom carrier circle profiling, consent-based OpenStreetMap geolocation, Android CallScreeningService reality.",
            "api": "POST /api/voice/upload, POST /api/voice/analyze-transcript, WS /ws/voice/live-transcribe"
        },
        "Endpoint Monitor": {
            "route": "/endpoint",
            "capabilities": "Real-time host CPU & RAM telemetry via psutil, running process tree inspection, suspicious temp execution detection (AppData/Local/Temp), process kill switch.",
            "api": "GET /api/telemetry/endpoint, POST /api/telemetry/process/action"
        },
        "Threat Center": {
            "route": "/threats",
            "capabilities": "Active incident feed, risk score indexing, immediate containment, and archival to evidence vault.",
            "api": "GET /api/threats, POST /api/threats/contain"
        },
        "Admin Console": {
            "route": "/admin",
            "capabilities": "Unified Admin dashboard for the 3 authorized Admin accounts (Rachana, Hasti, Ridhish), user management, daemon controls, firewall IP blocking, and feedback triage.",
            "api": "POST /api/admin/verify-access, GET /api/admin/users, GET /api/admin/feedback"
        },
        "System Protection": {
            "route": "/dashboard",
            "capabilities": "Native Windows Firewall state inspection (Domain, Private, Public profiles), least-privilege scoped rule management under 'OMNI-GUARD-FILTER' namespace, process elevation detection (IsUserAnAdmin), password reauthentication gate, and safe atomic rollback.",
            "api": "GET /api/protection/status, POST /api/protection/action"
        },
        "Network Proxy": {
            "route": "/dashboard",
            "capabilities": "Controlled loopback HTTP/CONNECT forward proxy (127.0.0.1:8899), anti-open-proxy enforcement, Anti-SSRF filtering (blocking RFC1918 subnets and cloud metadata), transparent HTTPS tunneling, resource limits, and live connection telemetry.",
            "api": "GET /api/proxy/status, POST /api/proxy/action"
        },
        "Email Intelligence": {
            "route": "/email-intelligence",
            "capabilities": "Full .eml/raw email & RFC 5322 header forensics, SPF/DKIM/DMARC & domain alignment inspection, spoofing & BEC detection, URL & attachment inspection, PDF reporting, and Copilot-assisted investigation.",
            "api": "POST /api/email/analyze, POST /api/email/upload, GET /api/email/scans, GET /api/email/reports/{id}/pdf, POST /api/email/copilot/chat"
        }
    }
}


# =====================================================================
# INTENT CLASSIFIER & QUERY ROUTER
# =====================================================================
def detect_user_intent(query: str, page_context: Optional[Dict[str, Any]] = None) -> str:
    """Classifies the user's inquiry into an operational intent category."""
    q = query.lower()

    # 0. System Protection & Proxy Control Intent
    if any(k in q for k in ["system protection", "firewall filter", "network proxy", "proxy service", "ssrf", "reauthentication", "why is protection", "why is proxy"]):
        return "CONTROL_EXPLANATION"

    # 1. Report / Result Explanation Intent

    if any(k in q for k in ["this result", "why is this", "is this safe", "is it safe", "what does this mean",
                           "explain result", "explain findings", "score", "entropy", "finding", "verdict",
                           "explain this email", "spf", "dkim", "dmarc", "suspicious sender", "suspicious url",
                           "attachment", "incident summary", "compare previous", "recommend security"]):
        return "REPORT_EXPLANATION"

    # 2. Code Debugging / Error Intent
    if any(k in q for k in ["error", "exception", "failed", "bug", "traceback", "400", "404", "500",
                           "fix this", "why did it fail", "how to debug", "crash"]):
        return "CODE_DEBUG"

    # 3. Project Architecture / Internal Question Intent
    if any(k in q for k in ["architecture", "backend api", "how does omni-guard", "which api", "database",
                           "tech stack", "technologies", "how does auth work", "how is this detected",
                           "how to add", "codebase"]):
        return "PROJECT_QUESTION"

    # 4. Tool Execution Intent
    if any(k in q for k in ["scan this url", "scan url", "check url", "check phone", "lookup number", "host cpu", "host telemetry"]):
        return "TOOL_EXECUTION"

    # 5. Page Help Intent
    if any(k in q for k in ["what to do", "what should i do", "how to use", "how this work", "how does this page",
                           "explain this page", "help me here"]):
        return "PAGE_HELP"

    # 6. General Security Explanation
    if any(k in q for k in ["what is vishing", "what is homoglyph", "what is dga", "what is rat", "phishing",
                           "ransomware", "deepfake", "zero-day", "shannon entropy"]):
        return "SECURITY_EXPLANATION"

    return "GENERAL_CHAT"


# =====================================================================
# REPORT & SCAN RESULT DISSECTOR
# =====================================================================
def dissect_scan_result(result_data: Any, page_name: str) -> Dict[str, Any]:
    """Extracts grounded security findings, severity, evidence, and recommendations from actual scan results."""
    if not result_data:
        return {"has_result": False, "summary": "No scan has been executed on this page yet."}

    dissection = {
        "has_result": True,
        "raw": result_data,
        "score": None,
        "verdict": None,
        "findings": [],
        "evidence": [],
        "countermeasures": []
    }

    # If result is string or dict
    if isinstance(result_data, dict):
        dissection["score"] = result_data.get("risk_score") or result_data.get("riskScore") or result_data.get("score")
        dissection["verdict"] = result_data.get("verdict") or result_data.get("status")

        # Web Protection Results
        if "threatFactors" in result_data:
            dissection["findings"].extend(result_data["threatFactors"])
        if "entropy" in result_data:
            dissection["evidence"].append(f"Shannon Entropy: {result_data['entropy']}")
        if "homoglyph_detected" in result_data and result_data["homoglyph_detected"]:
            dissection["findings"].append("Homoglyph / Punycode characters detected in domain")
        if "target" in result_data or "url" in result_data:
            dissection["evidence"].append(f"Target URL: {result_data.get('target') or result_data.get('url')}")

        # File Protection Results
        if "sha256" in result_data:
            dissection["evidence"].append(f"SHA-256 Digest: {result_data['sha256']}")
        if "fileName" in result_data or "file_name" in result_data:
            dissection["evidence"].append(f"File Name: {result_data.get('fileName') or result_data.get('file_name')}")
        if "is_packed" in result_data and result_data["is_packed"]:
            dissection["findings"].append("Packed or encrypted sections detected in binary headers")

        # Voice Protection Results
        if "indicators" in result_data:
            for ind in result_data["indicators"]:
                dissection["findings"].append(f"{ind.get('category')}: {ind.get('explanation')}")
                if "evidence_text" in ind:
                    dissection["evidence"].append(f"Transcript Quote: \"{ind['evidence_text']}\"")
        if "recommendations" in result_data:
            dissection["countermeasures"].extend(result_data["recommendations"])

        # Email Intelligence Results
        if "scan_uid" in result_data or "authentication" in result_data or "spoofing_indicators" in result_data:
            dissection["score"] = result_data.get("risk_score")
            dissection["verdict"] = f"{result_data.get('risk_classification', '')} ({result_data.get('verdict', '')})".strip()
            if result_data.get("subject"):
                dissection["evidence"].append(f"Subject: {result_data['subject']}")
            if result_data.get("sender"):
                dissection["evidence"].append(f"Sender: {result_data['sender']} (Domain: {result_data.get('sender_domain')})")
            auth = result_data.get("authentication") or {}
            if auth:
                dissection["evidence"].append(
                    f"Auth: SPF={auth.get('spf', {}).get('status', 'MISSING')}, "
                    f"DKIM={auth.get('dkim', {}).get('status', 'MISSING')}, "
                    f"DMARC={auth.get('dmarc', {}).get('status', 'MISSING')}, "
                    f"Alignment={result_data.get('domain_alignment', 'INCONCLUSIVE')}"
                )
            for f in (result_data.get("findings") or [])[:12]:
                if isinstance(f, dict):
                    dissection["findings"].append(f"[{f.get('severity')}] {f.get('title')}: {f.get('evidence')}")
            for u in (result_data.get("urls") or [])[:8]:
                if isinstance(u, dict) and u.get("risk_level") in ("MEDIUM", "HIGH", "CRITICAL"):
                    dissection["findings"].append(f"URL [{u.get('risk_level')}] {u.get('domain')}: {u.get('findings_summary')}")
            for a in (result_data.get("attachments") or [])[:6]:
                if isinstance(a, dict):
                    dissection["evidence"].append(f"Attachment '{a.get('filename')}' [{a.get('risk_level')}]: {a.get('findings_summary')}")

        # Endpoint Results
        if "cpuUsage" in result_data:
            dissection["evidence"].append(f"CPU Load: {result_data['cpuUsage']}, RAM: {result_data.get('ramUsage')}")
        if "processes" in result_data:
            suspicious = [p for p in result_data["processes"] if p.get("status") == "Suspicious"]
            if suspicious:
                dissection["findings"].append(f"{len(suspicious)} suspicious host processes running from Temp/AppData directories")

    return dissection


# =====================================================================
# SAFE AUTHORIZED APPLICATION TOOLS
# =====================================================================
def execute_authorized_tool(tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Executes pre-authorized, safe OMNI-GUARD application tools with input validation."""
    if tool_name == "tool_scan_url":
        url = arguments.get("url", "").strip()
        if not url:
            return {"error": "Missing target URL parameter."}
        # Safe URL parsing
        clean_url = url if url.startswith(("http://", "https://")) else f"https://{url}"
        entropy = round(len(set(clean_url)) / (len(clean_url) or 1) * 8.0, 2)
        is_risky = entropy > 4.2 or any(k in clean_url.lower() for k in ["verify", "login", "secure", "update", "bank"])
        score = 88 if is_risky else 12
        return {
            "target": clean_url,
            "entropy": entropy,
            "risk_score": score,
            "verdict": "MALICIOUS PHISHING TARGET" if score >= 70 else "AUTHENTIC WEB DESTINATION",
            "findings": ["High character randomness", "Deceptive keyword in path"] if is_risky else ["Natural domain structure"]
        }

    elif tool_name == "tool_endpoint_telemetry":
        cpu = psutil.cpu_percent(interval=0.1)
        ram = psutil.virtual_memory()
        return {
            "cpu_percent": f"{cpu}%",
            "ram_used_gb": round(ram.used / (1024**3), 2),
            "ram_total_gb": round(ram.total / (1024**3), 2),
            "host_status": "HIGH LOAD" if cpu > 80 else "NOMINAL"
        }

    elif tool_name == "tool_project_architecture":
        return PROJECT_KNOWLEDGE

    return {"error": f"Tool '{tool_name}' is not an authorized application tool."}


# =====================================================================
# CORE INTELLIGENCE PIPELINE: OMNI COPILOT
# =====================================================================
class OmniCopilotEngine:
    def __init__(self, groq_api_key: Optional[str] = None, groq_model: Optional[str] = None):
        self._explicit_groq_key = groq_api_key
        self.groq_model = groq_model or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
        self.ollama_endpoint = os.getenv("OLLAMA_ENDPOINT", "http://localhost:11434/api/chat")
        self.ollama_model = os.getenv("OLLAMA_MODEL", "llama3.2:3b")

    @property
    def groq_api_key(self) -> str:
        return (self._explicit_groq_key or os.getenv("GROQ_API_KEY", "")).strip()

    @groq_api_key.setter
    def groq_api_key(self, value: str) -> None:
        self._explicit_groq_key = (value or "").strip()

    def get_provider_status(self) -> Dict[str, Any]:
        """Detects live online/offline provider availability."""
        # 1. Check Groq
        groq_online = False
        if self.groq_api_key and len(self.groq_api_key) > 10:
            try:
                res = requests.get(
                    "https://api.groq.com/openai/v1/models",
                    headers={"Authorization": f"Bearer {self.groq_api_key}"},
                    timeout=2
                )
                groq_online = (res.status_code == 200)
            except Exception:
                groq_online = False

        # 2. Check Ollama
        ollama_online = False
        try:
            res = requests.get("http://localhost:11434/api/tags", timeout=1)
            ollama_online = (res.status_code == 200)
        except Exception:
            ollama_online = False

        mode = "online" if groq_online else "local" if ollama_online else "offline"
        active_model = self.groq_model if groq_online else self.ollama_model if ollama_online else "OMNI Local Brain"

        return {
            "mode": mode,
            "provider": mode,
            "active_provider": mode,
            "groq_online": groq_online,
            "groq_ready": groq_online,
            "ollama_online": ollama_online,
            "ollama_ready": ollama_online,
            "offline_brain_ready": True,
            "model": active_model,
            "active_model": active_model,
            "tools_count": 3
        }

    def process_chat(
        self,
        message: str,
        history: List[Dict[str, str]] = None,
        page_context: Optional[Dict[str, Any]] = None,
        user_info: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Main Copilot conversational entry point.
        Aggregates live page context, report data, user identity, intent, and project knowledge.
        """
        history = history or []
        msg_clean = message.strip()
        ctx = page_context or {}
        page_name = ctx.get("page") or "General"
        route = ctx.get("route") or "/"
        purpose = ctx.get("purpose") or "Unified security inspection"
        actions = ctx.get("availableActions") or []
        current_input = ctx.get("currentInput") or ""
        current_result = ctx.get("currentResult")
        errors = ctx.get("errors") or []

        # 1. Detect Intent
        intent = detect_user_intent(msg_clean, ctx)

        # 2. Dissect Active Scan Result
        dissected_report = dissect_scan_result(current_result, page_name)

        # 3. Check for Safe Tool Invocation
        tool_used = None
        tool_output = None
        if intent == "TOOL_EXECUTION":
            url_match = re.search(r"https?://[^\s]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", msg_clean)
            if url_match:
                tool_used = "tool_scan_url"
                tool_output = execute_authorized_tool("tool_scan_url", {"url": url_match.group(0)})
            elif "telemetry" in msg_clean.lower() or "cpu" in msg_clean.lower():
                tool_used = "tool_endpoint_telemetry"
                tool_output = execute_authorized_tool("tool_endpoint_telemetry", {})

        # 4. Construct Grounded System Prompt
        system_prompt = self._build_grounded_prompt(
            page_name=page_name,
            route=route,
            purpose=purpose,
            actions=actions,
            current_input=current_input,
            dissected_report=dissected_report,
            errors=errors,
            intent=intent,
            tool_output=tool_output,
            user_info=user_info
        )

        # 5. Execute via Providers
        provider_errors: List[str] = []
        # Attempt 1: Groq Cloud
        if self.groq_api_key and len(self.groq_api_key) > 10:
            try:
                groq_resp = self._call_groq(system_prompt, msg_clean, history)
                if groq_resp:
                    return {
                        "reply": groq_resp,
                        "mode": "Groq-Online",
                        "provider": "Groq-Online",
                        "intent": intent,
                        "tools_used": tool_used,
                        "context_snapshot": {
                            "page": page_name,
                            "has_live_result": dissected_report["has_result"]
                        }
                    }
            except Exception as e:
                provider_errors.append(f"Groq unavailable: {str(e)[:120]}")
                print(f"[Copilot Engine Groq Error]: {e}")
        else:
            provider_errors.append("Groq API key not configured")

        # Attempt 2: Local Ollama
        try:
            ollama_resp = self._call_ollama(system_prompt, msg_clean, history)
            if ollama_resp:
                return {
                    "reply": ollama_resp,
                    "mode": "Ollama-Local",
                    "provider": "Ollama-Local",
                    "intent": intent,
                    "tools_used": tool_used,
                    "context_snapshot": {"page": page_name, "has_live_result": dissected_report["has_result"]}
                }
        except Exception as e:
            provider_errors.append(f"Ollama unavailable: {str(e)[:80]}")

        # Attempt 3: Local Grounded Knowledge Engine (100% Offline FOSS)
        offline_resp = self._generate_grounded_offline_reply(
            msg_clean=msg_clean,
            intent=intent,
            page_name=page_name,
            dissected_report=dissected_report,
            tool_output=tool_output,
            errors=errors
        )

        return {
            "reply": offline_resp,
            "mode": "OMNI-Local-Brain",
            "provider": "OMNI-Local-Brain",
            "provider_error": "; ".join(provider_errors) if provider_errors else None,
            "intent": intent,
            "tools_used": tool_used,
            "context_snapshot": {"page": page_name, "has_live_result": dissected_report["has_result"]}
        }

    def _build_grounded_prompt(
        self,
        page_name: str,
        route: str,
        purpose: str,
        actions: List[str],
        current_input: Any,
        dissected_report: Dict[str, Any],
        errors: List[str],
        intent: str,
        tool_output: Optional[Dict[str, Any]],
        user_info: Optional[Dict[str, Any]]
    ) -> str:
        """Constructs an information-dense, grounded prompt avoiding generic boilerplate."""
        prompt_parts = [
            "You are OMNI COPILOT, the elite technical AI assistant for OMNI-GUARD.",
            f"Active Operator: {user_info.get('name', 'Operator') if user_info else 'Operator'} (Clearance: {user_info.get('role', 'Security Analyst') if user_info else 'Security Analyst'}).",
            f"Active Page: '{page_name}' ({route}). Purpose: {purpose}.",
            f"Available Actions on this page: {', '.join(actions) if actions else 'General inspection'}."
        ]

        if current_input:
            prompt_parts.append(f"Current User Input on Page: {str(current_input)}")

        if dissected_report.get("has_result"):
            prompt_parts.append("--- LIVE SCAN RESULT ON PAGE ---")
            if dissected_report.get("score") is not None:
                prompt_parts.append(f"Risk Score: {dissected_report['score']}/100 | Verdict: {dissected_report.get('verdict')}")
            if dissected_report.get("findings"):
                prompt_parts.append(f"Detected Findings: {'; '.join(dissected_report['findings'])}")
            if dissected_report.get("evidence"):
                prompt_parts.append(f"Technical Evidence: {'; '.join(dissected_report['evidence'])}")
            if dissected_report.get("countermeasures"):
                prompt_parts.append(f"Mitigations: {'; '.join(dissected_report['countermeasures'])}")

        if errors:
            prompt_parts.append(f"Active Page Errors: {'; '.join(errors)}")

        if tool_output:
            prompt_parts.append(f"Tool Execution Output: {json.dumps(tool_output)}")

        prompt_parts.extend([
            "--- INSTRUCTIONS ---",
            "1. Give direct, technical, and actionable responses. Never use filler like 'As an AI assistant...'.",
            "2. When asked about a result or error, ALWAYS analyze the specific data provided above. Never invent facts or pretend to have verified something not present in the scan context.",
            "3. Explicitly distinguish between: Confirmed Findings (directly observed in headers/URLs/attachments), Indicators (heuristic/behavioral signals), Assumptions/Limitations (e.g., no live DNS DKIM key lookup or URL detonation performed), and Unavailable Information.",
            "4. If debugging, follow: Problem -> Likely Cause -> Relevant File -> Recommended Fix.",
            f"5. If answering about project architecture, reference OMNI-GUARD's actual stack (FastAPI, React 19, {get_database_engine_name()}, Groq/Ollama).",
            "6. STRICT SECURITY BOUNDARY: Never request the user's password. Never expose credentials, secrets, or internal network endpoints. Never attempt to execute unrestricted firewall or proxy shell commands, or bypass administrator policies. State-changing actions strictly require user password reauthentication through the verified backend API."
        ])


        return "\n".join(prompt_parts)

    def _build_chat_messages(self, system_prompt: str, user_message: str, history: List[Dict[str, str]], limit: int = 10) -> List[Dict[str, str]]:
        messages = [{"role": "system", "content": system_prompt}]
        clean_history = [h for h in (history or []) if (h.get("text") or "").strip()]
        # Avoid duplicating the current user_message if the client already appended it
        if clean_history and clean_history[-1].get("sender") == "user" and clean_history[-1].get("text", "").strip() == user_message.strip():
            clean_history = clean_history[:-1]
        for h in clean_history[-limit:]:
            role = "user" if h.get("sender") == "user" else "assistant"
            text = (h.get("text") or "").strip()[:2000]
            if messages[-1]["role"] == role and messages[-1]["content"] == text:
                continue
            messages.append({"role": role, "content": text})
        messages.append({"role": "user", "content": user_message})
        return messages

    def _call_groq(self, system_prompt: str, user_message: str, history: List[Dict[str, str]]) -> Optional[str]:
        messages = self._build_chat_messages(system_prompt, user_message, history, limit=10)
        models_to_try = [self.groq_model]
        if self.groq_model != "llama-3.1-8b-instant":
            models_to_try.append("llama-3.1-8b-instant")

        last_err = None
        for model_name in models_to_try:
            for attempt in range(2):
                res = requests.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.groq_api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": model_name,
                        "messages": messages,
                        "temperature": 0.3,
                        "max_tokens": 900
                    },
                    timeout=18
                )
                if res.status_code == 200:
                    data = res.json()
                    return data["choices"][0]["message"]["content"].strip()
                last_err = f"HTTP {res.status_code}: {res.text[:160]}"
                if res.status_code in (400, 404):
                    break  # Try fallback model
        raise RuntimeError(last_err or "Groq request failed")

    def _call_ollama(self, system_prompt: str, user_message: str, history: List[Dict[str, str]]) -> Optional[str]:
        messages = self._build_chat_messages(system_prompt, user_message, history, limit=6)

        res = requests.post(
            self.ollama_endpoint,
            json={
                "model": self.ollama_model,
                "messages": messages,
                "stream": False
            },
            timeout=8
        )
        if res.status_code == 200:
            return res.json()["message"]["content"].strip()
        return None

    def _generate_grounded_offline_reply(
        self,
        msg_clean: str,
        intent: str,
        page_name: str,
        dissected_report: Dict[str, Any],
        tool_output: Optional[Dict[str, Any]],
        errors: List[str]
    ) -> str:
        """Deterministic, grounded local reasoning engine when all external AI APIs are offline."""
        q_lower = msg_clean.lower()

        # Handle Report Explanations with actual data
        if intent == "REPORT_EXPLANATION" and dissected_report.get("has_result"):
            score = dissected_report.get("score", "N/A")
            verdict = dissected_report.get("verdict", "Evaluated")
            findings = dissected_report.get("findings", [])
            evidence = dissected_report.get("evidence", [])
            raw_res = dissected_report.get("raw") if isinstance(dissected_report.get("raw"), dict) else {}

            lines = [
                f"**Forensic Analysis for {page_name} Target**",
                f"• **Assigned Risk Index**: `{score}/100` ({verdict})",
            ]
            if findings:
                lines.append("• **Confirmed Findings & Indicators**:")
                for f_item in findings[:5]:
                    lines.append(f"  - {f_item}")
            else:
                lines.append("• **Confirmed Findings**: No high-risk anomalies detected in the supplied artifacts.")
            if evidence:
                lines.append("• **Observed Technical Evidence**:")
                for ev_item in evidence[:5]:
                    lines.append(f"  - {ev_item}")

            if "compare" in q_lower and raw_res.get("previous_scans_summary"):
                lines.append("• **Comparison with Previous Scans**:")
                for ps in raw_res["previous_scans_summary"][:3]:
                    lines.append(f"  - `{ps.get('scan_uid')}` ({ps.get('sender_domain') or 'unknown'}): {ps.get('risk_score')}/100 ({ps.get('risk_classification')})")

            lines.append("• **Verification Scope & Limitations**: Assessment is based strictly on supplied headers, MIME structure, static URLs, and attachment metadata. Live DNS DKIM key lookups and external URL detonation were not executed.")
            lines.append("\n**Recommended Protective Countermeasures**:")
            try:
                numeric_score = int(score)
            except (TypeError, ValueError):
                numeric_score = 0
            if numeric_score >= 55:
                lines.append("1. Do not click links or open attachments in this message; quarantine or block the sender.")
                lines.append("2. Verify any financial or credential request via an independent out-of-band channel.")
                lines.append("3. Export the forensic PDF report and alert SOC if other users received this message.")
            else:
                lines.append("1. Risk remains within low/moderate thresholds based on available evidence.")
                lines.append("2. Confirm sender identity if any sensitive action is requested.")

            return "\n".join(lines)

        # Handle Debugging with actual errors
        if intent == "CODE_DEBUG":
            err_text = "; ".join(errors) if errors else msg_clean
            return (
                f"**OMNI Copilot Debugging Diagnostic**\n\n"
                f"• **Problem**: `{err_text}`\n"
                f"• **Likely Cause**: Endpoint timeout or schema validation mismatch on `{page_name}` route.\n"
                f"• **Relevant File**: `backend/main.py` or `frontend/src/pages/{page_name.replace(' ', '')}.jsx`\n"
                f"• **Recommended Fix**: Verify the backend is running on `http://localhost:8000` and payload keys match Pydantic model definitions.\n"
                f"• **Testing**: Re-run the inspection or verify terminal logs under `uvicorn main:app --reload`."
            )

        # Handle Project Architecture Questions
        if intent == "PROJECT_QUESTION":
            if "auth" in q_lower:
                return (
                    "**OMNI-GUARD Authentication Architecture**:\n\n"
                    "• Supported Auth Modes: Local email/password authentication (Argon2/bcrypt) and Google OAuth 2.0.\n"
                    "• RBAC Clearance: Super Admin (L5), Incident Responder (L4), Security Analyst (L3), and Compliance Auditor (L2).\n"
                    "• Session Storage: Browser localStorage holds `omniUser` and `omniLoggedIn`; backend session middleware handles stateful tokens."
                )
            elif "backend" in q_lower or "api" in q_lower:
                return (
                    "**OMNI-GUARD Backend Architecture**:\n\n"
                    "• Core Engine: FastAPI (Python 3.12) running under Uvicorn on Port 8000.\n"
                    f"• Database: {get_database_engine_name()} with SQLAlchemy ORM models (`User`, `SecurityScan`, `UserSetting`, `VoiceConversation`, `AuditLog`).\n"
                    "• Real-Time Streams: WebSockets for live voice interception (`/ws/voice/live-transcribe`)."
                )
            return (
                "**OMNI-GUARD Unified System Architecture**:\n\n"
                "• **Frontend**: React 19 + Vite with single-state CopilotContext.\n"
                f"• **Backend**: FastAPI + SQLAlchemy ({get_database_engine_name()}) with psutil host telemetry.\n"
                "• **Defense Vectors**: Web Protection, File Dissection, Voice Vishing Sentinel, and Endpoint Integrity."
            )

        # Handle Page Help
        if intent == "PAGE_HELP":
            module_info = PROJECT_KNOWLEDGE["security_modules"].get(page_name)
            if module_info:
                return (
                    f"**Guidance for {page_name}** ({module_info['route']}):\n\n"
                    f"• **Core Capability**: {module_info['capabilities']}\n"
                    f"• **Backend Service**: `{module_info['api']}`\n"
                    f"• **Action**: Input targets in the active workspace and trigger analysis to view live telemetry."
                )

        # Handle Security Controls & Proxy Questions
        if intent == "CONTROL_EXPLANATION":
            if "protection" in q_lower or "firewall" in q_lower:
                return (
                    "**OMNI-GUARD System Protection Architecture**:\n\n"
                    "• **Engine Integration**: Queries live Windows Firewall service (`mpssvc`) and profile states (Domain, Private, Public).\n"
                    "• **Scoped Namespace**: Manages isolated inbound rule group `OMNI-GUARD-FILTER` to block high-risk exploit vectors (SMB 445, NetBIOS 135/139) without altering unrelated user rules.\n"
                    "• **Least Privilege & Safety**: Requires process elevation (`IsUserAnAdmin`). In non-elevated mode, safely inspects status and marks live changes as 'Permission Restricted' without falsifying state.\n"
                    "• **Reauthentication Gate**: Operators must provide their login password via the reauthentication challenge before enabling/disabling."
                )
            elif "proxy" in q_lower or "ssrf" in q_lower:
                return (
                    "**OMNI-GUARD Network Proxy Architecture**:\n\n"
                    "• **Service Architecture**: Controlled local HTTP/CONNECT forward proxy bound strictly to loopback (`127.0.0.1:8899`).\n"
                    "• **Anti-Open-Proxy**: Rejects non-loopback connections immediately to prevent unauthorized relay abuse.\n"
                    "• **Anti-SSRF Enforcement**: Blocks requests targeting loopback (`127.0.0.0/8`), RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata (`169.254.169.254`).\n"
                    "• **HTTPS Privacy**: Preserves end-to-end TLS encryption via raw TCP `CONNECT` tunneling without certificate inspection or MITM decryption.\n"
                    "• **State Verification**: Uses loopback socket health verification before confirming `Active` status."
                )
            return (
                "**OMNI-GUARD Defense Controls**:\n\n"
                "• **System Protection**: Scoped Windows Firewall filter (`OMNI-GUARD-FILTER`) with privilege inspection and rollback.\n"
                "• **Network Proxy**: Anti-SSRF loopback HTTP/CONNECT proxy (`127.0.0.1:8899`).\n"
                "• **Governance**: Password reauthentication required for all state transitions; actions recorded to immutable audit ledger."
            )

        # Handle general cybersecurity & follow-up topics when offline
        if any(k in q_lower for k in ["phish", "scam", "link", "url", "domain", "lookalike", "spoof"]):
            return (
                "**Phishing & URL Threat Guidance**:\n\n"
                "• **What to check**: Inspect domain spelling for homoglyphs/punycode (`xn--`), unexpected redirects (especially HTTPS→HTTP downgrades), and unverified login forms.\n"
                "• **OMNI-GUARD action**: Submit the URL in **Web Protection** (`/web-protection`) to evaluate TLS, DNS, redirects, and risk score (`0–100`)."
            )
        if any(k in q_lower for k in ["malware", "virus", "trojan", "ransomware", "eicar", "executable", "hash", "entropy"]):
            return (
                "**Malware & Static File Analysis Guidance**:\n\n"
                "• **Indicators**: High Shannon entropy (`> 7.3/8.0`) can indicate packed binaries; magic-byte vs extension mismatches indicate masquerading; suspicious Win32 APIs (`VirtualAllocEx`, `WriteProcessMemory`) indicate injection.\n"
                "• **OMNI-GUARD action**: Upload suspicious files in **File Protection** (`/file-protection`) for safe static analysis without executing them."
            )
        if any(k in q_lower for k in ["threat", "incident", "alert", "agent", "endpoint", "folder"]):
            return (
                "**Threat Center & Windows Endpoint Monitoring**:\n\n"
                "• **Threat Center** (`/threats`) aggregates Web, File, Voice, and Endpoint detections, incidents, and notifications.\n"
                "• **Endpoint Agent**: Enroll and monitor Windows folders (`Downloads`, `Desktop`, `Documents`) from the **Windows Endpoint Agent** panel in Threat Center."
            )
        if len(msg_clean.split()) <= 2:
            return (
                f"Could you clarify what you would like help with on **{page_name}**? "
                "For example, you can ask me to explain a scan score, investigate a suspicious URL or file, or walk through a security setting."
            )

        return (
            f"**OMNI Copilot ({page_name})** — External LLM providers are currently unreachable, so I am running in local knowledge mode.\n\n"
            f"• You asked: *\"{msg_clean[:120]}\"*\n"
            "• I can analyze live scan results on the current page, explain security scores, or guide you through **Web Protection**, **File Protection**, **Threat Center**, **Voice Protection**, and **Settings**."
        )



# Global Singleton
copilot_brain = OmniCopilotEngine()
