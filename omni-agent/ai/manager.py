import os
import re
import json
import requests
from typing import Dict, Any, List

class AIManager:
    def __init__(self, config: Dict[str, Any]):
        self.config = config or {}
        self.groq_api_key = self.config.get("groq_api_key", os.getenv("GROQ_API_KEY", "")).strip()
        self.groq_model = self.config.get("groq_model", "openai/gpt-oss-20b")
        self.ollama_endpoint = self.config.get("ollama_endpoint", "http://localhost:11434/api/chat")
        self.ollama_model = self.config.get("ollama_model", "llama3.2:3b")

    def chat(self, user_message: str, history: List[Dict[str, str]] = None, page_context: str = "General") -> Dict[str, Any]:
        """Full-scope conversational interface handling page awareness, telemetry, deep cyber forensics, and natural chat."""
        history = history or []
        msg_clean = user_message.strip()
        msg_lower = msg_clean.lower()

        # 1. Groq Cloud Inference (When API Key is present)
        if self.groq_api_key and len(self.groq_api_key) > 10:
            try:
                system_prompt = (
                    f"You are OMNI Copilot, an elite AI cybersecurity companion and SOC guide for OMNI-GUARD. "
                    f"The operator is actively looking at the '{page_context}' page. "
                    f"You hold natural, intelligent, and helpful conversations on any topic. "
                    f"When asked what to do or how this page works, give concrete, step-by-step guidance tailored to the active '{page_context}' view. "
                    f"Never use robotic boilerplate prefixes like 'Regarding X'. Keep answers crisp, warm, and expert."
                )
                messages = [{"role": "system", "content": system_prompt}]
                for h in history[-8:]:
                    role = "user" if h.get("sender") == "user" else "assistant"
                    messages.append({"role": role, "content": h.get("text", "")})
                messages.append({"role": "user", "content": msg_clean})

                res = requests.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.groq_api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": self.groq_model,
                        "messages": messages,
                        "temperature": 0.7,
                        "max_tokens": 600
                    },
                    timeout=8
                )
                if res.status_code == 200:
                    data = res.json()
                    answer = data["choices"][0]["message"]["content"].strip()
                    return {"response": answer, "mode": "Groq-LLM"}
            except Exception as e:
                print(f"[AIManager Groq Fallback]: {e}")

        # 2. Local Ollama LLM
        try:
            res = requests.post(
                self.ollama_endpoint,
                json={
                    "model": self.ollama_model,
                    "messages": [{"role": "user", "content": msg_clean}],
                    "stream": False
                },
                timeout=3
            )
            if res.status_code == 200:
                data = res.json()
                return {"response": data["message"]["content"].strip(), "mode": "Ollama-Local"}
        except Exception:
            pass

        # 3. High-Coverage Conversational & Page-Aware Knowledge Engine
        return {
            "response": self._comprehensive_cyber_brain(msg_lower, msg_clean, history, page_context),
            "mode": "OMNI-Brain"
        }

    def analyze(self, vector_context: str, details: str) -> Dict[str, Any]:
        return self.chat(f"[{vector_context}] {details}")

    def _comprehensive_cyber_brain(self, text: str, original: str, history: List[Dict[str, str]], page_context: str) -> str:
        ctx = (page_context or "general").lower()
        last_context = ""
        if history:
            last_context = " ".join([h.get("text", "").lower() for h in history[-2:]])

        # --- DYNAMIC PAGE-AWARE GUIDANCE ("WHAT TO DO" / "HOW THIS WORKS") ---
        is_asking_how = any(q in text for q in [
            "what to do", "what should i do", "how to use", "how this work", "how does this work",
            "how do i use", "explain this page", "what does this page do", "help me"
        ])

        if is_asking_how:
            if "web" in ctx or "url" in text or "phish" in text:
                return (
                    "Here is what to do on the Web Protection page:\n\n"
                    "1. Paste any suspicious link or domain into the top search bar (for example: `paypaI-verify.com` or `http://192.168.1.1/login`).\n"
                    "2. Click 'Scan Target URL'.\n"
                    "3. OMNI-GUARD calculates the mathematical domain entropy (DGA detection), checks for homoglyphs, and flags direct IP bypassing.\n"
                    "4. If malicious, click 'Block Target Globally' to inject it into your DNS blocklist."
                )
            elif "file" in ctx:
                return (
                    "Here is what to do on the File Protection page:\n\n"
                    "1. Drag and drop any binary (.exe, .dll), script (.bat, .ps1), macro document (.xlsm), or PDF into the scanner zone.\n"
                    "2. OMNI-GUARD computes its cryptographic SHA-256 fingerprint and Shannon Entropy (values above 7.3 indicate packed malware/ransomware).\n"
                    "3. If high risk is detected, click 'Quarantine File' to physically isolate it into `omni-agent/vault`."
                )
            elif "threat" in ctx:
                return (
                    "Here is what to do in the Threat Center:\n\n"
                    "1. Review active alerts on the left categorized by vector and severity (Critical, High, Medium).\n"
                    "2. Select a threat to inspect its Indicators of Compromise (SHA-256 hash, detection reason, risk index).\n"
                    "3. Click 'Enforce Immediate Quarantine' to isolate the physical binary into the secure vault, or 'Archive to Evidence Vault' for auditing."
                )
            elif "endpoint" in ctx:
                return (
                    "Here is what to do on the Endpoint Monitor page:\n\n"
                    "1. View live host metrics (CPU thermal load, RAM consumption, and connected device details via psutil).\n"
                    "2. Inspect the running background processes table for flagged tasks executing from `AppData\\Local\\Temp`.\n"
                    "3. Identify suspicious PIDs and investigate their command-line execution arguments."
                )
            elif "voice" in ctx:
                return (
                    "Here is what to do on the Voice Protection page:\n\n"
                    "1. Upload suspicious telecom recordings (.wav, .mp3) or paste a transcribed phone dialogue.\n"
                    "2. The engine scans for psychological urgency markers, OTP credential solicitation, and deepfake synthetic pitch anomalies.\n"
                    "3. High-risk callers are flagged for immediate carrier blacklisting."
                )
            elif "history" in ctx or "log" in ctx:
                return (
                    "Here is what to do in Scan History:\n\n"
                    "1. Inspect the chronological audit trail of all previous file dissections, domain scans, and voice checks.\n"
                    "2. Verify cryptographic SHA-256 digests and timestamps for SOC compliance audits.\n"
                    "3. Filter records by protection vector or search specific filenames."
                )
            elif "report" in ctx:
                return (
                    "Here is what to do in the Reports module:\n\n"
                    "1. Review consolidated executive defense summaries and compliance posture scores.\n"
                    "2. Analyze weekly threat distribution trends across all protection sensors.\n"
                    "3. Generate technical forensic briefs for administrative review."
                )
            elif "admin" in ctx:
                return (
                    "Here is what to do in the Admin Console:\n\n"
                    "1. Configure global security policies and set risk score thresholds for automatic quarantine.\n"
                    "2. Manage operator accounts, review elevated privilege logs, and adjust daemon monitoring parameters."
                )
            else:
                return (
                    "Welcome to your OMNI-GUARD Security Center! Here is how to navigate:\n\n"
                    "• Web Protection: Dissect URLs, DGA entropy, and homoglyphs.\n"
                    "• File Protection: Static byte dissection and Shannon entropy scans.\n"
                    "• Threat Center: Review flagged IOCs and isolate malicious payloads.\n"
                    "• Endpoint Monitor: Track live hardware telemetry and background processes."
                )

        # --- LOGS & AUDIT TRAIL ---
        if "log" in text or "history" in text or "audit" in text:
            return (
                "Yes, absolutely! OMNI-GUARD continuously records forensic audit logs. Every static file scan, "
                "URL reputation query, and vishing parse is timestamped and stored in Scan History. "
                "It logs target filenames, cryptographic SHA-256 hashes, assigned risk scores (0–100), and verdict tags. "
                "You can inspect this complete chronological trail anytime under 'Scan History' in the sidebar."
            )

        # --- REPORTS & EXPORTS ---
        if "report" in text or "export" in text or "pdf report" in text:
            return (
                "The Reports module compiles high-level executive security summaries and technical forensic briefs. "
                "It aggregates total verified scans, active threat trends, endpoint hardware load stability, and incident containment statuses. "
                "You can use it to review weekly compliance metrics or export data for administrative audits."
            )

        # --- ADMIN CONSOLE ---
        if "admin" in text or "console" in text or "administrator" in text:
            return (
                "The Admin Console serves as the central management control room. It allows operators to configure "
                "global threat mitigation policies, set risk score thresholds for automatic file quarantine, "
                "manage operator account privileges, and control daemon parameters across monitored endpoint nodes."
            )

        # --- ENDPOINT MONITORING & TELEMETRY ---
        if "endpoint" in text or "hardware" in text or "psutil" in text or "cpu" in text or "ram" in text:
            return (
                "Endpoint Monitor queries your host machine via native psutil sensors. It monitors CPU loads, RAM usage, "
                "and active process trees in real time. Crucially, it flags anomalous binaries executing from writable temporary "
                "paths like AppData\\Local\\Temp or suspicious PowerShell command lines running with hidden (-enc) parameters."
            )

        # --- THREAT CENTER & QUARANTINE ---
        if "threat center" in text or "quarantine" in text or "containment" in text:
            return (
                "Threat Center tracks high-risk artifacts (risk score >= 70) requiring containment. "
                "Flagged payloads can be moved into the isolated quarantine vault (omni-agent/vault), neutralized, "
                "or inspected without allowing them to execute malicious routines on your system."
            )

        # --- FILE PROTECTION & ENTROPY ---
        if "file protection" in text or ("file" in text and "work" in text):
            return (
                "File Protection performs static binary dissection without code execution. It checks cryptographic "
                "SHA-256 fingerprints, analyzes PE headers, identifies macro streams in Office documents, and computes "
                "Shannon byte entropy to catch encrypted or packed ransomware payloads."
            )

        if "entropy" in text or "shannon" in text:
            return (
                "Shannon Entropy quantifies byte randomness on a scale from 0.0 to 8.0. Normal plain text or code ranges "
                "between 3.5 and 5.0. Packed malware, encrypted payloads, and ransomware typically spike above 7.3 "
                "because obfuscation scrambles standard byte distributions."
            )

        # --- WEB PROTECTION & HOMOGLYPHS ---
        if "homoglyph" in text:
            return (
                "A homoglyph attack uses characters from different scripts that look identical to normal letters "
                "(such as Cyrillic 'а' replacing Latin 'a', or an uppercase 'I' replacing lowercase 'l'). "
                "Attackers use them in URLs to fool you into visiting counterfeit login portals."
            )

        if "dga" in text or ("domain" in text and "entropy" in text):
            return (
                "Domain Entropy measures the character randomness in a URL on a 0.0 to 8.0 scale. "
                "Normal domains like `google.com` have low entropy (~2.5). "
                "Algorithmically Generated Domains (DGAs) used by malware command-and-control servers feature high entropy (> 4.2)."
            )

        if "web protection" in text or "phishing" in text or "url" in text or "domain" in text:
            return (
                "Web Protection screens URLs and web destinations for homoglyph attacks, excessive subdomain chains, "
                "and suspicious top-level domains (.tk, .xyz, etc.). It calculates domain character entropy to catch algorithmic "
                "domains (DGA) before credentials can be intercepted."
            )

        # --- VOICE PROTECTION ---
        if "voice protection" in text or "vishing" in text or "audio" in text or "deepfake" in text:
            return (
                "Voice Protection intercepts acoustic deepfakes and vishing (voice phishing). It detects psychological urgency "
                "cues, unauthorized requests for OTPs or credentials, and synthetic audio formant cadence."
            )

        # --- SETTINGS ---
        if "setting" in text or "configure" in text:
            return (
                "In Settings, you can customize notification rules, update your Groq API credentials, set your target "
                "monitored directory (like Downloads or incoming network folders), and configure agent speech audio preferences."
            )

        # --- CASUAL GREETINGS & STATUS ---
        if re.search(r"\b(hi|hello|hey|hola|greetings)\b", text):
            return f"Greetings! I am OMNI Copilot, standing by on {page_context}. All defensive shields and hardware sensors are active. What would you like to explore or analyze?"

        if "how are you" in text or "how r u" in text or "how are u" in text:
            return "Operating at full capacity! Host hardware metrics are nominal, background monitors are guarding downloads, and all protection shields are armed. How can I assist your defense perimeter?"

        if "who are you" in text or "what are you" in text:
            return "I am OMNI Copilot, the AI brain of OMNI-GUARD. I assist with static binary analysis, web phishing detection, vishing defense, host telemetry, and incident response."

        if "thank" in text:
            return "You're welcome! Maintaining a strong defensive posture is what I'm here for. Let me know if you need anything else examined."

        # --- CONTEXT-AWARE FALLBACK ---
        if "endpoint" in last_context or "monitor" in last_context:
            return f"Regarding your question on '{original}': Endpoint Monitor inspects real-time processes, executable origins, and telemetry logs. Suspicious background activity will register an immediate alert."

        return (
            f"All defensive engines on this node are actively guarding your perimeter. "
            f"You can ask me how to scan an artifact on {page_context}, explain specific threat vectors like homoglyphs or entropy, or guide incident containment."
        )