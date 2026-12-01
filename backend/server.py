import os
import sys
import json
import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Any

# Resolve omni-agent root
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(BASE_DIR, "omni-agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

app = FastAPI(title="OMNI-GUARD Agent Bridge")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_agent_config():
    cfg_file = os.path.join(AGENT_DIR, "config", "settings.json")
    if os.path.exists(cfg_file):
        try:
            with open(cfg_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"watch_directory": os.path.expanduser("~/Downloads")}

# Lazy-load AI Manager safely
ai_brain = None
try:
    from ai.manager import AIManager
    ai_brain = AIManager(get_agent_config())
except Exception:
    ai_brain = None

class ChatRequest(BaseModel):
    message: str
    history: List[Dict[str, str]] = []

@app.get("/api/status")
def get_agent_status():
    vault = os.path.join(AGENT_DIR, "vault")
    count = len(os.listdir(vault)) if os.path.exists(vault) else 0
    return {
        "status": "active",
        "avatar_name": "OMNI-SENTINEL",
        "monitoring_folder": get_agent_config().get("watch_directory", "Downloads"),
        "quarantined_files_count": count,
        "ai_online": ai_brain.is_online() if ai_brain else False
    }

@app.post("/api/agent/launch")
def launch_desktop_sentinel():
    """Wakes up the desktop floating avatar process."""
    agent_script = os.path.join(AGENT_DIR, "agent.py")
    try:
        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
            tasklist = subprocess.check_output("tasklist", shell=True).decode(errors="ignore")
            if "agent.py" not in tasklist:
                subprocess.Popen(
                    [sys.executable, agent_script],
                    cwd=AGENT_DIR,
                    creationflags=creationflags
                )
        else:
            subprocess.Popen(
                [sys.executable, agent_script],
                cwd=AGENT_DIR,
                creationflags=0
            )
        return {"status": "success", "message": "Sentinel Avatar activated."}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/api/chat")
def chat_with_omni(payload: ChatRequest):
    if not ai_brain:
        return {"reply": "OMNI Sentinel connected. AI brain standing by in safe mode.", "mode": "Local"}
    result = ai_brain.analyze("Copilot Assistant Chat", f"User Query: {payload.message}")
    return {
        "reply": result.get("response", "OMNI Sentinel active."),
        "mode": result.get("mode", "Local")
    }