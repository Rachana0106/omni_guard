"""
OMNI-GUARD Windows Endpoint Agent Diagnostic Utility
Checks dependencies, configuration, folder access, Defender CLI, and backend connectivity.
"""

import json
import os
import sys
import requests

from agent import AGENT_VERSION, CONFIG_PATH, LOG_PATH, load_config
from analyzer import check_defender_available


def main() -> int:
    cfg = load_config()
    backend_url = cfg.get("backend_url", "http://127.0.0.1:8000").rstrip("/")
    report = {
        "agent_version": AGENT_VERSION,
        "python_executable": sys.executable,
        "config_exists": os.path.isfile(CONFIG_PATH),
        "enrolled": bool(cfg.get("agent_token")),
        "agent_id": cfg.get("agent_id"),
        "backend_url": backend_url,
        "defender_cli_available": check_defender_available() is not None,
        "log_file_exists": os.path.isfile(LOG_PATH),
        "folders": [],
        "backend_health": None,
    }

    for folder in cfg.get("monitored_folders") or []:
        report["folders"].append({
            "path": folder,
            "exists": os.path.isdir(folder),
            "readable": os.access(folder, os.R_OK) if os.path.isdir(folder) else False,
        })

    try:
        resp = requests.get(f"{backend_url}/health", timeout=5)
        report["backend_health"] = {"status_code": resp.status_code, "body": resp.json()}
    except Exception as exc:
        report["backend_health"] = {"error": str(exc)}

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
