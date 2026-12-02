@echo off
setlocal
cd /d "%~dp0"

echo [OMNI-AGENT] Stopping running agent and revoking device registration...
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" agent.py --uninstall-revoke
) else if exist "..\backend\.venv\Scripts\python.exe" (
    "..\backend\.venv\Scripts\python.exe" agent.py --uninstall-revoke
)

echo [OMNI-AGENT] Removing Windows logon startup task...
schtasks /Delete /TN "OMNI-GUARD-Endpoint-Agent" /F >nul 2>&1

if exist "logs" rmdir /S /Q "logs"
if exist "config\agent_config.json" del /F /Q "config\agent_config.json"

echo [OMNI-AGENT] Uninstall complete.
endlocal
