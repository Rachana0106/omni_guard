@echo off
setlocal
cd /d "%~dp0"
echo [OMNI-AGENT] Setting up Windows Endpoint Agent dependencies...
if exist "..\backend\.venv\Scripts\python.exe" (
    set "PY_BIN=..\backend\.venv\Scripts\python.exe"
) else (
    if not exist ".venv\Scripts\python.exe" (
        python -m venv .venv
    )
    set "PY_BIN=.venv\Scripts\python.exe"
)
"%PY_BIN%" -m pip install --upgrade pip
"%PY_BIN%" -m pip install -r requirements.txt
if not exist "config\agent_config.json" (
    copy /Y "config\agent_config.example.json" "config\agent_config.json" >nul
    echo [OMNI-AGENT] Created config\agent_config.json from example.
)

echo [OMNI-AGENT] Registering least-privilege Windows logon startup task...
schtasks /Create /TN "OMNI-GUARD-Endpoint-Agent" /TR "wscript.exe \"%~dp0start_agent_background.vbs\"" /SC ONLOGON /RL LIMITED /F >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [OMNI-AGENT] Logon startup task registered: OMNI-GUARD-Endpoint-Agent
) else (
    echo [OMNI-AGENT] Note: Could not register logon task automatically; you can run start_agent.bat manually.
)

echo [OMNI-AGENT] Installation complete. Next: enroll in Threat Center or run:
echo   "%PY_BIN%" agent.py --enroll --token YOUR_JWT --backend https://omni-guard-b9p1.onrender.com
echo   (For local backend dev, use --backend http://127.0.0.1:8000)
endlocal
