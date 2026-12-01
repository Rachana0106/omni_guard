@echo off
setlocal
cd /d "%~dp0"
if exist "..\backend\.venv\Scripts\python.exe" (
    set "PY_BIN=..\backend\.venv\Scripts\python.exe"
) else if exist ".venv\Scripts\python.exe" (
    set "PY_BIN=.venv\Scripts\python.exe"
) else (
    set "PY_BIN=python"
)
echo [OMNI-AGENT] Starting OMNI-GUARD Windows Endpoint Agent...
"%PY_BIN%" agent.py
endlocal
