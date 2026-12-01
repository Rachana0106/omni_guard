@echo off
title OMNI-GUARD Endpoint Agent
echo ========================================================
echo           Starting OMNI-GUARD Endpoint Agent
echo ========================================================
set "PATH=%~dp0backend\.venv\Scripts;%LOCALAPPDATA%\Python\pythoncore-3.12-64;%PATH%"
if not exist "%~dp0omni-agent\agent.py" (
    echo [ERROR] omni-agent directory or agent.py is not present in "%~dp0omni-agent".
    pause
    exit /b 1
)
cd /d "%~dp0omni-agent"
if exist "..\backend\.venv\Scripts\python.exe" (
    "..\backend\.venv\Scripts\python.exe" agent.py
) else (
    python agent.py
)
pause
