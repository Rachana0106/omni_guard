@echo off
title OMNI-GUARD Backend API
echo ========================================================
echo           Starting OMNI-GUARD Backend Server
echo           API Docs: http://localhost:8000/docs
echo ========================================================
set "PATH=%~dp0backend\.venv\Scripts;%LOCALAPPDATA%\Python\pythoncore-3.12-64;%PATH%"
cd /d "%~dp0backend"
if exist ".venv\Scripts\uvicorn.exe" (
    ".venv\Scripts\uvicorn.exe" main:app --reload --host 0.0.0.0 --port 8000
) else (
    python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
)
pause
