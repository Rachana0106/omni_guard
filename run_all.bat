@echo off
title OMNI-GUARD Launcher
echo ========================================================
echo              OMNI-GUARD Defense Platform
echo ========================================================
echo.
echo [1/2] Starting Backend (http://localhost:8000)...
start "OMNI-GUARD Backend" "%~dp0run_backend.bat"
timeout /t 3 /nobreak >nul

echo [2/2] Starting Frontend (http://localhost:5174)...
start "OMNI-GUARD Frontend" "%~dp0run_frontend.bat"
timeout /t 2 /nobreak >nul

echo.
echo ========================================================
echo  All services triggered!
echo  - Frontend Dashboard : http://localhost:5174
echo  - Backend API Docs   : http://localhost:8000/docs
echo ========================================================
pause
