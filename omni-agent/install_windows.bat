@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo   OMNI-GUARD Windows Endpoint Agent Installer
echo ============================================================

set "SRC_DIR=%~dp0"
if "%SRC_DIR:~-1%"=="\" set "SRC_DIR=%SRC_DIR:~0,-1%"
set "INSTALL_DIR=%LOCALAPPDATA%\OMNI-GUARD\omni-agent"

rem Check Python 3 availability
set "SYS_PY="
where py >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    py -3 --version >nul 2>&1 && set "SYS_PY=py -3"
)
if not defined SYS_PY (
    where python >nul 2>&1
    if %ERRORLEVEL% EQU 0 (
        python --version >nul 2>&1 && set "SYS_PY=python"
    )
)
if not defined SYS_PY (
    echo [ERROR] Python 3.10+ is required on Windows but was not found on PATH.
    echo Install Python 3.12 from https://www.python.org/downloads/windows/ and check "Add Python to PATH".
    pause
    exit /b 1
)

rem If running from Downloads/Temp (not inside repo or INSTALL_DIR), copy to %LOCALAPPDATA%\OMNI-GUARD\omni-agent
if /i not "%SRC_DIR%"=="%INSTALL_DIR%" (
    if not exist "%SRC_DIR%\..\backend\main.py" (
        echo [OMNI-AGENT] Installing to "%INSTALL_DIR%"...
        if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
        robocopy "%SRC_DIR%" "%INSTALL_DIR%" /E /XD .venv __pycache__ logs vault /NFL /NDL /NJH /NJS /nc /ns /np >nul
        cd /d "%INSTALL_DIR%"
    )
)

echo [OMNI-AGENT] Preparing Python virtual environment...
if exist "..\backend\.venv\Scripts\python.exe" (
    set "PY_BIN=..\backend\.venv\Scripts\python.exe"
) else (
    if not exist ".venv\Scripts\python.exe" (
        %SYS_PY% -m venv .venv
        if %ERRORLEVEL% NEQ 0 (
            echo [ERROR] Failed to create Python virtual environment.
            pause
            exit /b 1
        )
    )
    set "PY_BIN=.venv\Scripts\python.exe"
)

"%PY_BIN%" -m pip install --upgrade pip --quiet
"%PY_BIN%" -m pip install -r requirements.txt
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Failed to install required dependencies (watchdog, requests, psutil).
    pause
    exit /b 1
)

if not exist "config" mkdir "config"
if not exist "config\agent_config.json" (
    if exist "config\agent_config.example.json" (
        copy /Y "config\agent_config.example.json" "config\agent_config.json" >nul
    )
)

if exist "enroll_bootstrap.json" (
    echo [OMNI-AGENT] Authorizing and enrolling this Windows device...
    "%PY_BIN%" agent.py --enroll --bootstrap "enroll_bootstrap.json"
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Device enrollment failed. Your download token may have expired (15m limit).
        echo Please re-download the installer from Threat Center or run:
        echo   "%PY_BIN%" agent.py --enroll --token YOUR_JWT --backend https://omni-guard-b9p1.onrender.com
        pause
        exit /b 1
    )
) else (
    echo [OMNI-AGENT] No enroll_bootstrap.json found. If not yet enrolled, run:
    echo   "%PY_BIN%" agent.py --enroll --token YOUR_JWT --backend https://omni-guard-b9p1.onrender.com
)

echo [OMNI-AGENT] Registering Windows logon startup task...
set "CURR_DIR=%CD%"
schtasks /Create /TN "OMNI-GUARD-Endpoint-Agent" /TR "wscript.exe \"%CURR_DIR%\start_agent_background.vbs\"" /SC ONLOGON /RL LIMITED /F >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [OMNI-AGENT] Logon startup task registered: OMNI-GUARD-Endpoint-Agent
) else (
    echo [OMNI-AGENT] Warning: Could not register logon task automatically; you can run start_agent.bat manually.
)

echo [OMNI-AGENT] Starting Windows Endpoint Agent in background...
"%PY_BIN%" agent.py --stop >nul 2>&1
start "" wscript.exe "%CURR_DIR%\start_agent_background.vbs"
timeout /t 2 /nobreak >nul
echo [OMNI-AGENT] Installation complete. Your device will appear Online in Threat Center within ~15 seconds.
endlocal
