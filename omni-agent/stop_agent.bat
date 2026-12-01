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
"%PY_BIN%" agent.py --stop
endlocal
