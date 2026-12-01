@echo off
title OMNI-GUARD Frontend
echo ========================================================
echo           Starting OMNI-GUARD Frontend Server
echo           URL: http://localhost:5174
echo ========================================================
set "PATH=%LOCALAPPDATA%\Programs\nodejs;C:\Program Files\nodejs;%PATH%"
cd /d "%~dp0frontend"
call npm run dev
pause
