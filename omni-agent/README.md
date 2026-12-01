# OMNI-GUARD Windows Endpoint Agent

Lightweight Windows 10/11 endpoint monitoring agent using `watchdog` (`ReadDirectoryChangesW`), `psutil`, and `requests`.

## 1. Install
```bat
cd "D:\OMNI guard\OMNI guard\omni-agent"
install_windows.bat
```

## 2. Enroll
Either click **Enroll Windows Device** in the OMNI-GUARD **Threat Center**, or run:
```bat
..\backend\.venv\Scripts\python.exe agent.py --enroll --token <YOUR_JWT_TOKEN> --backend http://127.0.0.1:8000
```

## 3. Start / Stop / Diagnose
- Start: `start_agent.bat`
- Stop: `stop_agent.bat`
- Diagnostics: `..\backend\.venv\Scripts\python.exe diagnose_agent.py`
- View logs: `..\backend\.venv\Scripts\python.exe agent.py --logs 50`

## 4. Optional Windows Logon Startup (Task Scheduler, Least Privilege)
```bat
schtasks /Create /TN "OMNI-GUARD-Endpoint-Agent" /TR "\"D:\OMNI guard\OMNI guard\omni-agent\start_agent.bat\"" /SC ONLOGON /RL LIMITED /F
```
To remove:
```bat
schtasks /Delete /TN "OMNI-GUARD-Endpoint-Agent" /F
```

## 5. Production Cloud Re-Enrollment (Render + Supabase)
Local SQLite enrollment tokens do **not** transfer to a fresh cloud PostgreSQL database. After deploying the backend to Render:
1. Sign in to your hosted OMNI-GUARD web app and copy your JWT access token (or enroll via Threat Center).
2. Re-enroll the Windows agent against the hosted HTTPS backend URL:
```bat
..\backend\.venv\Scripts\python.exe agent.py --enroll --token <YOUR_PRODUCTION_JWT> --backend https://<your-render-backend>.onrender.com
```
3. Start the local Windows agent (`start_agent.bat`). Note that in cloud mode (`ENVIRONMENT=production` or Linux host), dashboard **Start/Stop/Restart** process controls return `unsupported_in_cloud` and must be run locally on the protected Windows endpoint.
