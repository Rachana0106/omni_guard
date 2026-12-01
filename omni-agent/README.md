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
