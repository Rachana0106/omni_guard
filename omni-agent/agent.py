"""
OMNI-GUARD Windows Endpoint Monitoring Agent
Independent, lightweight, single-instance Windows endpoint agent that monitors configured
folders recursively using watchdog, performs read-only local analysis, queues events during
temporary network interruptions, sends authenticated heartbeats, and reports security events.
"""

import os
import sys
import json
import time
import signal
import socket
import platform
import argparse
import queue
import logging
import secrets
import mimetypes
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, List, Optional

import psutil
import requests

from monitor import FolderMonitor, wait_for_file_stability, is_excluded_path, is_reparse_or_symlink
from analyzer import analyze_local_file, check_defender_available

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(AGENT_DIR, "config", "agent_config.json")
LEGACY_CONFIG_PATH = os.path.join(AGENT_DIR, "config", "settings.json")
LOG_PATH = os.path.join(AGENT_DIR, "logs", "agent.log")
PID_PATH = os.path.join(AGENT_DIR, "logs", "agent.pid")
PENDING_QUEUE_PATH = os.path.join(AGENT_DIR, "logs", "pending_events.json")
KNOWN_FILES_PATH = os.path.join(AGENT_DIR, "logs", "known_files.json")
AGENT_VERSION = "2.4.0"
MAX_PENDING_EVENTS = 500


def _setup_logger() -> logging.Logger:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    logger = logging.getLogger("omni-agent")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        fh = RotatingFileHandler(LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        logger.addHandler(fh)
        logger.addHandler(sh)
    return logger


logger = _setup_logger()

CRITICAL_WINDOWS_PROCESSES = {
    "system",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
}


def _collect_host_telemetry() -> Dict[str, Any]:
    """Collects genuine local Windows host CPU, RAM, disk, network, startup apps, and process telemetry."""
    import getpass

    vm = psutil.virtual_memory()
    sys_cpu = round(psutil.cpu_percent(interval=None), 2)
    ram_total_gb = round(vm.total / (1024 ** 3), 2)
    ram_used_gb = round(vm.used / (1024 ** 3), 2)

    disk_info: Dict[str, Any] = {}
    try:
        du = psutil.disk_usage(os.path.abspath(os.sep))
        disk_info = {
            "used_gb": round(du.used / (1024 ** 3), 1),
            "total_gb": round(du.total / (1024 ** 3), 1),
            "percent": round(du.percent, 1),
        }
    except Exception:
        pass

    ip_list: List[str] = []
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    ip_list.append(addr.address)
    except Exception:
        pass

    startup_apps: List[Dict[str, str]] = []
    if platform.system() == "Windows":
        try:
            import winreg
            run_paths = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ]
            for hive, subkey in run_paths:
                try:
                    with winreg.OpenKey(hive, subkey) as k:
                        idx = 0
                        while idx < 50:
                            try:
                                name, val, _ = winreg.EnumValue(k, idx)
                                startup_apps.append({"name": str(name), "command": str(val)[:220]})
                                idx += 1
                            except OSError:
                                break
                except OSError:
                    pass
        except Exception:
            pass

    procs: List[Dict[str, Any]] = []
    suspicious_dirs = ("\\temp\\", "\\appdata\\local\\temp\\")
    for p in psutil.process_iter(["pid", "name", "exe", "cpu_percent", "memory_info"]):
        try:
            info = p.info
            pid = info.get("pid")
            name = info.get("name") or "Unknown"
            exe_raw = info.get("exe")
            cpu_val = f"{(info.get('cpu_percent') or 0.0):.1f}%"
            mem_info = info.get("memory_info")
            ram_val = f"{mem_info.rss / (1024 * 1024):.1f} MB" if mem_info else "0 MB"

            if not exe_raw:
                procs.append({
                    "pid": pid,
                    "name": name,
                    "path": "Unavailable (Protected / Access Denied)",
                    "cpu": cpu_val,
                    "ram": ram_val,
                    "status": "Unknown",
                    "threat": "Executable path not inspectable without elevated privileges",
                })
                continue

            exe_lower = exe_raw.lower()
            is_susp = any(d in exe_lower for d in suspicious_dirs) or (
                "powershell" in name.lower() and "-enc" in exe_lower
            )
            procs.append({
                "pid": pid,
                "name": name,
                "path": exe_raw,
                "cpu": cpu_val,
                "ram": ram_val,
                "status": "Suspicious" if is_susp else "Observed",
                "threat": "Execution from Temp/AppData directory flagged" if is_susp else "No heuristic anomaly detected",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    procs.sort(key=lambda x: (0 if x["status"] == "Suspicious" else 1, -float(x["ram"].split()[0] or 0)))
    return {
        "cpu_percent": sys_cpu,
        "ram_total_gb": ram_total_gb,
        "ram_used_gb": ram_used_gb,
        "disk_usage": disk_info,
        "network_info": {"ip_addresses": ip_list[:6]},
        "startup_apps": startup_apps[:50],
        "logged_in_user": getpass.getuser(),
        "processes": procs[:200],
    }


def _execute_pending_commands(commands: List[Dict[str, Any]], backend_url: str, headers: Dict[str, str], monitor: FolderMonitor) -> None:
    for cmd in commands:
        cmd_id = cmd.get("command_id")
        action = cmd.get("action")
        pid = cmd.get("pid")
        result_status = "completed"
        detail = ""
        try:
            if action == "kill" and pid is not None:
                target_pid = int(pid)
                if target_pid <= 4 or target_pid == os.getpid():
                    result_status = "rejected"
                    detail = "Protected system or agent process."
                else:
                    p = psutil.Process(target_pid)
                    pname = (p.name() or "").lower()
                    if pname in CRITICAL_WINDOWS_PROCESSES:
                        result_status = "rejected"
                        detail = f"Refused to terminate critical Windows process '{pname}'."
                    else:
                        p.terminate()
                        _gone, alive = psutil.wait_procs([p], timeout=2)
                        if alive:
                            p.kill()
                        detail = f"Terminated PID {target_pid} ({pname})."
            elif action == "rescan":
                monitor.refresh_watchers()
                detail = "Triggered local folder watcher refresh."
        except psutil.NoSuchProcess:
            result_status = "already_exited"
            detail = f"PID {pid} already exited."
        except psutil.AccessDenied:
            result_status = "access_denied"
            detail = f"Access denied terminating PID {pid}."
        except Exception as exc:
            result_status = "error"
            detail = str(exc)[:180]

        send_with_backoff(
            "POST",
            f"{backend_url}/api/agent/command-result",
            headers,
            {"command_id": cmd_id, "action": action, "pid": pid, "status": result_status, "detail": detail},
            max_retries=1,
        )


def _resolve_win_known_folder(folder_guid_str: str) -> Optional[str]:
    """Resolves a Windows Known Folder via SHGetKnownFolderPath (shell32.dll)."""
    if platform.system() != "Windows":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        import uuid

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        g = uuid.UUID(folder_guid_str)
        guid = GUID(g.time_low, g.time_mid, g.time_hi_version, (ctypes.c_ubyte * 8).from_buffer_copy(g.bytes[8:]))
        path_ptr = ctypes.c_wchar_p()
        hr = ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path_ptr))
        try:
            if hr == 0 and path_ptr.value:
                return os.path.abspath(path_ptr.value)
        finally:
            if path_ptr.value:
                ctypes.windll.ole32.CoTaskMemFree(path_ptr)
    except Exception:
        pass
    return None


def discover_windows_folders() -> List[str]:
    """Discovers existing Downloads, Desktop, and Documents folders (including OneDrive & custom Known Folders)."""
    candidates: List[str] = []
    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        # 1. Authoritative Windows Known Folder API (handles custom/redirected/OneDrive Downloads)
        known_guids = (
            "{374DE290-123F-4565-9164-39C4925E467B}",  # FOLDERID_Downloads
            "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",  # FOLDERID_Desktop
            "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",  # FOLDERID_Documents
        )
        for guid_str in known_guids:
            resolved = _resolve_win_known_folder(guid_str)
            if resolved and os.path.basename(resolved).lower() != "dokumen":
                if os.path.isdir(resolved) and resolved not in candidates:
                    candidates.append(resolved)

        # 2. Registry User Shell Folders fallback
        try:
            import winreg
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                for val_name in ("{374DE290-123F-4565-9164-39C4925E467B}", "Desktop", "Personal"):
                    try:
                        raw_val, _ = winreg.QueryValueEx(key, val_name)
                        expanded = os.path.abspath(os.path.expandvars(raw_val))
                        if os.path.basename(expanded).lower() == "dokumen":
                            continue
                        if os.path.isdir(expanded) and expanded not in candidates:
                            candidates.append(expanded)
                    except OSError:
                        pass
        except Exception:
            pass

    # 3. Standard user profile & OneDrive (Personal / Commercial) roots
    onedrive_roots = [
        p for p in (
            os.getenv("OneDrive", "").strip(),
            os.getenv("OneDriveConsumer", "").strip(),
            os.getenv("OneDriveCommercial", "").strip(),
            os.path.join(home, "OneDrive"),
        ) if p
    ]
    for name in ("Downloads", "Desktop", "Documents"):
        search_paths = [os.path.join(home, name)] + [os.path.join(od, name) for od in onedrive_roots]
        for candidate in search_paths:
            if os.path.isdir(candidate) and candidate not in candidates:
                candidates.append(candidate)
    return candidates or [os.path.join(home, "Downloads")]


def load_config() -> Dict[str, Any]:
    """Loads agent configuration from agent_config.json, migrating legacy agent keys if needed."""
    defaults: Dict[str, Any] = {
        "backend_url": os.getenv("OMNI_BACKEND_URL", "http://127.0.0.1:8000"),
        "agent_id": None,
        "agent_token": os.getenv("OMNI_AGENT_TOKEN") or None,
        "monitored_folders": discover_windows_folders(),
        "exclusions": [".tmp", ".crdownload", ".part", "node_modules", ".git"],
        "paused": False,
        "enable_defender": True,
        "heartbeat_interval": int(os.getenv("OMNI_HEARTBEAT_INTERVAL", "15")),
    }
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    defaults.update(loaded)
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", CONFIG_PATH, exc)
    elif os.path.isfile(LEGACY_CONFIG_PATH):
        try:
            with open(LEGACY_CONFIG_PATH, "r", encoding="utf-8") as fh:
                legacy = json.load(fh)
                if isinstance(legacy, dict) and legacy.get("agent_token"):
                    for k in ("backend_url", "agent_id", "agent_token", "monitored_folders", "exclusions", "paused", "enable_defender"):
                        if k in legacy:
                            defaults[k] = legacy[k]
        except Exception:
            pass
    # Filter out stale/non-existent paths (e.g. from cloud/other host) and re-discover if empty
    valid_folders = [f for f in (defaults.get("monitored_folders") or []) if isinstance(f, str) and os.path.isdir(f)]
    if not valid_folders:
        valid_folders = discover_windows_folders()
    defaults["monitored_folders"] = valid_folders
    return defaults


def save_config(cfg: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp_path = f"{CONFIG_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.replace(tmp_path, CONFIG_PATH)


def _load_pending_events() -> List[Dict[str, Any]]:
    if not os.path.isfile(PENDING_QUEUE_PATH):
        return []
    try:
        with open(PENDING_QUEUE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_pending_events(items: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(PENDING_QUEUE_PATH), exist_ok=True)
    capped = items[-MAX_PENDING_EVENTS:]
    tmp_path = f"{PENDING_QUEUE_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(capped, fh)
    os.replace(tmp_path, PENDING_QUEUE_PATH)


def enroll_agent(backend_url: str, user_jwt: str, folders: Optional[List[str]] = None) -> Dict[str, Any]:
    cfg = load_config()
    target_folders = folders or cfg.get("monitored_folders") or discover_windows_folders()
    resp = requests.post(
        f"{backend_url.rstrip('/')}/api/agent/enroll",
        headers={"Authorization": f"Bearer {user_jwt.strip()}"},
        json={
            "hostname": socket.gethostname(),
            "os_info": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "agent_version": AGENT_VERSION,
            "monitored_folders": target_folders,
        },
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()
    cfg["backend_url"] = backend_url.rstrip("/")
    cfg["agent_id"] = data["agent_id"]
    cfg["agent_token"] = data["agent_token"]
    cfg["monitored_folders"] = data.get("monitored_folders", target_folders)
    cfg["paused"] = data.get("status") == "paused"
    save_config(cfg)
    logger.info("Enrolled device %s (%s) successfully.", cfg["agent_id"], socket.gethostname())
    return cfg


def send_with_backoff(
    method: str,
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    max_retries: int = 3,
) -> Optional[requests.Response]:
    delay = 1.0
    for attempt in range(max_retries):
        try:
            resp = requests.request(method, url, headers=headers, json=payload, timeout=10)
            if resp.status_code < 500:
                return resp
        except requests.RequestException:
            pass
        if attempt < max_retries - 1:
            time.sleep(delay)
            delay = min(delay * 2.0, 16.0)
    return None


def _is_another_agent_running() -> Optional[int]:
    """Returns PID of another active agent.py instance if one is already running."""
    current_pid = os.getpid()
    if os.path.isfile(PID_PATH):
        try:
            with open(PID_PATH, "r", encoding="utf-8") as fh:
                old_pid = int(fh.read().strip())
            if old_pid != current_pid and psutil.pid_exists(old_pid):
                proc = psutil.Process(old_pid)
                cmdline = " ".join(str(a) for a in (proc.cmdline() or []))
                if "agent.py" in cmdline:
                    return old_pid
        except Exception:
            pass
    return None


def _write_pid() -> None:
    os.makedirs(os.path.dirname(PID_PATH), exist_ok=True)
    with open(PID_PATH, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))


def _remove_pid() -> None:
    try:
        if os.path.isfile(PID_PATH):
            os.remove(PID_PATH)
    except OSError:
        pass


def stop_running_agent() -> bool:
    """Stops any running omni-agent process cleanly via PID file or cmdline scan."""
    stopped = False
    current_pid = os.getpid()
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            if p.info["pid"] == current_pid:
                continue
            cmdline = " ".join(str(a) for a in (p.info.get("cmdline") or []))
            if "agent.py" in cmdline and "--stop" not in cmdline and "--status" not in cmdline:
                p.terminate()
                p.wait(timeout=3.0)
                stopped = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
            continue
    _remove_pid()
    return stopped


def _load_known_files() -> Dict[str, List[float]]:
    if not os.path.isfile(KNOWN_FILES_PATH):
        return {}
    try:
        with open(KNOWN_FILES_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_known_files(known: Dict[str, List[float]]) -> None:
    os.makedirs(os.path.dirname(KNOWN_FILES_PATH), exist_ok=True)
    tmp_path = KNOWN_FILES_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(known, fh)
    os.replace(tmp_path, KNOWN_FILES_PATH)


def _snapshot_and_reconcile_folders(
    active_folders: List[str],
    exclusions: List[str],
    event_queue: queue.Queue,
) -> Dict[str, List[float]]:
    """
    On first run, snapshots existing files without re-scanning old files.
    On subsequent restarts, queues only newly added or modified files missed while stopped.
    """
    is_first_run = not os.path.isfile(KNOWN_FILES_PATH)
    known = _load_known_files()
    current: Dict[str, List[float]] = {}
    missed_count = 0

    for folder in active_folders:
        if not os.path.isdir(folder):
            continue
        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if not is_excluded_path(os.path.join(root, d), exclusions)]
            for fname in files:
                fpath = os.path.abspath(os.path.join(root, fname))
                if is_excluded_path(fpath, exclusions) or is_reparse_or_symlink(fpath):
                    continue
                try:
                    st = os.stat(fpath)
                    sig = [float(st.st_size), float(round(st.st_mtime, 2))]
                    current[fpath] = sig
                    if not is_first_run:
                        prev = known.get(fpath)
                        if prev is None:
                            event_queue.put_nowait(("file_created", fpath))
                            missed_count += 1
                        elif prev != sig:
                            event_queue.put_nowait(("file_modified", fpath))
                            missed_count += 1
                except (OSError, queue.Full):
                    continue

    _save_known_files(current)
    if is_first_run:
        logger.info("Indexed %d existing file(s) across monitored folders (baseline snapshot).", len(current))
    elif missed_count > 0:
        logger.info("Reconciled %d new/modified file(s) created while agent was offline.", missed_count)
    return current


def run_agent(override_folders: Optional[List[str]] = None) -> None:
    cfg = load_config()
    if not cfg.get("agent_token"):
        logger.error("Agent not enrolled. Run: python agent.py --enroll --token <YOUR_JWT>")
        sys.exit(1)

    existing_pid = _is_another_agent_running()
    if existing_pid:
        logger.info("Another OMNI-GUARD agent instance (PID %s) is already running. Exiting duplicate.", existing_pid)
        return

    backend_url = cfg.get("backend_url", "http://127.0.0.1:8000").rstrip("/")
    headers = {"X-Agent-Key": cfg["agent_token"]}
    folders = override_folders or cfg.get("monitored_folders") or discover_windows_folders()
    exclusions = cfg.get("exclusions") or []
    hb_interval = max(5, int(cfg.get("heartbeat_interval", 15)))
    defender_ok = check_defender_available() is not None

    running = True
    paused = bool(cfg.get("paused", False))
    connected = False
    last_event_at: Optional[str] = None
    last_scan_at: Optional[str] = None
    last_error: Optional[str] = None
    pending_events = _load_pending_events()

    def _handle_sig(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    monitor = FolderMonitor(
        folders=folders,
        exclusions=exclusions,
        paused_flag=lambda: paused,
    )
    active_folders = monitor.start()
    known_files = _snapshot_and_reconcile_folders(active_folders, exclusions, monitor.event_queue)
    _write_pid()
    logger.info("Agent %s started (Agent ID: %s, PID: %s)", AGENT_VERSION, cfg.get("agent_id"), os.getpid())
    logger.info("Monitoring state: %s (%d/%d folders active)", monitor.get_monitoring_state(), len(active_folders), len(monitor.folders))
    if monitor.skipped_folders:
        logger.warning("Unavailable folders: %s", monitor.skipped_folders)

    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)
    last_hb = 0.0
    last_refresh = time.monotonic()
    reconnect_backoff = 5.0
    next_hb_delay = 0.0

    def _flush_pending() -> None:
        nonlocal pending_events
        if not pending_events:
            return
        remaining: List[Dict[str, Any]] = []
        for idx, ev_payload in enumerate(pending_events):
            resp = send_with_backoff("POST", f"{backend_url}/api/agent/events", headers, ev_payload, max_retries=1)
            if resp is not None and resp.status_code == 200:
                continue
            remaining = pending_events[idx:]
            break
        if len(remaining) != len(pending_events):
            logger.info("Flushed %d queued endpoint event(s) to backend.", len(pending_events) - len(remaining))
            pending_events = remaining
            _save_pending_events(pending_events)

    try:
        while running:
            now = time.monotonic()
            if now - last_refresh >= 30.0:
                last_refresh = now
                monitor.refresh_watchers()

            if now - last_hb >= next_hb_delay:
                last_hb = now
                mon_state = monitor.get_monitoring_state()
                host_tel = _collect_host_telemetry()
                hb_payload = {
                    "agent_id": cfg.get("agent_id"),
                    "hostname": socket.gethostname(),
                    "os_info": f"{platform.system()} {platform.release()} ({platform.machine()})",
                    "agent_version": AGENT_VERSION,
                    "cpu_percent": host_tel["cpu_percent"],
                    "memory_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                    "ram_total_gb": host_tel["ram_total_gb"],
                    "ram_used_gb": host_tel["ram_used_gb"],
                    "disk_usage": host_tel["disk_usage"],
                    "network_info": host_tel["network_info"],
                    "startup_apps": host_tel["startup_apps"],
                    "logged_in_user": host_tel["logged_in_user"],
                    "processes": host_tel["processes"],
                    "defender_available": defender_ok,
                    "status": "paused" if paused else ("error" if mon_state == "Error" else "active"),
                    "monitoring_status": mon_state,
                    "configured_folder_count": len(monitor.folders),
                    "active_folder_count": len(monitor.active_folders),
                    "active_folders": monitor.active_folders,
                    "skipped_folders": monitor.skipped_folders,
                    "last_event_at": last_event_at,
                    "last_scan_at": last_scan_at,
                    "last_error": last_error,
                }
                hb_resp = send_with_backoff("POST", f"{backend_url}/api/agent/heartbeat", headers, hb_payload, max_retries=2)
                if hb_resp is not None and hb_resp.status_code == 200:
                    was_disconnected = not connected
                    if was_disconnected:
                        logger.info("Connected to OMNI-GUARD backend at %s", backend_url)
                        connected = True
                        monitor.refresh_watchers()
                    reconnect_backoff = 5.0
                    next_hb_delay = float(hb_interval)
                    last_error = None
                    _flush_pending()
                    hb_data = hb_resp.json()
                    new_paused = hb_data.get("agent_status") == "paused"
                    if new_paused != paused:
                        paused = new_paused
                        cfg["paused"] = paused
                        save_config(cfg)
                        logger.info("Monitoring state updated from backend: %s", "paused" if paused else "active")
                    remote_folders = hb_data.get("monitored_folders") or folders
                    remote_excl = hb_data.get("exclusions") or exclusions
                    if not override_folders and (remote_folders != folders or remote_excl != exclusions):
                        folders = remote_folders
                        exclusions = remote_excl
                        active_folders = monitor.reconfigure(folders, exclusions)
                        known_files = _snapshot_and_reconcile_folders(active_folders, exclusions, monitor.event_queue)
                        cfg["monitored_folders"] = folders
                        cfg["exclusions"] = exclusions
                        save_config(cfg)
                    pending_cmds = hb_data.get("pending_commands") or []
                    if pending_cmds:
                        _execute_pending_commands(pending_cmds, backend_url, headers, monitor)
                        logger.info("Reconfigured monitored folders (%d/%d active)", len(active_folders), len(monitor.folders))
                elif hb_resp is not None:
                    connected = False
                    last_error = f"Heartbeat rejected (HTTP {hb_resp.status_code})"
                    logger.warning("%s: %s", last_error, hb_resp.text[:160])
                    next_hb_delay = reconnect_backoff
                    reconnect_backoff = min(reconnect_backoff * 2.0, 60.0)
                else:
                    last_error = f"Backend unreachable at {backend_url}"
                    if connected:
                        logger.warning("Lost connection to backend at %s; retrying with backoff (%.0fs).", backend_url, reconnect_backoff)
                    else:
                        logger.warning("Backend unreachable at %s; retrying in %.0fs.", backend_url, reconnect_backoff)
                    connected = False
                    next_hb_delay = reconnect_backoff
                    reconnect_backoff = min(reconnect_backoff * 2.0, 60.0)

            try:
                event_type, file_path = monitor.event_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            logger.info("Detected %s: %s", event_type, file_path)
            event_id = f"EVT-{int(time.time())}-{secrets.token_hex(3).upper()}"
            if event_type == "file_deleted":
                known_files.pop(os.path.abspath(file_path), None)
                _save_known_files(known_files)
                analysis: Dict[str, Any] = {
                    "event_id": event_id,
                    "agent_id": cfg.get("agent_id"),
                    "event_type": "file_deleted",
                    "file_name": os.path.basename(file_path),
                    "file_path": file_path,
                    "source_path": file_path,
                    "file_size": 0,
                    "file_type": "Deleted File",
                    "sha256": None,
                    "md5": None,
                    "status": "completed",
                    "risk_score": 0,
                    "risk_level": "CLEAN",
                    "verdict": "FILE DELETED",
                    "threat_title": f"File Deleted: {os.path.basename(file_path)}",
                    "ai_summary": f"File '{os.path.basename(file_path)}' was deleted from monitored directory.",
                    "recommendation": "Verify deletion was expected if file belonged to sensitive data.",
                    "findings": {"event": "file_deleted", "path": file_path, "detection_reason": "Filesystem delete event"},
                    "quarantined": False,
                }
            elif event_type == "suspicious_burst":
                analysis = {
                    "event_id": event_id,
                    "agent_id": cfg.get("agent_id"),
                    "event_type": "suspicious_burst",
                    "file_name": os.path.basename(file_path),
                    "file_path": file_path,
                    "source_path": file_path,
                    "file_size": 0,
                    "file_type": "Filesystem Activity Burst",
                    "sha256": None,
                    "md5": None,
                    "status": "completed",
                    "risk_score": 78,
                    "risk_level": "HIGH",
                    "verdict": "SUSPICIOUS RAPID FILE ACTIVITY",
                    "threat_title": "Behavior.Filesystem.RapidBurst",
                    "ai_summary": "Rapid unusual sequence of filesystem modifications detected in monitored directory.",
                    "recommendation": "Inspect recent processes modifying files in this folder.",
                    "findings": {"event": "suspicious_burst", "sample_path": file_path, "detection_reason": "Rapid burst of filesystem changes"},
                    "quarantined": False,
                }
            else:
                if not wait_for_file_stability(file_path):
                    logger.info("Skipped unstable or locked file: %s", file_path)
                    continue

                abs_path = os.path.abspath(file_path)
                try:
                    st = os.stat(abs_path)
                    file_size_now = int(st.st_size)
                    known_files[abs_path] = [float(st.st_size), float(round(st.st_mtime, 2))]
                    _save_known_files(known_files)
                except OSError:
                    file_size_now = 0

                mime_now, _ = mimetypes.guess_type(abs_path)
                _, ext_now = os.path.splitext(abs_path.lower())
                scanning_payload: Dict[str, Any] = {
                    "event_id": event_id,
                    "agent_id": cfg.get("agent_id"),
                    "event_type": event_type,
                    "file_name": os.path.basename(abs_path),
                    "file_path": abs_path,
                    "source_path": abs_path,
                    "file_size": file_size_now,
                    "file_type": mime_now or ext_now or "unknown",
                    "sha256": None,
                    "md5": None,
                    "status": "scanning",
                    "risk_score": 0,
                    "risk_level": "PENDING",
                    "verdict": "SCANNING",
                    "threat_title": f"Scanning: {os.path.basename(abs_path)}",
                    "ai_summary": f"File stability verified ({file_size_now} bytes). Running static & Defender checks...",
                    "recommendation": "Scan in progress. Wait for completion before opening.",
                    "findings": {"event": event_type, "detection_reason": "New/modified file detected; scan in progress"},
                }
                send_with_backoff("POST", f"{backend_url}/api/agent/events", headers, scanning_payload, max_retries=1)

                analysis = analyze_local_file(abs_path, enable_defender=bool(cfg.get("enable_defender", True)))
                analysis["event_id"] = event_id
                analysis["agent_id"] = cfg.get("agent_id")
                analysis["event_type"] = event_type
                analysis["file_path"] = abs_path
                last_scan_at = datetime.now(timezone.utc).isoformat()

            last_event_at = datetime.now(timezone.utc).isoformat()
            ev_resp = send_with_backoff("POST", f"{backend_url}/api/agent/events", headers, analysis, max_retries=2)
            if ev_resp is not None and ev_resp.status_code == 200:
                logger.info("Reported %s (%s) -> %s (%s/100)", analysis["file_name"], event_type, analysis["verdict"], analysis["risk_score"])
            else:
                pending_events.append(analysis)
                _save_pending_events(pending_events)
                logger.warning("Queued event %s locally for retry (queue size=%d).", analysis["file_name"], len(pending_events))
    finally:
        monitor.stop()
        _remove_pid()
        logger.info("Shutdown complete.")


def main() -> None:
    parser = argparse.ArgumentParser(description="OMNI-GUARD Windows Endpoint Monitoring Agent")
    parser.add_argument("--enroll", action="store_true", help="Enroll this Windows host with the OMNI-GUARD backend")
    parser.add_argument("--token", type=str, help="Authenticated operator JWT token for enrollment")
    parser.add_argument("--bootstrap", type=str, help="Path to enroll_bootstrap.json containing backend_url and enroll_token")
    parser.add_argument("--backend", type=str, default=os.getenv("OMNI_BACKEND_URL", "http://127.0.0.1:8000"), help="OMNI-GUARD backend base URL")
    parser.add_argument("--folder", action="append", help="Explicit folder(s) to monitor")
    parser.add_argument("--once", type=str, help="Analyze a single file and print result")
    parser.add_argument("--status", action="store_true", help="Print local agent diagnostics")
    parser.add_argument("--pause", action="store_true", help="Pause monitoring in local config")
    parser.add_argument("--resume", action="store_true", help="Resume monitoring in local config")
    parser.add_argument("--stop", action="store_true", help="Stop running local endpoint agent process")
    parser.add_argument("--uninstall-revoke", action="store_true", help="Revoke this device on backend during uninstall")
    parser.add_argument("--logs", type=int, nargs="?", const=50, help="Print last N lines of agent log")
    parser.add_argument("--login", type=str, help="Optional operator label when launched from dashboard")
    args = parser.parse_args()

    if args.stop:
        stopped = stop_running_agent()
        print("[OMNI-AGENT] Stopped running agent." if stopped else "[OMNI-AGENT] No running agent process found.")
        return

    if args.logs is not None:
        if os.path.isfile(LOG_PATH):
            with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[-args.logs:]
            print("".join(lines))
        else:
            print("[OMNI-AGENT] No log file yet.")
        return

    if args.uninstall_revoke:
        stop_running_agent()
        cfg = load_config()
        b_url = (cfg.get("backend_url") or "").rstrip("/")
        ag_tok = cfg.get("agent_token")
        if b_url and ag_tok:
            try:
                requests.post(f"{b_url}/api/agent/self-revoke", headers={"X-Agent-Key": ag_tok}, timeout=8)
            except Exception:
                pass
        cfg["agent_token"] = None
        save_config(cfg)
        print("[OMNI-AGENT] Device revoked and local agent stopped.")
        return

    if args.enroll:
        enroll_token = args.token
        enroll_backend = args.backend
        bootstrap_path = args.bootstrap
        if bootstrap_path and os.path.isfile(bootstrap_path):
            with open(bootstrap_path, "r", encoding="utf-8") as bfh:
                bdata = json.load(bfh)
            enroll_token = bdata.get("enroll_token") or enroll_token
            enroll_backend = bdata.get("backend_url") or enroll_backend
        if not enroll_token:
            print("[OMNI-AGENT] --token <JWT> or --bootstrap <file> is required with --enroll.")
            sys.exit(1)
        cfg = enroll_agent(enroll_backend, enroll_token, args.folder)
        if bootstrap_path and os.path.isfile(bootstrap_path):
            try:
                os.remove(bootstrap_path)
            except OSError:
                pass
        print(f"[OMNI-AGENT] Enrolled successfully as {cfg['agent_id']}. Config saved to {CONFIG_PATH}.")
        return

    if args.pause or args.resume:
        cfg = load_config()
        cfg["paused"] = bool(args.pause)
        save_config(cfg)
        print(f"[OMNI-AGENT] Monitoring {'paused' if cfg['paused'] else 'resumed'}.")
        return

    if args.status:
        cfg = load_config()
        print(json.dumps({
            "agent_id": cfg.get("agent_id"),
            "enrolled": bool(cfg.get("agent_token")),
            "backend_url": cfg.get("backend_url"),
            "monitored_folders": cfg.get("monitored_folders"),
            "exclusions": cfg.get("exclusions"),
            "paused": cfg.get("paused", False),
            "defender_available": check_defender_available() is not None,
            "version": AGENT_VERSION,
            "config_path": CONFIG_PATH,
            "log_path": LOG_PATH,
        }, indent=2))
        return

    if args.once:
        res = analyze_local_file(os.path.abspath(args.once))
        print(json.dumps(res, indent=2))
        return

    run_agent(override_folders=args.folder)


if __name__ == "__main__":
    main()
