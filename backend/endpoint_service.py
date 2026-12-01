"""
OMNI-GUARD Enterprise Endpoint Security & Live Telemetry Service
Provides:
1. Server-Sent Events (SSE) live event broadcasting with strict user isolation.
2. Endpoint Agent enrollment, secure API key hashing, and heartbeat tracking.
3. Safe Windows Filesystem Quarantine & Collision-Resistant Isolation with SHA-256 verification.
4. Safe Restoration with path-traversal defense and OS system directory protection.
5. Notification deduplication and dispatch.
"""

import os
import sys
import socket
import json
import time
import shutil
import hashlib
import asyncio
import math
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple, AsyncGenerator
from sqlalchemy.orm import Session, joinedload

from models import (
    User,
    EndpointAgent,
    EndpointEvent,
    QuarantineRecord,
    SecurityScan,
    Notification,
    AuditLog
)

# Protected Windows and System Root Directories
WINDOWS_CRITICAL_PATHS = [
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\system volume information",
    r"c:\$recycle.bin",
    r"c:\recovery"
]


def is_protected_system_path(file_path: str) -> bool:
    """Detects if a path resides within critical OS directories that must never be altered."""
    normalized = os.path.abspath(file_path).lower()
    for crit in WINDOWS_CRITICAL_PATHS:
        if normalized == crit or normalized.startswith(crit + os.sep):
            return True
    return False


def hash_agent_token(token: str) -> str:
    """Produces deterministic cryptographic hash for agent API tokens."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


class SSEEventManager:
    """
    Manages live Server-Sent Events (SSE) subscriptions keyed strictly by authenticated user_id.
    Zero cross-user data leakage.
    """

    def __init__(self):
        self._subscribers: Dict[int, List[asyncio.Queue]] = {}
        self._admin_subscribers: List[asyncio.Queue] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def subscribe_admin(self) -> asyncio.Queue:
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._admin_subscribers.append(queue)
        return queue

    def unsubscribe_admin(self, queue: asyncio.Queue) -> None:
        self._admin_subscribers = [q for q in self._admin_subscribers if q is not queue]

    def notify_admin_sync(self, domain: str, action: str = "updated") -> None:
        """Thread-safe notification to all connected Admin SSE subscribers."""
        if not self._admin_subscribers:
            return
        payload = {
            "event": "admin_sync",
            "data": {
                "domain": domain,
                "action": action,
                "serverTime": datetime.now(timezone.utc).isoformat(),
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        for queue in list(self._admin_subscribers):
            try:
                if self._loop and self._loop.is_running():
                    self._loop.call_soon_threadsafe(self._safe_put, queue, payload)
                else:
                    self._safe_put(queue, payload)
            except Exception:
                pass

    @staticmethod
    def _safe_put(queue: asyncio.Queue, payload: Dict[str, Any]) -> None:
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    def subscribe(self, user_id: int) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._subscribers.setdefault(user_id, []).append(queue)
        return queue

    def unsubscribe(self, user_id: int, queue: asyncio.Queue) -> None:
        if user_id in self._subscribers:
            self._subscribers[user_id] = [q for q in self._subscribers[user_id] if q is not queue]
            if not self._subscribers[user_id]:
                del self._subscribers[user_id]

    async def broadcast_to_user(self, user_id: int, event_type: str, data: Dict[str, Any]) -> None:
        if user_id not in self._subscribers:
            return

        payload = {
            "event": event_type,
            "data": data,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        for queue in list(self._subscribers[user_id]):
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                pass


# Global singleton instance
sse_manager = SSEEventManager()


class EndpointSecurityService:
    """
    Core business logic for Endpoint Agents, Event Streaming, and Safe Responses.
    """

    @staticmethod
    def enroll_agent(
        db: Session,
        user_id: int,
        hostname: str,
        os_info: Optional[str] = None,
        agent_version: str = "v2.1",
        monitored_folders: Optional[List[str]] = None
    ) -> Tuple[EndpointAgent, str]:
        """Enrolls or re-enrolls an endpoint agent for the authenticated operator."""
        # Generate high-entropy API token
        raw_token = f"omni_agt_{hashlib.sha256(os.urandom(32)).hexdigest()[:40]}"
        token_hash = hash_agent_token(raw_token)

        agent_id = f"AGT-{hashlib.sha256(f'{user_id}-{hostname}-{time.time()}'.encode()).hexdigest()[:12].upper()}"

        downloads_dir = os.path.join(os.path.expanduser("~"), "Downloads")
        onedrive_downloads = os.path.join(os.path.expanduser("~"), "OneDrive", "Downloads")
        if monitored_folders:
            default_folders = list(monitored_folders)
            if os.path.isdir(downloads_dir) and downloads_dir not in default_folders:
                default_folders.insert(0, downloads_dir)
        else:
            default_folders = [downloads_dir]
            if os.path.isdir(onedrive_downloads):
                default_folders.append(onedrive_downloads)
            for extra in ("Desktop", "Documents"):
                p = os.path.join(os.path.expanduser("~"), extra)
                if os.path.isdir(p):
                    default_folders.append(p)

        # Deactivate any previous agent on the same hostname for this user
        existing = db.query(EndpointAgent).filter(
            EndpointAgent.user_id == user_id,
            EndpointAgent.hostname == hostname
        ).all()
        for old in existing:
            old.status = "superseded"

        agent = EndpointAgent(
            agent_id=agent_id,
            user_id=user_id,
            hostname=hostname,
            os_info=os_info or "Windows 11 x64",
            status="active",
            agent_version=agent_version,
            api_key_hash=token_hash,
            monitored_folders=json.dumps(default_folders),
            exclusions=json.dumps([".tmp", ".crdownload", ".part", "node_modules", ".git"]),
            defender_available=0,
            cpu_percent=0.0,
            memory_mb=0.0,
            last_heartbeat=datetime.now(timezone.utc),
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc)
        )
        db.add(agent)
        db.commit()
        db.refresh(agent)

        return agent, raw_token

    @staticmethod
    def verify_agent(db: Session, token: str) -> Optional[EndpointAgent]:
        """Authenticates an agent token against the database."""
        token_hash = hash_agent_token(token)
        agent = db.query(EndpointAgent).filter(
            EndpointAgent.api_key_hash == token_hash,
            EndpointAgent.status.in_(["active", "paused"])
        ).first()
        return agent

    @staticmethod
    def update_heartbeat(
        db: Session,
        agent: EndpointAgent,
        cpu_percent: float = 0.0,
        memory_mb: float = 0.0,
        defender_available: bool = False,
        status: str = "active"
    ) -> EndpointAgent:
        """Updates agent telemetry and heartbeat."""
        agent.cpu_percent = cpu_percent
        agent.memory_mb = memory_mb
        agent.defender_available = 1 if defender_available else 0
        agent.status = status if agent.status != "paused" else "paused"
        agent.last_heartbeat = datetime.now(timezone.utc)
        agent.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(agent)

        # Broadcast live heartbeat to operator's SSE session
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(
                sse_manager.broadcast_to_user(
                    user_id=agent.user_id,
                    event_type="heartbeat",
                    data={
                        "agent_id": agent.agent_id,
                        "hostname": agent.hostname,
                        "status": "online",
                        "display_status": "Connected",
                        "connection_state": "CONNECTED",
                        "is_online": True,
                        "last_heartbeat_iso": agent.last_heartbeat.isoformat(),
                        "last_heartbeat": agent.last_heartbeat.strftime("%d %b %Y, %I:%M:%S %p"),
                        "cpu_percent": round(agent.cpu_percent or 0.0, 1),
                        "ram_percent": round((agent.memory_mb / 16384) * 100, 1) if agent.memory_mb else 0.0,
                        "defender_available": bool(agent.defender_available),
                        "defender_active": bool(agent.defender_available),
                        "monitored_folders": json.loads(agent.monitored_folders or "[]")
                    }
                )
            )
        except RuntimeError:
            pass

        return agent

    @staticmethod
    @staticmethod
    def map_scan_status(
        raw_status: Optional[str],
        verdict: Optional[str],
        risk_score: int,
        quarantined: bool = False,
    ) -> str:
        if quarantined:
            return "Quarantined"
        st = (raw_status or "").lower()
        vd = (verdict or "").upper()
        if st == "pending":
            return "Pending"
        if st == "scanning" or vd == "SCANNING":
            return "Scanning"
        if st == "failed" or "FAILED" in vd:
            return "Scan Failed"
        if st in ("unsupported", "not_scanned") or "UNAVAILABLE" in vd or "NOT SCANNED" in vd:
            return "Not Scanned"
        if risk_score >= 70 or "MALICIOUS" in vd:
            return "Malicious"
        if risk_score >= 40 or "SUSPICIOUS" in vd:
            return "Suspicious"
        return "Clean"

    @staticmethod
    def record_endpoint_event(
        db: Session,
        user_id: int,
        agent_id: Optional[str],
        event_type: str,
        source_path: str,
        file_name: str,
        file_size: int,
        file_type: str,
        sha256: Optional[str],
        md5: Optional[str],
        risk_score: int,
        verdict: str,
        risk_level: str,
        confidence_score: int = 85,
        confidence_level: str = "HIGH",
        threat_title: Optional[str] = None,
        ai_summary: Optional[str] = None,
        recommendation: Optional[str] = None,
        findings: Optional[Dict[str, Any]] = None,
        quarantined: bool = False,
        event_id: Optional[str] = None,
        status: str = "completed",
    ) -> EndpointEvent:
        """Persists or updates an endpoint event and broadcasts real-time SSE updates."""
        now_utc = datetime.now(timezone.utc)
        event = None
        if event_id:
            event = (
                db.query(EndpointEvent)
                .filter(EndpointEvent.event_id == event_id, EndpointEvent.user_id == user_id)
                .first()
            )

        if event is None and sha256:
            recent_cutoff = now_utc - timedelta(seconds=60)
            existing_ev = (
                db.query(EndpointEvent)
                .filter(
                    EndpointEvent.user_id == user_id,
                    EndpointEvent.source_path == source_path,
                    EndpointEvent.sha256 == sha256,
                    EndpointEvent.created_at >= recent_cutoff,
                )
                .order_by(EndpointEvent.created_at.desc())
                .first()
            )
            if existing_ev:
                return existing_ev

        resolved_rec = recommendation or (
            "Scan in progress. Wait for completion before opening."
            if status in ("pending", "scanning")
            else (
                "Immediately quarantine this payload and avoid opening."
                if risk_score >= 70
                else "Artifact evaluated. No immediate containment required."
            )
        )

        if event is not None:
            event.file_size = file_size or event.file_size
            event.file_type = file_type or event.file_type
            event.sha256 = sha256 or event.sha256
            event.md5 = md5 or event.md5
            event.status = status
            event.verdict = verdict
            event.risk_score = risk_score
            event.risk_level = risk_level
            event.confidence_score = confidence_score
            event.confidence_level = confidence_level
            event.threat_title = threat_title or f"{verdict}: {file_name}"
            event.ai_summary = ai_summary
            event.recommendation = resolved_rec
            event.findings_json = json.dumps(findings or {})
            event.quarantined = 1 if quarantined else event.quarantined
            if status not in ("pending", "scanning"):
                event.completed_at = now_utc
        else:
            event_uid = event_id or f"EVT-{int(time.time())}-{hashlib.md5(f'{file_name}-{source_path}-{time.time()}'.encode()).hexdigest()[:6].upper()}"
            event = EndpointEvent(
                event_id=event_uid,
                agent_id=agent_id,
                user_id=user_id,
                event_type=event_type,
                source_path=source_path,
                file_name=file_name,
                file_size=file_size,
                file_type=file_type,
                sha256=sha256,
                md5=md5,
                status=status,
                verdict=verdict,
                risk_score=risk_score,
                risk_level=risk_level,
                confidence_score=confidence_score,
                confidence_level=confidence_level,
                threat_title=threat_title or f"{verdict}: {file_name}",
                ai_summary=ai_summary,
                recommendation=resolved_rec,
                findings_json=json.dumps(findings or {}),
                quarantined=1 if quarantined else 0,
                acknowledged=0,
                created_at=now_utc,
                completed_at=None if status in ("pending", "scanning") else now_utc
            )
            db.add(event)

        created_notif = None
        if status not in ("pending", "scanning"):
            # Mirror final scan result to SecurityScan for dashboard and historical audit compatibility
            scan_rec = SecurityScan(
                user_id=user_id,
                scan_type="file" if event_type.startswith("file") else "endpoint",
                target=file_name,
                verdict=verdict,
                risk_score=risk_score,
                confidence_score=confidence_score,
                confidence_level=confidence_level,
                scanner_version="omni-sentinel-v2.4",
                status="quarantined" if quarantined else status,
                hash_val=sha256,
                request_metadata=json.dumps({"sourcePath": source_path, "fileSize": file_size, "fileType": file_type, "eventId": event.event_id}),
                findings=json.dumps(findings or {}),
                created_at=now_utc,
                completed_at=now_utc
            )
            db.add(scan_rec)

            # Severity-based alert dispatch
            user = db.query(User).filter(User.id == user_id).first()
            folder_loc = os.path.dirname(source_path) if source_path else "Monitored folder"
            det_reason = (findings or {}).get("detection_reason") or event.ai_summary or verdict

            if risk_score >= 40 or "MALICIOUS" in verdict.upper() or "SUSPICIOUS" in verdict.upper():
                notif_type = "danger" if risk_score >= 70 else "warning"
                alert_marker = f"[{event.event_id}]"
                existing_notif = db.query(Notification).filter(
                    Notification.user_id == user_id,
                    Notification.message.like(f"%{alert_marker}%"),
                ).first()
                if not existing_notif:
                    notif = Notification(
                        user_id=user_id,
                        title=f"{risk_level} Threat Detected: {file_name} ({risk_score}/100)",
                        message=f"{alert_marker} Folder: {folder_loc} | Reason: {det_reason} | Status: Completed. {event.recommendation}",
                        notification_type=notif_type,
                        is_read=0,
                        created_at=now_utc
                    )
                    db.add(notif)
                    created_notif = notif

                if user:
                    audit = AuditLog(
                        actor_user_id=user.id,
                        actor_email=user.email,
                        action="ENDPOINT_THREAT_DETECTED",
                        target_type="file",
                        target_id=file_name,
                        severity="CRITICAL" if risk_score >= 80 else "WARNING",
                        details=f"Threat detected by agent: {file_name} ({verdict}, score {risk_score})",
                        created_at=now_utc
                    )
                    db.add(audit)
            else:
                # Check if user opted out of safe-file notifications via NotificationPreference.low_channels_json
                from models import NotificationPreference
                pref = db.query(NotificationPreference).filter(NotificationPreference.user_id == user_id).first()
                notify_safe = True
                if pref and pref.low_channels_json:
                    try:
                        low_ch = json.loads(pref.low_channels_json)
                        if isinstance(low_ch, list) and "suppress_safe" in low_ch:
                            notify_safe = False
                    except Exception:
                        pass

                alert_marker = f"[{event.event_id}]"
                if notify_safe:
                    existing_notif = db.query(Notification).filter(
                        Notification.user_id == user_id,
                        Notification.message.like(f"%{alert_marker}%"),
                    ).first()
                    if not existing_notif:
                        notif = Notification(
                            user_id=user_id,
                            title=f"File scanned — No significant threats detected ({file_name})",
                            message=f"{alert_marker} Folder: {folder_loc} | Classification: {risk_level} ({risk_score}/100) | {det_reason}",
                            notification_type="info" if risk_score < 15 else "success",
                            is_read=0,
                            created_at=now_utc
                        )
                        db.add(notif)
                        created_notif = notif

                if user:
                    audit = AuditLog(
                        actor_user_id=user.id,
                        actor_email=user.email,
                        action="ENDPOINT_FILE_SCANNED_CLEAN",
                        target_type="file",
                        target_id=file_name,
                        severity="INFO",
                        details=f"File evaluated by agent: {file_name} ({verdict})",
                        created_at=now_utc
                    )
                    db.add(audit)
                if user:
                    audit = AuditLog(
                        actor_user_id=user.id,
                        actor_email=user.email,
                        action="ENDPOINT_FILE_SCANNED_CLEAN",
                        target_type="file",
                        target_id=file_name,
                        severity="INFO",
                        details=f"File evaluated by agent: {file_name} ({verdict})",
                        created_at=now_utc
                    )
                    db.add(audit)

        db.commit()
        db.refresh(event)

        agent_obj = db.query(EndpointAgent).filter(EndpointAgent.agent_id == event.agent_id).first() if event.agent_id else None
        device_name = agent_obj.hostname if agent_obj else socket.gethostname()
        scan_status_label = EndpointSecurityService.map_scan_status(event.status, event.verdict, event.risk_score, bool(event.quarantined))
        detection_reason = (findings or {}).get("detection_reason") or event.ai_summary or event.verdict

        # Broadcast live to SSE subscribers if running event loop exists
        try:
            loop = asyncio.get_running_loop()
            event_payload = {
                "id": event.event_id,
                "event_id": event.event_id,
                "title": event.threat_title or f"{event.verdict}: {event.file_name}",
                "threat_title": event.threat_title or f"{event.verdict}: {event.file_name}",
                "target": event.file_name,
                "file_name": event.file_name,
                "file_size": event.file_size,
                "file_type": event.file_type,
                "device_name": device_name,
                "target_path": event.source_path,
                "source_path": event.source_path,
                "sourcePath": event.source_path,
                "vector": "File" if event_type.startswith("file") else "Endpoint",
                "severity": "Pending" if scan_status_label in ("Pending", "Scanning") else risk_level.capitalize(),
                "riskScore": event.risk_score,
                "risk_score": event.risk_score,
                "verdict": event.verdict,
                "scan_status": scan_status_label,
                "status": scan_status_label,
                "threat_classification": event.verdict,
                "detection_reason": detection_reason,
                "detectedAt": event.created_at.strftime("%d %b %Y, %I:%M:%S %p"),
                "timestamp": event.created_at.isoformat(),
                "aiSummary": event.ai_summary or event.recommendation or f"Static scan completed: {event.verdict}.",
                "recommendation": event.recommendation or "No intervention required.",
                "sha256": event.sha256 or "",
                "isEndpointEvent": True,
                "acknowledged": bool(event.acknowledged),
                "quarantined": bool(event.quarantined),
                "indicators": [
                    f"Hash: {event.sha256[:16]}..." if event.sha256 else "Hash: Pending",
                    f"Verdict: {event.verdict}",
                    f"Score: {event.risk_score}/100" if scan_status_label not in ("Pending", "Scanning") else "Score: Pending",
                ],
            }

            loop.create_task(
                sse_manager.broadcast_to_user(
                    user_id=user_id,
                    event_type="threat_detected",
                    data=event_payload
                )
            )
            # Also broadcast as new_event for any listener expecting new_event
            loop.create_task(
                sse_manager.broadcast_to_user(
                    user_id=user_id,
                    event_type="new_event",
                    data={"event": event_payload, **event_payload}
                )
            )
            if created_notif is not None:
                loop.create_task(
                    sse_manager.broadcast_to_user(
                        user_id=user_id,
                        event_type="notification_created",
                        data={
                            "id": created_notif.id,
                            "title": created_notif.title,
                            "message": created_notif.message,
                            "type": created_notif.notification_type,
                            "is_read": False,
                            "event_id": event.event_id,
                            "created_at": created_notif.created_at.isoformat(),
                        },
                    )
                )
        except RuntimeError:
            pass

        return event

    @staticmethod
    def safe_quarantine(
        db: Session,
        user_id: int,
        file_path_or_name: str,
        vault_dir: str,
        expected_sha256: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Safely isolates a suspect file into the restrictive vault directory.
        Enforces path traversal defenses and Windows system directory protection.
        """
        os.makedirs(vault_dir, exist_ok=True)

        # Clean and sanitize target path
        target_path = file_path_or_name.strip().replace("\x00", "")

        # Look up candidate file
        resolved_file = None
        if os.path.isabs(target_path) and os.path.exists(target_path):
            resolved_file = target_path
        else:
            # Check monitored folders (Downloads, etc.)
            filename_only = os.path.basename(target_path)
            candidate_downloads = os.path.join(os.path.expanduser("~/Downloads"), filename_only)
            candidate_desktop = os.path.join(os.path.expanduser("~/Desktop"), filename_only)
            if os.path.exists(candidate_downloads):
                resolved_file = candidate_downloads
            elif os.path.exists(candidate_desktop):
                resolved_file = candidate_desktop
            elif os.path.exists(filename_only):
                resolved_file = os.path.abspath(filename_only)

        if not resolved_file or not os.path.isfile(resolved_file):
            return {
                "success": False,
                "error": f"File '{file_path_or_name}' not found on disk for containment."
            }

        # Guard against system-critical directory alteration
        if is_protected_system_path(resolved_file):
            return {
                "success": False,
                "error": "Access denied: System-critical Windows OS files cannot be quarantined."
            }

        # Compute genuine SHA-256
        sha256_hash = hashlib.sha256()
        file_size = 0
        try:
            with open(resolved_file, "rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)
                    file_size += len(chunk)
            computed_sha = sha256_hash.hexdigest()
        except Exception as e:
            return {"success": False, "error": f"Cannot read source file for verification: {e}"}

        # Verify hash match if expectation provided
        if expected_sha256 and expected_sha256.lower() != computed_sha.lower():
            return {
                "success": False,
                "error": f"Security violation: SHA-256 mismatch before containment. Expected {expected_sha256[:8]}..., found {computed_sha[:8]}..."
            }

        filename_clean = os.path.basename(resolved_file)
        vault_filename = f"{computed_sha[:16]}_{filename_clean}.quarantined"
        target_vault_path = os.path.join(vault_dir, vault_filename)
        if os.path.exists(target_vault_path):
            target_vault_path = os.path.join(vault_dir, f"{computed_sha[:16]}_{int(time.time())}_{filename_clean}.quarantined")

        try:
            # Copy first, verify SHA-256 integrity of vault copy, lock permissions, then remove original
            shutil.copy2(resolved_file, target_vault_path)
            verify_h = hashlib.sha256()
            with open(target_vault_path, "rb") as vf:
                while chunk := vf.read(65536):
                    verify_h.update(chunk)
            if verify_h.hexdigest().lower() != computed_sha.lower():
                try:
                    os.remove(target_vault_path)
                except OSError:
                    pass
                return {"success": False, "error": "Quarantine integrity verification failed; original file left untouched."}
            try:
                os.chmod(target_vault_path, 0o400)
            except Exception:
                pass
            os.remove(resolved_file)
        except PermissionError as pe:
            return {"success": False, "error": f"Permission denied or file in use: {pe}"}
        except Exception as e:
            return {"success": False, "error": f"Failed to physically isolate file: {e}"}

        # Record in quarantine ledger
        record = QuarantineRecord(
            user_id=user_id,
            file_name=filename_clean,
            original_path=resolved_file,
            vault_path=target_vault_path,
            sha256=computed_sha,
            file_size=file_size,
            quarantined_by="user",
            status="quarantined",
            quarantined_at=datetime.now(timezone.utc)
        )
        db.add(record)

        # Update event and scan statuses
        db.query(EndpointEvent).filter(
            EndpointEvent.user_id == user_id,
            (EndpointEvent.file_name == filename_clean) | (EndpointEvent.sha256 == computed_sha)
        ).update({"quarantined": 1, "status": "quarantined"})

        db.query(SecurityScan).filter(
            SecurityScan.user_id == user_id,
            (SecurityScan.target == filename_clean) | (SecurityScan.hash_val == computed_sha)
        ).update({"status": "quarantined"})

        db.commit()

        return {
            "success": True,
            "message": f"Artifact '{filename_clean}' verified (SHA-256: {computed_sha[:12]}...) and safely quarantined to vault.",
            "record_id": record.id,
            "file_name": filename_clean,
            "vault_path": target_vault_path,
            "sha256": computed_sha
        }

    @staticmethod
    def is_protected_system_path(path: str) -> bool:
        return is_protected_system_path(path)

    @staticmethod
    def safe_restore(
        db: Session,
        user_id: int,
        file_name: Optional[str] = None,
        vault_dir: str = "",
        destination_override: Optional[str] = None,
        record_id: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        Safely restores a quarantined artifact to disk with verification.
        Prevents accidental overwrite of unrelated existing files.
        """
        # Find quarantine record by record_id or file_name
        record = None
        if record_id:
            try:
                rec_int_id = int(record_id)
                record = db.query(QuarantineRecord).filter(
                    QuarantineRecord.user_id == user_id,
                    QuarantineRecord.id == rec_int_id
                ).first()
            except (ValueError, TypeError):
                pass
            if record and not file_name:
                file_name = record.file_name

        if not record and file_name:
            record = db.query(QuarantineRecord).filter(
                QuarantineRecord.user_id == user_id,
                QuarantineRecord.file_name == file_name,
                QuarantineRecord.status == "quarantined"
            ).order_by(QuarantineRecord.quarantined_at.desc()).first()

        vault_file = None
        if record and os.path.exists(record.vault_path):
            vault_file = record.vault_path
        else:
            # Fallback search in vault directory
            if os.path.exists(vault_dir):
                for f in os.listdir(vault_dir):
                    if f.endswith(".quarantined") and file_name in f:
                        vault_file = os.path.join(vault_dir, f)
                        break

        if not vault_file or not os.path.isfile(vault_file):
            return {
                "success": False,
                "error": f"Quarantined item for '{file_name}' not found in isolation vault."
            }

        # Verify integrity of vault artifact
        sha256_hash = hashlib.sha256()
        with open(vault_file, "rb") as f:
            while chunk := f.read(65536):
                sha256_hash.update(chunk)
        computed_sha = sha256_hash.hexdigest()

        if record and record.sha256 != computed_sha:
            return {
                "success": False,
                "error": "Integrity violation: Quarantined artifact has been altered while in storage."
            }

        # Determine target restore location
        target_dest = destination_override or (record.original_path if record else None)
        if not target_dest:
            target_dest = os.path.join(os.path.expanduser("~/Downloads"), file_name)

        target_dest = os.path.abspath(target_dest)

        # Protect system directories
        if is_protected_system_path(target_dest):
            return {
                "success": False,
                "error": "Access denied: Cannot restore file into protected Windows system directory."
            }

        # Handle existing collision at target destination safely
        if os.path.exists(target_dest):
            base, ext = os.path.splitext(target_dest)
            target_dest = f"{base}_restored_{int(time.time())}{ext}"

        # Ensure parent directory exists
        os.makedirs(os.path.dirname(target_dest), exist_ok=True)

        try:
            # Restore standard permissions
            try:
                os.chmod(vault_file, 0o644)
            except Exception:
                pass
            shutil.move(vault_file, target_dest)
        except Exception as e:
            return {"success": False, "error": f"Failed to restore file to destination: {e}"}

        # Update record
        if record:
            record.status = "restored"
            record.restored_at = datetime.now(timezone.utc)

        db.query(EndpointEvent).filter(
            EndpointEvent.user_id == user_id,
            EndpointEvent.file_name == file_name
        ).update({"quarantined": 0, "status": "restored"})

        db.commit()

        return {
            "success": True,
            "message": f"Artifact '{file_name}' successfully restored to: {target_dest}",
            "restored_path": target_dest,
            "sha256": computed_sha
        }

    @staticmethod
    def get_filtered_endpoints(
        db: Session,
        current_user: Optional[User] = None,
        search: Optional[str] = None,
        status: Optional[str] = None,
        security_status: Optional[str] = None,
        os_info: Optional[str] = None,
        time_range: Optional[str] = None,
        sort_by: Optional[str] = "last_heartbeat",
        sort_dir: Optional[str] = "desc",
        page: int = 1,
        page_size: int = 10,
        filter_user_id: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Enterprise query engine for endpoint agents and devices.
        Enforces tenant/user isolation, safe parameterized querying,
        eager loading to prevent N+1 queries, multi-criteria filtering,
        deterministic sorting, and pagination.
        """
        query = db.query(EndpointAgent).options(
            joinedload(EndpointAgent.user),
            joinedload(EndpointAgent.events)
        )

        # 1. Authorization & User Data Isolation
        is_admin = bool(current_user and current_user.role == "admin")
        if not current_user:
            # Unauthenticated callers have no tenant access to endpoints
            query = query.filter(EndpointAgent.id == -1)
        elif not is_admin:
            # Non-admin: strict user isolation
            query = query.filter(EndpointAgent.user_id == current_user.id)
        elif filter_user_id:
            query = query.filter(EndpointAgent.user_id == filter_user_id)

        all_agents = query.all()
        now = datetime.now(timezone.utc)

        # Pre-process computed properties for every agent
        processed = []
        for a in all_agents:
            hb = a.last_heartbeat
            if hb and hb.tzinfo is None:
                hb = hb.replace(tzinfo=timezone.utc)
            delta = (now - hb).total_seconds() if hb else 99999999
            is_online = delta < 45 and a.status not in ("stopped", "paused")

            if is_online:
                comp_status = "Online"
            elif a.status == "paused":
                comp_status = "Paused"
            elif a.status == "stopped":
                comp_status = "Stopped"
            elif hb is None:
                comp_status = "Unknown"
            else:
                comp_status = "Offline"

            events = a.events or []
            max_risk = max([e.risk_score or 0 for e in events], default=0)
            has_crit = any(e.risk_level and e.risk_level.upper() == "CRITICAL" for e in events) or max_risk >= 85
            has_high = any(e.risk_level and e.risk_level.upper() == "HIGH" for e in events) or max_risk >= 70
            has_med = any(e.risk_level and e.risk_level.upper() == "MEDIUM" for e in events) or max_risk >= 40

            if has_crit:
                comp_security = "Critical"
            elif has_high:
                comp_security = "At Risk"
            elif has_med:
                comp_security = "Warning"
            else:
                comp_security = "Healthy"

            threat_count = sum(1 for e in events if (e.risk_score or 0) > 0 or (e.risk_level and e.risk_level.upper() not in ("CLEAN", "NORMAL")))

            assigned_user_email = a.user.email if a.user else ""
            assigned_user_name = a.user.name if a.user else ""

            processed.append({
                "agent": a,
                "is_online": is_online,
                "computed_status": comp_status,
                "computed_security": comp_security,
                "max_risk_score": max_risk,
                "threat_count": threat_count,
                "assigned_user_email": assigned_user_email,
                "assigned_user_name": assigned_user_name,
                "events": events
            })

        # 2. Search filtering (case-insensitive, partial matching on actual schema fields)
        if search and search.strip():
            q = search.strip().lower()
            filtered = []
            for item in processed:
                a = item["agent"]
                matches = (
                    q in (a.hostname or "").lower() or
                    q in (a.agent_id or "").lower() or
                    q in (a.ip_address or "").lower() or
                    q in (a.os_info or "").lower() or
                    q in (a.status or "").lower() or
                    q in item["computed_status"].lower() or
                    q in item["computed_security"].lower() or
                    q in item["assigned_user_email"].lower() or
                    q in item["assigned_user_name"].lower() or
                    str(a.id) == q or
                    any(q in (e.threat_title or "").lower() for e in item["events"]) or
                    any(q in (e.file_name or "").lower() for e in item["events"])
                )
                if matches:
                    filtered.append(item)
            processed = filtered

        # 3. Multi-Criteria Filtering (AND logic)
        # Status Filter
        if status and status.strip() and status.strip().lower() != "all":
            sf = status.strip().lower()
            if sf == "online":
                processed = [it for it in processed if it["computed_status"] == "Online"]
            elif sf == "offline":
                processed = [it for it in processed if it["computed_status"] == "Offline"]
            elif sf in ("standby", "paused"):
                processed = [it for it in processed if it["computed_status"] in ("Paused", "Standby")]
            elif sf == "unknown":
                processed = [it for it in processed if it["computed_status"] == "Unknown"]
            else:
                processed = [it for it in processed if it["computed_status"].lower() == sf or (it["agent"].status or "").lower() == sf]

        # Security Status Filter
        if security_status and security_status.strip() and security_status.strip().lower() != "all":
            ssf = security_status.strip().lower()
            if ssf in ("healthy", "clean"):
                processed = [it for it in processed if it["computed_security"] == "Healthy"]
            elif ssf == "warning":
                processed = [it for it in processed if it["computed_security"] == "Warning"]
            elif ssf in ("at_risk", "at risk", "high"):
                processed = [it for it in processed if it["computed_security"] == "At Risk"]
            elif ssf == "critical":
                processed = [it for it in processed if it["computed_security"] == "Critical"]
            else:
                processed = [it for it in processed if it["computed_security"].lower() == ssf]

        # Operating System Filter
        if os_info and os_info.strip() and os_info.strip().lower() != "all":
            osf = os_info.strip().lower()
            processed = [it for it in processed if osf in (it["agent"].os_info or "").lower()]

        # Last-Seen / Activity Time Range Filter
        if time_range and time_range.strip() and time_range.strip().lower() != "all":
            tr = time_range.strip().lower()
            cutoff_seconds = None
            if tr in ("today", "24h", "1d"):
                cutoff_seconds = 86400
            elif tr in ("7d", "week"):
                cutoff_seconds = 7 * 86400
            elif tr in ("30d", "month"):
                cutoff_seconds = 30 * 86400

            if cutoff_seconds is not None:
                cutoff_time = now - timedelta(seconds=cutoff_seconds)
                processed = [
                    it for it in processed
                    if it["agent"].last_heartbeat and (
                        (it["agent"].last_heartbeat.replace(tzinfo=timezone.utc) if it["agent"].last_heartbeat.tzinfo is None else it["agent"].last_heartbeat) >= cutoff_time
                    )
                ]

        # 4. Sorting with whitelist and deterministic secondary ordering
        whitelist = {
            "hostname", "device_name", "name", "agent_id", "id", "ip_address",
            "os_info", "os", "status", "security_status", "severity", "risk_score",
            "last_heartbeat", "last_seen", "created_at", "cpu_percent", "memory_mb"
        }
        sb = (sort_by or "last_heartbeat").lower().strip()
        if sb not in whitelist:
            sb = "last_heartbeat"

        is_desc = (sort_dir or "desc").lower().strip() == "desc"

        def sort_key(item):
            a = item["agent"]
            if sb in ("hostname", "device_name", "name"):
                return ((a.hostname or "").lower(), a.id)
            elif sb in ("agent_id", "id"):
                return (a.agent_id or "", a.id)
            elif sb == "ip_address":
                # Deterministic natural IP address sorting
                parts = []
                for p in (a.ip_address or "0.0.0.0").split("."):
                    try:
                        parts.append(int(p))
                    except ValueError:
                        parts.append(0)
                return (parts, a.id)
            elif sb == "status":
                status_weight = {"Online": 4, "Standby": 3, "Paused": 2, "Offline": 1, "Stopped": 1, "Unknown": 0}
                return (status_weight.get(item["computed_status"], 0), a.id)
            elif sb in ("security_status", "severity", "risk_score"):
                sec_weight = {"Critical": 4, "At Risk": 3, "Warning": 2, "Healthy": 1}
                return (sec_weight.get(item["computed_security"], 0), item["max_risk_score"], a.id)
            elif sb in ("last_heartbeat", "last_seen"):
                ts = a.last_heartbeat.timestamp() if a.last_heartbeat else 0
                return (ts, a.id)
            elif sb == "created_at":
                ts = a.created_at.timestamp() if a.created_at else 0
                return (ts, a.id)
            elif sb in ("os_info", "os"):
                return ((a.os_info or "").lower(), a.id)
            elif sb == "cpu_percent":
                return (a.cpu_percent or 0.0, a.id)
            elif sb == "memory_mb":
                return (a.memory_mb or 0.0, a.id)
            return (a.id,)

        processed.sort(key=sort_key, reverse=is_desc)

        # 5. Pagination with safe bounds checking
        total = len(processed)
        safe_page_size = max(1, min(page_size, 100))
        total_pages = max(1, math.ceil(total / safe_page_size)) if total > 0 else 1
        safe_page = max(1, min(page, total_pages)) if total > 0 else 1

        offset = (safe_page - 1) * safe_page_size
        paged_items = processed[offset:offset + safe_page_size]

        # 6. Response Construction
        endpoints_data = []
        for it in paged_items:
            a = it["agent"]
            endpoints_data.append({
                "id": a.id,
                "agent_id": a.agent_id,
                "hostname": a.hostname,
                "device_name": a.hostname,
                "ip_address": a.ip_address or "127.0.0.1",
                "os_info": a.os_info or "Windows 11 x64",
                "status": it["computed_status"],
                "is_online": it["is_online"],
                "security_status": it["computed_security"],
                "risk_score": it["max_risk_score"],
                "threat_count": it["threat_count"],
                "agent_version": a.agent_version or "v2.1",
                "defender_available": bool(a.defender_available),
                "cpu_percent": round(a.cpu_percent or 0.0, 1),
                "memory_mb": round(a.memory_mb or 0.0, 1),
                "last_heartbeat": a.last_heartbeat.isoformat() if a.last_heartbeat else None,
                "last_seen": a.last_heartbeat.strftime("%Y-%m-%d %H:%M:%S UTC") if a.last_heartbeat else "Never",
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "assigned_user": it["assigned_user_email"] if is_admin else (it["assigned_user_name"] or "Operator"),
                "monitored_folders": json.loads(a.monitored_folders) if a.monitored_folders else []
            })

        return {
            "status": "success",
            "total": total,
            "page": safe_page,
            "page_size": safe_page_size,
            "total_pages": total_pages,
            "endpoints": endpoints_data,
            "agents": endpoints_data
        }
