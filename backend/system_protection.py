"""
OMNI-GUARD System Protection Management Engine
Handles:
1. Real Windows Firewall state inspection (Domain, Private, Public profiles).
2. Host elevation & privilege level verification (IsUserAnAdmin).
3. Least-privilege, scoped rule management under 'OMNI-GUARD-FILTER' namespace.
4. Non-elevated safe diagnostics & graceful permission reporting.
5. Atomic rollback on failure or service disablement.
"""

import os
import sys
import ctypes
import platform
import subprocess
from datetime import datetime
from typing import Dict, Any, Optional


class SystemProtectionManager:
    """Manages scoped host firewall protection without altering unrelated system rules."""

    RULE_NAME = "OMNI-GUARD-FILTER"
    RULE_GROUP = "OMNI-GUARD Defense Suite"

    def __init__(self):
        self.os_type = platform.system()
        self.last_state_change: Optional[str] = None
        self.last_action_result: str = "Initialized system protection sensor."
        self.last_error: Optional[str] = None
        self.is_managed_enabled: bool = False

    def is_windows(self) -> bool:
        return self.os_type == "Windows"

    def is_elevated(self) -> bool:
        """Returns True if the current process possesses administrative elevation."""
        if not self.is_windows():
            return os.geteuid() == 0 if hasattr(os, "geteuid") else False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def check_service_state(self) -> str:
        """Queries Windows Firewall (mpssvc) service status."""
        if not self.is_windows():
            return "UNSUPPORTED"
        try:
            # Use 'sc query mpssvc' to verify service status safely
            res = subprocess.run(
                ["sc", "query", "mpssvc"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if "RUNNING" in res.stdout:
                return "RUNNING"
            elif "STOPPED" in res.stdout:
                return "STOPPED"
            return "UNKNOWN"
        except Exception:
            return "UNAVAILABLE"

    def inspect_firewall_profiles(self) -> Dict[str, str]:
        """Queries active profile states (Domain, Private, Public) via netsh."""
        profiles = {"Domain": "UNKNOWN", "Private": "UNKNOWN", "Public": "UNKNOWN"}
        if not self.is_windows():
            return profiles

        try:
            res = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],
                capture_output=True,
                text=True,
                timeout=5
            )
            output = res.stdout
            current_prof = None
            for line in output.splitlines():
                line = line.strip()
                if "Domain Profile" in line:
                    current_prof = "Domain"
                elif "Private Profile" in line:
                    current_prof = "Private"
                elif "Public Profile" in line:
                    current_prof = "Public"
                elif line.startswith("State") and current_prof:
                    parts = line.split()
                    if len(parts) >= 2:
                        profiles[current_prof] = parts[1].upper()
        except Exception as e:
            self.last_error = f"Failed to inspect profiles: {str(e)}"

        return profiles

    def check_scoped_rule_exists(self) -> bool:
        """Verifies if the OMNI-GUARD scoped rule exists in the Windows Firewall catalog."""
        if not self.is_windows():
            return False
        try:
            res = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={self.RULE_NAME}"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return res.returncode == 0 and self.RULE_NAME in res.stdout
        except Exception:
            return False

    def get_status(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """Returns the verified, live status of the system protection service."""
        if not self.is_windows():
            return {
                "status": "UNSUPPORTED",
                "enabled": False,
                "os_platform": self.os_type,
                "elevation": "Non-Windows",
                "service_state": "UNSUPPORTED",
                "profiles": {},
                "scoped_rule_active": False,
                "rule_name": self.RULE_NAME,
                "last_change": self.last_state_change,
                "last_action_result": "Operating system not supported for native Windows Firewall integration.",
                "error": "Non-Windows operating system",
                "policy_blocked": admin_policy_blocked,
            }

        elevated = self.is_elevated()
        svc_state = self.check_service_state()
        profiles = self.inspect_firewall_profiles()
        rule_exists = self.check_scoped_rule_exists()

        # Determine true status
        if admin_policy_blocked:
            overall_status = "BLOCKED_BY_POLICY"
            enabled = self.is_managed_enabled and rule_exists
        elif svc_state == "STOPPED":
            overall_status = "SERVICE_UNAVAILABLE"
            enabled = False
        elif rule_exists and (self.is_managed_enabled or elevated):
            overall_status = "ACTIVE"
            enabled = True
        elif not elevated and self.is_managed_enabled and not rule_exists:
            overall_status = "PERMISSION_DENIED"
            enabled = False
        elif self.is_managed_enabled and rule_exists:
            overall_status = "ACTIVE"
            enabled = True
        else:
            overall_status = "INACTIVE"
            enabled = False

        return {
            "status": overall_status,
            "enabled": enabled,
            "os_platform": f"{platform.system()} {platform.release()}",
            "elevation": "Administrator (Elevated)" if elevated else "Standard User (Non-Elevated)",
            "elevation_present": elevated,
            "service_state": svc_state,
            "profiles": profiles,
            "scoped_rule_active": rule_exists,
            "rule_name": self.RULE_NAME,
            "rule_group": self.RULE_GROUP,
            "last_change": self.last_state_change or "System initialization",
            "last_action_result": self.last_action_result,
            "error": self.last_error,
            "policy_blocked": admin_policy_blocked,
        }

    def enable_protection(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """
        Enables the scoped OMNI-GUARD protection filter.
        Requires administrative elevation. Safely reports permission restriction if non-elevated.
        """
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if admin_policy_blocked:
            self.last_action_result = "Action rejected: System Protection is locked by administrator policy."
            self.last_error = "Policy restriction"
            return {
                "success": False,
                "status": "BLOCKED_BY_POLICY",
                "message": "System Protection is currently restricted by an administrator policy."
            }

        if not self.is_windows():
            self.last_action_result = "Cannot enable: host platform is not Windows."
            return {
                "success": False,
                "status": "UNSUPPORTED",
                "message": "Host operating system is not supported for native Windows Firewall controls."
            }

        if not self.is_elevated():
            self.last_state_change = now_str
            self.last_action_result = "Elevation required: Administrator privileges needed to apply Windows Firewall rules."
            self.last_error = "Access denied: Process lacks Administrator privileges."
            return {
                "success": False,
                "status": "PERMISSION_DENIED",
                "message": "Administrator privileges required to alter Windows Firewall rules. Please launch OMNI-GUARD backend in an elevated terminal."
            }

        # Elevated path: safely add or enable scoped rule
        try:
            if not self.check_scoped_rule_exists():
                # Add a safe, strictly scoped rule to filter high-risk inbound ports
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={self.RULE_NAME}",
                    "dir=in",
                    "action=block",
                    "protocol=TCP",
                    "localport=445,135,139",  # SMB and NetBIOS attack vectors
                    f"description=OMNI-GUARD Scoped Inbound Protection Filter (Managed by {self.RULE_GROUP})",
                    "enable=yes"
                ]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if res.returncode != 0:
                    raise RuntimeError(f"netsh failed: {res.stderr or res.stdout}")
            else:
                # Enable existing rule
                cmd = [
                    "netsh", "advfirewall", "firewall", "set", "rule",
                    f"name={self.RULE_NAME}",
                    "new", "enable=yes"
                ]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if res.returncode != 0:
                    raise RuntimeError(f"netsh failed: {res.stderr or res.stdout}")

            self.is_managed_enabled = True
            self.last_state_change = now_str
            self.last_action_result = "System Protection enabled: Scoped filter rule activated."
            self.last_error = None
            return {
                "success": True,
                "status": "ACTIVE",
                "message": "System Protection successfully enabled. Scoped rule group is active."
            }
        except Exception as e:
            self.last_error = str(e)
            self.last_action_result = f"Failed to activate firewall rule: {str(e)}"
            # Rollback attempts
            self._rollback()
            return {
                "success": False,
                "status": "ERROR",
                "message": f"Failed to activate protection rule: {str(e)}"
            }

    def disable_protection(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """Disables the scoped OMNI-GUARD protection filter with clean removal."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if admin_policy_blocked:
            self.last_action_result = "Action rejected: Disabling System Protection is blocked by administrator policy."
            return {
                "success": False,
                "status": "BLOCKED_BY_POLICY",
                "message": "This feature is currently restricted by an administrator policy."
            }

        if not self.is_windows():
            return {
                "success": False,
                "status": "UNSUPPORTED",
                "message": "Host operating system is not supported."
            }

        if not self.is_elevated():
            self.last_state_change = now_str
            self.last_action_result = "Elevation required: Administrator privileges needed to remove Windows Firewall rules."
            return {
                "success": False,
                "status": "PERMISSION_DENIED",
                "message": "Administrator privileges required to remove Windows Firewall rules."
            }

        try:
            self._rollback()
            self.is_managed_enabled = False
            self.last_state_change = now_str
            self.last_action_result = "System Protection disabled: Scoped filter rule decommissioned."
            self.last_error = None
            return {
                "success": True,
                "status": "INACTIVE",
                "message": "System Protection disabled. Scoped firewall filter safely removed."
            }
        except Exception as e:
            self.last_error = str(e)
            self.last_action_result = f"Failed to decommission firewall rule: {str(e)}"
            return {
                "success": False,
                "status": "ERROR",
                "message": f"Error decommissioning rule: {str(e)}"
            }

    def _rollback(self):
        """Safely removes only the scoped OMNI-GUARD rule."""
        if not self.is_windows() or not self.is_elevated():
            return
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={self.RULE_NAME}"],
                capture_output=True,
                text=True,
                timeout=5
            )
        except Exception:
            pass


# Singleton instance
system_protection_mgr = SystemProtectionManager()
