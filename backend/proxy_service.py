"""
OMNI-GUARD Controlled Network Proxy Service
Handles:
1. Real HTTP & HTTPS CONNECT forward proxy bound strictly to loopback (127.0.0.1).
2. Anti-Open-Proxy enforcement (rejects any non-loopback incoming client).
3. Anti-SSRF protections: blocks access to private RFC 1918 subnets, loopback, and cloud metadata (169.254.169.254).
4. Transparent HTTPS CONNECT tunneling without MITM / decryption (preserves end-to-end TLS security).
5. Safe lifecycle management (start, stop, active socket health check, metrics tracking).
"""

import socket
import select
import threading
import ipaddress
import time
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Any, Optional, Set


class NetworkProxyService:
    """Enterprise-grade, secure, loopback-restricted forward proxy service."""

    # Default SSRF Blocked Ranges (RFC 1918, Loopback, Link-Local, Cloud Metadata)
    BLOCKED_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),  # Link-local & AWS/GCP/Azure metadata
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    ]

    def __init__(self, host: str = "127.0.0.1", port: int = 8899):
        self.host = host
        self.port = port
        self.server_socket: Optional[socket.socket] = None
        self.is_active = False
        self.accept_thread: Optional[threading.Thread] = None
        self.lock = threading.Lock()

        # Telemetry & Metrics
        self.started_at: Optional[str] = None
        self.last_state_change: Optional[str] = None
        self.total_requests = 0
        self.bytes_transferred = 0
        self.blocked_ssrf_count = 0
        self.active_sockets: Set[socket.socket] = set()
        self.last_error: Optional[str] = None
        self.last_action_result: str = "Proxy initialized in standby mode."

    def is_ssrf_target(self, host: str) -> bool:
        """Evaluates whether the requested target host resolves to a blocked or internal IP."""
        try:
            # Strip port if present
            hostname = host.split(":")[0].strip()
            # If literal IP
            try:
                ip_obj = ipaddress.ip_address(hostname)
                return any(ip_obj in net for net in self.BLOCKED_NETWORKS)
            except ValueError:
                pass

            # Resolve DNS
            addrs = socket.getaddrinfo(hostname, None)
            for addr in addrs:
                ip_str = addr[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                if any(ip_obj in net for net in self.BLOCKED_NETWORKS):
                    return True
        except Exception:
            # If DNS fails or resolution error, treat safely
            return False
        return False

    def handle_client(self, client_sock: socket.socket, client_addr: tuple):
        """Processes an incoming client HTTP/CONNECT request with security controls."""
        with self.lock:
            self.active_sockets.add(client_sock)

        remote_sock: Optional[socket.socket] = None
        try:
            client_sock.settimeout(10.0)
            request_data = b""
            while b"\r\n\r\n" not in request_data:
                chunk = client_sock.recv(4096)
                if not chunk:
                    break
                request_data += chunk
                if len(request_data) > 65536:  # Request line/header flood protection
                    break

            if not request_data:
                return

            with self.lock:
                self.total_requests += 1

            first_line = request_data.split(b"\r\n")[0].decode("latin-1", errors="ignore")
            parts = first_line.split()
            if len(parts) < 3:
                return

            method, target, version = parts[0], parts[1], parts[2]

            # -------------------------------------------------------------
            # HTTPS CONNECT TUNNELING
            # -------------------------------------------------------------
            if method.upper() == "CONNECT":
                # target is usually host:port
                if ":" in target:
                    target_host, target_port_str = target.split(":", 1)
                    target_port = int(target_port_str)
                else:
                    target_host = target
                    target_port = 443

                # SSRF Protection Check
                if self.is_ssrf_target(target_host):
                    with self.lock:
                        self.blocked_ssrf_count += 1
                    err_resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Connection: close\r\n\r\n"
                        b"OMNI-GUARD Proxy Security Alert: Target destination blocked by Anti-SSRF policy.\r\n"
                    )
                    client_sock.sendall(err_resp)
                    return

                # Connect to remote target
                try:
                    remote_sock = socket.create_connection((target_host, target_port), timeout=10.0)
                    with self.lock:
                        self.active_sockets.add(remote_sock)
                except Exception as e:
                    err_resp = f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nProxy Error: {e}".encode()
                    client_sock.sendall(err_resp)
                    return

                # Acknowledge connection to client
                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: OMNI-GUARD-Proxy/1.0\r\n\r\n")

                # Bi-directional raw streaming
                self._bi_directional_stream(client_sock, remote_sock)

            # -------------------------------------------------------------
            # STANDARD HTTP FORWARDING (GET, POST, HEAD, etc.)
            # -------------------------------------------------------------
            else:
                parsed = urlparse(target)
                target_host = parsed.hostname or client_addr[0]
                target_port = parsed.port or 80

                # SSRF Protection Check
                if self.is_ssrf_target(target_host):
                    with self.lock:
                        self.blocked_ssrf_count += 1
                    err_resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Connection: close\r\n\r\n"
                        b"OMNI-GUARD Proxy Security Alert: Target destination blocked by Anti-SSRF policy.\r\n"
                    )
                    client_sock.sendall(err_resp)
                    return

                try:
                    remote_sock = socket.create_connection((target_host, target_port), timeout=10.0)
                    with self.lock:
                        self.active_sockets.add(remote_sock)
                except Exception as e:
                    err_resp = f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nProxy Error: {e}".encode()
                    client_sock.sendall(err_resp)
                    return

                # Forward modified request (strip full URL for origin-form)
                path = parsed.path or "/"
                if parsed.query:
                    path += f"?{parsed.query}"
                rewritten_first_line = f"{method} {path} {version}\r\n".encode("latin-1")
                rest_of_headers = request_data.split(b"\r\n", 1)[1]
                remote_sock.sendall(rewritten_first_line + rest_of_headers)

                # Bi-directional stream remaining payload and response
                self._bi_directional_stream(client_sock, remote_sock)

        except Exception:
            pass
        finally:
            with self.lock:
                if client_sock in self.active_sockets:
                    self.active_sockets.remove(client_sock)
                if remote_sock and remote_sock in self.active_sockets:
                    self.active_sockets.remove(remote_sock)
            try:
                client_sock.close()
            except Exception:
                pass
            if remote_sock:
                try:
                    remote_sock.close()
                except Exception:
                    pass

    def _bi_directional_stream(self, sock1: socket.socket, sock2: socket.socket):
        """Pumps data between two connected sockets until connection closes."""
        sockets = [sock1, sock2]
        sock1.setblocking(False)
        sock2.setblocking(False)

        while self.is_active:
            try:
                readable, _, exceptional = select.select(sockets, [], sockets, 10.0)
                if exceptional:
                    break
                if not readable:
                    break

                for s in readable:
                    other = sock2 if s is sock1 else sock1
                    data = s.recv(16384)
                    if not data:
                        return
                    other.sendall(data)
                    with self.lock:
                        self.bytes_transferred += len(data)
            except (socket.error, OSError):
                break

    def _accept_loop(self):
        """Accepts incoming connections strictly from loopback."""
        while self.is_active and self.server_socket:
            try:
                client_sock, client_addr = self.server_socket.accept()
                # Enforce loopback restriction
                client_ip = client_addr[0]
                if client_ip not in ("127.0.0.1", "::1", "localhost"):
                    client_sock.close()
                    continue

                t = threading.Thread(
                    target=self.handle_client,
                    args=(client_sock, client_addr),
                    daemon=True
                )
                t.start()
            except (socket.error, OSError):
                break

    def health_check(self) -> bool:
        """Actively attempts a local socket handshake to verify listening state."""
        if not self.is_active:
            return False
        try:
            with socket.create_connection((self.host, self.port), timeout=1.0) as s:
                return True
        except Exception:
            return False

    def start(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """Starts the proxy service on 127.0.0.1:port."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if admin_policy_blocked:
            self.last_action_result = "Action rejected: Proxy service is locked by administrator policy."
            return {
                "success": False,
                "status": "BLOCKED_BY_POLICY",
                "message": "Network Proxy service is restricted by an administrator policy."
            }

        with self.lock:
            if self.is_active:
                return {
                    "success": True,
                    "status": "ACTIVE",
                    "message": f"Proxy service is already running on {self.host}:{self.port}."
                }

            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.host, self.port))
                srv.listen(128)
                self.server_socket = srv
                self.is_active = True
                self.started_at = now_str
                self.last_state_change = now_str
                self.last_error = None
            except Exception as e:
                self.last_error = str(e)
                self.last_action_result = f"Failed to bind proxy on port {self.port}: {e}"
                return {
                    "success": False,
                    "status": "ERROR",
                    "message": f"Proxy startup failed: {e}. Check port availability."
                }

        # Spawn accept daemon thread
        self.accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.accept_thread.start()

        # Active verification handshake
        time.sleep(0.15)
        if not self.health_check():
            self.stop()
            self.last_action_result = "Proxy verification failed: socket handshake timed out."
            return {
                "success": False,
                "status": "SERVICE_UNAVAILABLE",
                "message": "Proxy service could not be verified on the loopback port."
            }

        self.last_action_result = f"Proxy active on {self.host}:{self.port} (Anti-SSRF enforced)."
        return {
            "success": True,
            "status": "ACTIVE",
            "message": f"Network Proxy successfully started on {self.host}:{self.port}."
        }

    def stop(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """Safely stops the proxy service and releases bound sockets."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if admin_policy_blocked:
            self.last_action_result = "Action rejected: Disabling Proxy is blocked by administrator policy."
            return {
                "success": False,
                "status": "BLOCKED_BY_POLICY",
                "message": "This feature is currently restricted by an administrator policy."
            }

        with self.lock:
            self.is_active = False
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass
                self.server_socket = None

            # Close active sockets
            for s in list(self.active_sockets):
                try:
                    s.close()
                except Exception:
                    pass
            self.active_sockets.clear()

            self.last_state_change = now_str
            self.last_action_result = "Network Proxy decommissioned and port released."

        return {
            "success": True,
            "status": "INACTIVE",
            "message": "Network Proxy successfully stopped."
        }

    def get_status(self, admin_policy_blocked: bool = False) -> Dict[str, Any]:
        """Returns verified real-time operational status."""
        active = self.is_active and self.health_check()

        if admin_policy_blocked:
            status_label = "BLOCKED_BY_POLICY"
        elif active:
            status_label = "ACTIVE"
        else:
            status_label = "INACTIVE"

        with self.lock:
            conn_count = len(self.active_sockets) // 2  # approximate client+remote pairs
            total_reqs = self.total_requests
            bytes_xfer = self.bytes_transferred
            blocked_ssrf = self.blocked_ssrf_count

        return {
            "status": status_label,
            "enabled": active,
            "host": self.host,
            "port": self.port,
            "listen_address": f"{self.host}:{self.port}",
            "loopback_only": True,
            "anti_ssrf_enforced": True,
            "active_connections": max(0, conn_count),
            "total_requests": total_reqs,
            "bytes_transferred": bytes_xfer,
            "blocked_ssrf_count": blocked_ssrf,
            "started_at": self.started_at,
            "last_change": self.last_state_change or "System initialization",
            "last_action_result": self.last_action_result,
            "error": self.last_error,
            "policy_blocked": admin_policy_blocked,
        }


# Singleton instance
network_proxy_service = NetworkProxyService(host="127.0.0.1", port=8899)
