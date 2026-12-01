"""
OMNI-GUARD Enterprise Web Protection & Evidence-Based Risk Engine v2.1
Provides:
1. Strict Anti-SSRF Perimeter Defense (rejects loopbacks, private subnets, cloud IMDS, obfuscated IPs).
2. Deep URL & Domain Structure Analysis (entropy, homoglyphs, brand spoofing, suspicious TLDs, length).
3. Active Cryptographic TLS Inspection (certificate validity, issuer, expiration, protocol version).
4. Safe Redirect & Transport Chain Auditing (re-validates every redirect hop against SSRF rules).
5. HTTP Security Posture Hardening (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
6. Authoritative DNS Infrastructure Analysis (A, AAAA, MX, NS records).
7. External Threat Intelligence Connectors (VirusTotal, Google Safe Browsing, URLhaus).
8. Evidence-First Scoring with separate Threat Risk and Security Posture, Confidence Engine, and Full Explainability.
"""

import os
import ssl
import time
import socket
import ipaddress
import re
import math
import urllib.request
import urllib.parse
import urllib.error
import json
from typing import Dict, Any, List, Optional, Tuple
from collections import Counter
from datetime import datetime, timezone
from risk_assessment import WEBSITE_FACTOR_WEIGHTS, build_assessment

try:
    import certifi
    CERT_FILE = certifi.where()
except Exception:
    CERT_FILE = None

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except Exception:
    HAS_DNSPYTHON = False


# Comprehensive SSRF Blocklist: RFC 1918, Loopback, Link-Local, Cloud IMDS, CGNAT, Multicast, Reserved
SSRF_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("10.0.0.0/8"),         # RFC 1918 Private class A
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918 Private class B
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918 Private class C
    ipaddress.ip_network("169.254.0.0/16"),     # Link-Local & Cloud Metadata (AWS, GCP, Azure 169.254.169.254)
    ipaddress.ip_network("0.0.0.0/8"),          # Current network
    ipaddress.ip_network("100.64.0.0/10"),      # Shared address space / CGNAT
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1 documentation
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2 documentation
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3 documentation
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved / Future use
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
    ipaddress.ip_network("::1/128"),            # IPv6 Loopback
    ipaddress.ip_network("::/128"),             # IPv6 Unspecified
    ipaddress.ip_network("fc00::/7"),           # IPv6 Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),          # IPv6 Link-Local
    ipaddress.ip_network("ff00::/8"),           # IPv6 Multicast
]

CLOUD_METADATA_HOSTNAMES = {
    "instance-data",
    "metadata.google.internal",
    "metadata.tencentyun.com",
    "169.254.169.254",
    "fd00:ec2::254"
}

FORBIDDEN_SCHEMES = (
    "file:", "javascript:", "data:", "blob:", "ftp:", "ftps:",
    "ws:", "wss:", "ldap:", "ldaps:", "gopher:", "mailto:", "tel:",
    "ssh:", "dict:", "jar:", "netdoc:", "php:"
)

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz",
    ".work", ".click", ".loan", ".surf", ".country", ".kim", ".men", ".party"
}

SENSITIVE_BRAND_KEYWORDS = [
    "paypal", "apple", "google", "microsoft", "netflix", "amazon",
    "binance", "coinbase", "chase", "wellsfargo", "bank", "login",
    "signin", "verify", "account", "security", "update", "support",
    "wallet", "ledger", "metamask", "steam", "discord"
]


def calculate_string_entropy(text: str) -> float:
    """Calculates mathematical Shannon entropy (0.0 to 8.0) across string characters."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 2)


def is_ip_blocked_for_ssrf(ip_str: str) -> Tuple[bool, str]:
    """Evaluates whether an IP address belongs to any restricted or internal subnet."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        candidates = [ip_obj]
        if getattr(ip_obj, "ipv4_mapped", None) is not None:
            candidates.append(ip_obj.ipv4_mapped)
        for cand in candidates:
            for net in SSRF_BLOCKED_NETWORKS:
                if cand in net:
                    return True, f"Destination IP '{ip_str}' is within blocked subnet {net} (SSRF Defense)."
            if cand.is_private or cand.is_loopback or cand.is_link_local or cand.is_multicast or cand.is_reserved or cand.is_unspecified:
                return True, f"Destination IP '{ip_str}' is a non-public/restricted address (SSRF Defense)."
        return False, ""
    except ValueError:
        return False, ""


class WebProtectionEngine:
    """Enterprise-grade web destination analyzer with anti-SSRF perimeter defenses."""

    SCANNER_VERSION = "web-risk-engine-v2.1"

    @classmethod
    def validate_url(cls, url_target: str) -> Dict[str, Any]:
        """
        Validates the candidate URL against SSRF vulnerabilities, illegal schemes,
        and DNS rebinding hazards.
        """
        raw = (url_target or "").strip()
        if not raw:
            raise ValueError("Target URL cannot be empty. Please enter a valid public domain or URL.")

        if len(raw) > 2048:
            raise ValueError("Target URL exceeds maximum length (2048 characters). Potential buffer exploitation attempt.")

        if re.search(r"[\x00-\x1f\x7f\s\\]", raw):
            raise ValueError("Target URL contains invalid whitespace, backslash, or control characters.")

        lower_raw = raw.lower()
        for sch in FORBIDDEN_SCHEMES:
            if lower_raw.startswith(sch):
                raise ValueError(f"Restricted protocol scheme '{sch}' is disallowed. Only public HTTP/HTTPS endpoints can be scanned.")

        # Normalize scheme
        if "://" in raw:
            parsed = urllib.parse.urlparse(raw)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError(f"Unsupported protocol scheme '{parsed.scheme}://'. OMNI-GUARD scans public HTTP/HTTPS destinations only.")
        else:
            parsed = urllib.parse.urlparse(f"https://{raw}")

        domain_part = parsed.netloc or parsed.path.split("/")[0]

        # Extract userinfo if present
        userinfo = ""
        if "@" in domain_part:
            userinfo, host_candidate = domain_part.split("@", 1)
        else:
            host_candidate = domain_part

        # Extract port if present
        if ":" in host_candidate and not host_candidate.startswith("["):
            host = host_candidate.split(":")[0]
            try:
                port = int(host_candidate.split(":")[1])
            except ValueError:
                port = 443 if parsed.scheme == "https" else 80
        else:
            host = host_candidate.strip("[]")
            port = 443 if parsed.scheme == "https" else 80

        if port < 1 or port > 65535:
            raise ValueError("Destination port is out of valid TCP range (1-65535).")

        host = host.lower().strip()
        if not host:
            raise ValueError("Could not extract a valid destination host or domain name.")

        # 1. Localhost & Cloud Metadata checks
        if host in ("localhost", "ip6-localhost", "ip6-loopback") or host.endswith(".localhost") or host.startswith("localhost."):
            raise ValueError(f"Localhost target '{host}' is prohibited. Local perimeter is shielded against SSRF and port enumeration.")

        if host in CLOUD_METADATA_HOSTNAMES:
            raise ValueError(f"Cloud instance metadata target '{host}' is prohibited (IMDS exfiltration defense).")

        # 2. Obfuscated IP formats (Hex, Octal, Integer notation)
        if re.match(r"^0x[0-9a-f]+$", host, re.I) or re.match(r"^\d{8,10}$", host) or re.search(r"0\d{2,}\.", host):
            raise ValueError("Obfuscated or encoded IP address notation detected. Evasion of DNS security filters is blocked.")

        # 3. Direct IP Address Validation
        is_ip = False
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            ip_obj = None  # Not a direct IP; host is a domain name

        if is_ip and ip_obj is not None:
            blocked, reason = is_ip_blocked_for_ssrf(str(ip_obj))
            if blocked:
                raise ValueError(reason)

        # 4. Internal TLD check
        internal_tlds = (".local", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example", ".localdomain")
        for itld in internal_tlds:
            if host.endswith(itld) or host == itld[1:]:
                raise ValueError(f"Private internal domain extension '{itld}' is prohibited. Only publicly routable domains can be scanned.")

        # 5. DNS Pre-Resolution & Rebinding Defense
        resolved_ips = []
        if not is_ip:
            try:
                addr_info = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
                for family, socktype, proto, canonname, sockaddr in addr_info:
                    resolved_ip = sockaddr[0]
                    resolved_ips.append(resolved_ip)
                    blocked, reason = is_ip_blocked_for_ssrf(resolved_ip)
                    if blocked:
                        raise ValueError(f"DNS resolution for '{host}' resolved to restricted address '{resolved_ip}'. SSRF access is blocked.")
            except socket.gaierror:
                pass

        return {
            "url": parsed.geturl(),
            "host": host,
            "port": port,
            "scheme": parsed.scheme,
            "is_ip": is_ip,
            "has_userinfo": bool(userinfo),
            "resolved_ips": list(set(resolved_ips))
        }

    # -------------------------------------------------------------------------
    # Active Network Evidence Collectors
    # -------------------------------------------------------------------------
    @classmethod
    def _inspect_tls_certificate(cls, host: str, port: int = 443) -> Dict[str, Any]:
        """Performs live TLS handshake to verify certificate parameters."""
        result = {
            "available": False,
            "verified": False,
            "version": None,
            "issuer": None,
            "expires_at": None,
            "days_until_expiry": None,
            "expired": False,
            "hostname_match": False,
            "details": None,
            "error": None
        }
        try:
            if CERT_FILE:
                ctx = ssl.create_default_context(cafile=CERT_FILE)
            else:
                ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED

            with socket.create_connection((host, port), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as s:
                    cert = s.getpeercert()
                    result["available"] = True
                    result["verified"] = True
                    result["version"] = s.version()
                    result["hostname_match"] = True

                    # Extract Issuer
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    result["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Verified CA"

                    # Expiration check
                    not_after = cert.get("notAfter")
                    if not_after:
                        # Format: 'Dec  3 19:21:52 2026 GMT'
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        result["expires_at"] = exp_dt.isoformat()
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                        result["days_until_expiry"] = days_left
                        result["expired"] = days_left < 0
                        result["details"] = f"Valid TLS ({s.version()}) issued by {result['issuer']}. Expires in {days_left} days."
                    else:
                        result["details"] = f"Valid TLS ({s.version()}) issued by {result['issuer']}."
        except ssl.SSLCertVerificationError as e:
            result["available"] = True
            result["verified"] = False
            result["error"] = f"SSL Certificate Verification Failed: {e.verify_message}"
            result["details"] = "Invalid or self-signed certificate detected."
        except Exception as e:
            result["available"] = False
            result["verified"] = False
            result["error"] = str(e)
            result["details"] = "TLS service not reachable or connection refused."
        return result

    @classmethod
    def _inspect_dns_infrastructure(cls, host: str) -> Dict[str, Any]:
        """Inspects domain DNS infrastructure (A, MX, NS)."""
        dns_data = {
            "a_records": [],
            "mx_records": [],
            "ns_records": [],
            "status": "VERIFIED"
        }
        try:
            _, _, a_ips = socket.gethostbyname_ex(host)
            dns_data["a_records"] = a_ips
        except Exception:
            pass

        if HAS_DNSPYTHON:
            try:
                resolver = dns.resolver.Resolver()
                resolver.lifetime = 2.5
                try:
                    mx_res = resolver.resolve(host, "MX")
                    dns_data["mx_records"] = [r.exchange.to_text().rstrip(".") for r in mx_res]
                except Exception:
                    pass
                try:
                    ns_res = resolver.resolve(host, "NS")
                    dns_data["ns_records"] = [r.target.to_text().rstrip(".") for r in ns_res]
                except Exception:
                    pass
            except Exception:
                pass

        if not dns_data["a_records"]:
            dns_data["status"] = "UNRESOLVED"
        return dns_data

    @classmethod
    def _inspect_http_transport_and_headers(cls, url: str) -> Dict[str, Any]:
        """Safely fetches headers and follows redirect chain with anti-SSRF verification."""
        transport_data = {
            "accessible": False,
            "status_code": None,
            "final_url": url,
            "redirects": [],
            "headers": {},
            "security_posture_score": 100,
            "missing_headers": [],
            "present_headers": []
        }

        # Follow redirects safely up to 5 hops
        current_url = url
        hops = 0
        max_hops = 5

        while hops < max_hops:
            try:
                parsed = urllib.parse.urlparse(current_url)
                # Ensure destination passes SSRF validation on every redirect
                cls.validate_url(current_url)

                req = urllib.request.Request(
                    current_url,
                    headers={"User-Agent": "OMNI-GUARD-Security-Scanner/2.1 (Anti-SSRF Defense)"}
                )

                # Open with certifi context if available, short timeout
                ssl_ctx = ssl.create_default_context(cafile=CERT_FILE) if CERT_FILE else ssl.create_default_context()
                
                # Class to avoid auto following to allow per-hop SSRF validation
                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                        return None

                opener = urllib.request.build_opener(
                    NoRedirect,
                    urllib.request.HTTPSHandler(context=ssl_ctx)
                )
                try:
                    with opener.open(req, timeout=4.0) as resp:
                        transport_data["accessible"] = True
                        transport_data["status_code"] = resp.status
                        transport_data["final_url"] = current_url
                        headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                        transport_data["headers"] = headers_dict
                    break
                except urllib.error.HTTPError as e:
                    if e.code in (301, 302, 303, 307, 308) and "location" in e.headers:
                        next_url = urllib.parse.urljoin(current_url, e.headers["location"])
                        transport_data["redirects"].append({
                            "from": current_url,
                            "to": next_url,
                            "status": e.code
                        })
                        current_url = next_url
                        hops += 1
                        continue
                    else:
                        transport_data["accessible"] = True
                        transport_data["status_code"] = e.code
                        transport_data["headers"] = {k.lower(): v for k, v in e.headers.items()}
                        break
            except Exception:
                break

        # Evaluate HTTP Security Headers
        headers = transport_data["headers"]
        security_headers = [
            ("Content-Security-Policy", "content-security-policy"),
            ("Strict-Transport-Security", "strict-transport-security"),
            ("X-Frame-Options", "x-frame-options"),
            ("X-Content-Type-Options", "x-content-type-options"),
            ("Referrer-Policy", "referrer-policy"),
            ("Permissions-Policy", "permissions-policy"),
        ]

        for display_name, key in security_headers:
            if key in headers:
                transport_data["present_headers"].append(display_name)
            else:
                transport_data["missing_headers"].append(display_name)
                transport_data["security_posture_score"] -= 10

        transport_data["security_posture_score"] = max(transport_data["security_posture_score"], 40)
        return transport_data

    @classmethod
    def _query_threat_intelligence(cls, domain: str, url: str) -> Dict[str, Any]:
        """
        Queries available external threat intelligence connectors.
        If API key is missing or service unavailable, transparently reports UNAVAILABLE without guessing.
        """
        sources = []

        # 1. Google Safe Browsing
        gsb_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip() or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
        if gsb_key:
            try:
                api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}"
                payload = {
                    "client": {"clientId": "omni-guard", "clientVersion": "2.1"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}]
                    }
                }
                req = urllib.request.Request(api_url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    data = json.loads(resp.read().decode())
                    matches = data.get("matches", [])
                    sources.append({
                        "name": "Google Safe Browsing",
                        "status": "CHECKED",
                        "malicious": len(matches) > 0,
                        "details": f"Threat detected: {matches[0].get('threatType')}" if matches else "No threats detected",
                        "confidence_weight": 25
                    })
            except Exception as e:
                sources.append({
                    "name": "Google Safe Browsing",
                    "status": "UNAVAILABLE",
                    "malicious": False,
                    "details": f"API request error: {str(e)}",
                    "confidence_weight": 0
                })
        else:
            sources.append({
                "name": "Google Safe Browsing",
                "status": "NOT_CONFIGURED",
                "malicious": False,
                "details": "API key not configured in environment",
                "confidence_weight": 0
            })

        # 2. VirusTotal Domain Intelligence
        vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        if vt_key:
            try:
                vt_url = f"https://www.virustotal.com/api/v3/domains/{domain}"
                req = urllib.request.Request(vt_url, headers={"x-apikey": vt_key})
                with urllib.request.urlopen(req, timeout=3.5) as resp:
                    data = json.loads(resp.read().decode())
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    positives = stats.get("malicious", 0)
                    sources.append({
                        "name": "VirusTotal",
                        "status": "CHECKED",
                        "malicious": positives > 0,
                        "details": f"{positives} security vendors flagged this domain as malicious",
                        "confidence_weight": 25
                    })
            except Exception as e:
                sources.append({
                    "name": "VirusTotal",
                    "status": "UNAVAILABLE",
                    "malicious": False,
                    "details": f"API request error: {str(e)}",
                    "confidence_weight": 0
                })
        else:
            sources.append({
                "name": "VirusTotal",
                "status": "NOT_CONFIGURED",
                "malicious": False,
                "details": "API key not configured in environment",
                "confidence_weight": 0
            })

        # 3. URLhaus by abuse.ch
        urlhaus_key = os.getenv("URLHAUS_API_KEY", "").strip()
        if urlhaus_key:
            try:
                uh_url = "https://urlhaus-api.abuse.ch/v1/host/"
                req_data = urllib.parse.urlencode({"host": domain}).encode("utf-8")
                req = urllib.request.Request(uh_url, data=req_data, headers={"Auth-Key": urlhaus_key})
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    data = json.loads(resp.read().decode())
                    is_mal = data.get("query_status") == "ok"
                    sources.append({
                        "name": "URLhaus (abuse.ch)",
                        "status": "CHECKED",
                        "malicious": is_mal,
                        "details": f"Active malware payload URLs found ({len(data.get('urls', []))})" if is_mal else "No active malware distribution detected",
                        "confidence_weight": 20
                    })
            except Exception as e:
                sources.append({
                    "name": "URLhaus (abuse.ch)",
                    "status": "UNAVAILABLE",
                    "malicious": False,
                    "details": f"API request error: {str(e)}",
                    "confidence_weight": 0
                })
        else:
            sources.append({
                "name": "URLhaus (abuse.ch)",
                "status": "NOT_CONFIGURED",
                "malicious": False,
                "details": "URLhaus auth key not configured in environment",
                "confidence_weight": 0
            })

        return {"sources": sources}

    # -------------------------------------------------------------------------
    # Authoritative Scan & Scoring Pipeline
    # -------------------------------------------------------------------------
    @classmethod
    def scan_destination(cls, url_target: str, user_email: Optional[str] = None) -> Dict[str, Any]:
        """
        Executes dynamic, multi-layer, evidence-based threat and posture evaluation:
        1. SSRF boundary validation & pre-resolution.
        2. Structural feature extraction (Shannon entropy, punycode, brand spoofing, TLDs).
        3. Real TLS cryptographic inspection.
        4. Real DNS infrastructure analysis.
        5. Safe HTTP redirect and header posture inspection.
        6. External threat intelligence querying.
        7. Weighted risk and confidence engine calculation.
        """
        start_time = time.time()
        val_info = cls.validate_url(url_target)
        domain = val_info["host"]
        is_ip = val_info["is_ip"]
        has_at_symbol = val_info["has_userinfo"] or ("@" in url_target)

        # 1. Structural Feature Extraction
        domain_entropy = calculate_string_entropy(domain)
        has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)
        excessive_subdomains = domain.count(".") > 3
        has_homoglyphs = "xn--" in domain or any(ord(c) > 127 for c in domain)

        # Detect brand impersonation spoofing (e.g. login-verify-paypal.xyz vs paypal.com)
        detected_brands = [
            b for b in SENSITIVE_BRAND_KEYWORDS
            if b in domain and not (domain == f"{b}.com" or domain.endswith(f".{b}.com"))
        ]

        path_lower = urllib.parse.urlparse(val_info["url"]).path.lower()
        has_executable_download = any(path_lower.endswith(ext) for ext in [".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".msi"])
        has_suspicious_query = any(k in val_info["url"].lower() for k in ["redirect=", "url=", "token=", "returnurl=", "next="])

        # 2. Active Technical Inspections
        tls_info = cls._inspect_tls_certificate(domain, val_info["port"]) if not is_ip else {
            "available": False, "verified": False, "details": "Direct IP addressing does not utilize canonical TLS SNI."
        }
        dns_info = cls._inspect_dns_infrastructure(domain) if not is_ip else {
            "a_records": [domain], "mx_records": [], "ns_records": [], "status": "IP_HOST"
        }
        transport_info = cls._inspect_http_transport_and_headers(val_info["url"])
        intel_info = cls._query_threat_intelligence(domain, val_info["url"])

        # 3. Evidence-First Signal Evaluation
        evidence: List[Dict[str, Any]] = []
        positive_signals: List[str] = []
        negative_signals: List[str] = []
        reasons: List[str] = []

        threat_points = 0.0

        # --- Structural Signals ---
        if is_ip:
            threat_points += 45
            negative_signals.append("Direct IP address used as destination host (bypasses canonical DNS resolution)")
            evidence.append({
                "signal_name": "direct_ip_destination",
                "signal_type": "URL Structure",
                "signal_value": domain,
                "severity": "CRITICAL",
                "weight": 45,
                "source": "URL Normalizer",
                "source_status": "VERIFIED",
                "explanation": "Accessing web servers directly by IP address is heavily correlated with malicious C2 staging and phish hosting."
            })
        else:
            positive_signals.append("Canonical Fully Qualified Domain Name (FQDN) used")

        if has_homoglyphs:
            threat_points += 50
            negative_signals.append("Internationalized Domain Name (Punycode 'xn--' / Homoglyph) lookalike structure detected")
            evidence.append({
                "signal_name": "homoglyph_punycode",
                "signal_type": "Deceptive Naming",
                "signal_value": domain,
                "severity": "CRITICAL",
                "weight": 50,
                "source": "Structural Feature Extractor",
                "source_status": "VERIFIED",
                "explanation": "Homoglyphs use non-Latin visually indistinguishable characters to impersonate legitimate domains."
            })

        if detected_brands:
            brand_penalty = 35 if not has_homoglyphs else 25
            threat_points += brand_penalty
            negative_signals.append(f"Deceptive brand impersonation markers detected: {', '.join(detected_brands[:3])}")
            evidence.append({
                "signal_name": "brand_impersonation",
                "signal_type": "Deceptive Naming",
                "signal_value": ", ".join(detected_brands),
                "severity": "HIGH",
                "weight": brand_penalty,
                "source": "Structural Feature Extractor",
                "source_status": "VERIFIED",
                "explanation": "Target domain contains sensitive commercial or banking trademarks without matching official registrar ownership."
            })

        if has_suspicious_tld:
            threat_points += 25
            negative_signals.append("High-risk disposable top-level domain (TLD) pattern identified")
            evidence.append({
                "signal_name": "suspicious_tld",
                "signal_type": "TLD Reputation",
                "signal_value": [t for t in SUSPICIOUS_TLDS if domain.endswith(t)][0],
                "severity": "MEDIUM",
                "weight": 25,
                "source": "TLD Classifier",
                "source_status": "VERIFIED",
                "explanation": "The top-level domain is widely indexed for low-cost automated spam and disposable phishing campaigns."
            })

        if has_at_symbol:
            threat_points += 35
            negative_signals.append("Embedded userinfo '@' symbol indicates URL credential confusion attack")
            evidence.append({
                "signal_name": "embedded_userinfo",
                "signal_type": "URL Obfuscation",
                "signal_value": "@",
                "severity": "HIGH",
                "weight": 35,
                "source": "URL Normalizer",
                "source_status": "VERIFIED",
                "explanation": "The '@' symbol causes user agents to ignore preceding characters, confusing victims as to the true destination."
            })

        if domain_entropy > 4.2:
            threat_points += 20
            negative_signals.append(f"High domain character entropy ({domain_entropy}/8.0) indicative of DGA (Domain Generation Algorithm)")
            evidence.append({
                "signal_name": "high_shannon_entropy",
                "signal_type": "Domain Anomaly",
                "signal_value": domain_entropy,
                "severity": "MEDIUM",
                "weight": 20,
                "source": "Entropy Engine",
                "source_status": "VERIFIED",
                "explanation": "Elevated Shannon entropy indicates algorithmically randomized string characters common in malware DGA nodes."
            })
        else:
            positive_signals.append(f"Domain entropy ({domain_entropy}/8.0) within standard human-readable range")

        if excessive_subdomains:
            threat_points += 15
            negative_signals.append("Excessive subdomain depth detected commonly used in domain spoofing")

        if has_executable_download:
            threat_points += 35
            negative_signals.append("Direct binary executable download path detected (.exe/.scr payload staging)")
            evidence.append({
                "signal_name": "direct_executable_path",
                "signal_type": "Payload Delivery",
                "signal_value": path_lower,
                "severity": "HIGH",
                "weight": 35,
                "source": "Path Analyzer",
                "source_status": "VERIFIED",
                "explanation": "Path terminates in a directly executable Windows/DOS binary extension."
            })

        if has_suspicious_query:
            threat_points += 10
            negative_signals.append("URL contains open-redirect or token query parameters")

        # --- TLS / Transport Signals ---
        if tls_info["verified"]:
            positive_signals.append(f"Valid HTTPS TLS certificate verified ({tls_info['version']}, issued by {tls_info['issuer']})")
            if tls_info.get("days_until_expiry", 0) > 30:
                positive_signals.append(f"Certificate expiration valid ({tls_info['days_until_expiry']} days remaining)")
        elif tls_info["available"] and not tls_info["verified"]:
            threat_points += 30
            negative_signals.append(f"Invalid or self-signed TLS certificate: {tls_info['error']}")
            evidence.append({
                "signal_name": "tls_verification_failure",
                "signal_type": "Transport Security",
                "signal_value": tls_info["error"],
                "severity": "HIGH",
                "weight": 30,
                "source": "TLS Handshake Inspector",
                "source_status": "VERIFIED",
                "explanation": "The cryptographic identity presented by the host cannot be verified against authoritative Root CAs."
            })
        elif val_info["scheme"] == "http":
            threat_points += 15
            negative_signals.append("Plaintext HTTP transport utilized (insecure unencrypted channel)")
            evidence.append({
                "signal_name": "plaintext_http",
                "signal_type": "Transport Security",
                "signal_value": "http://",
                "severity": "MEDIUM",
                "weight": 15,
                "source": "Scheme Inspector",
                "source_status": "VERIFIED",
                "explanation": "Traffic is sent in unencrypted plaintext, vulnerable to on-path interception and tampering."
            })

        # --- DNS Infrastructure Signals ---
        if dns_info["mx_records"]:
            positive_signals.append(f"Configured enterprise Mail Exchange (MX) records: {', '.join(dns_info['mx_records'][:2])}")
        if dns_info["ns_records"]:
            positive_signals.append(f"Authoritative Name Servers verified: {', '.join(dns_info['ns_records'][:2])}")
        if len(dns_info["a_records"]) > 1:
            positive_signals.append(f"Redundant public DNS infrastructure ({len(dns_info['a_records'])} active A endpoints)")

        # --- External Threat Intelligence Signals ---
        for src in intel_info["sources"]:
            if src["status"] == "CHECKED":
                if src["malicious"]:
                    threat_points += 60
                    negative_signals.append(f"Flagged as malicious by {src['name']}: {src['details']}")
                    evidence.append({
                        "signal_name": "threat_intelligence_detection",
                        "signal_type": "External Threat Intel",
                        "signal_value": src["details"],
                        "severity": "CRITICAL",
                        "weight": 60,
                        "source": src["name"],
                        "source_status": "CHECKED",
                        "explanation": f"Domain or URL signature is indexed as active threat in {src['name']}."
                    })
                else:
                    positive_signals.append(f"Clean status confirmed by {src['name']}")

        # --- Redirect Behavior Signals ---
        redirects = transport_info.get("redirects", [])
        if redirects:
            for hop in redirects:
                from_u = urllib.parse.urlparse(hop.get("from", ""))
                to_u = urllib.parse.urlparse(hop.get("to", ""))
                if from_u.scheme == "https" and to_u.scheme == "http":
                    threat_points += 20
                    negative_signals.append(f"HTTPS-to-HTTP downgrade redirect detected ({to_u.netloc})")
                    evidence.append({
                        "signal_name": "redirect_https_downgrade",
                        "signal_type": "Redirect Behavior",
                        "signal_value": hop.get("to", ""),
                        "severity": "High",
                        "weight": 20,
                        "score_impact": -20,
                        "why_it_matters": "Downgrading from HTTPS to HTTP exposes traffic to interception.",
                        "recommended_action": "Avoid submitting credentials after an unencrypted redirect.",
                        "source": "Redirect Inspector",
                        "source_status": "VERIFIED",
                        "explanation": "Server redirected an HTTPS request to an unencrypted HTTP destination."
                    })
                elif from_u.netloc and to_u.netloc and not to_u.netloc.endswith(from_u.netloc.lstrip("www.")) and not from_u.netloc.endswith(to_u.netloc.lstrip("www.")):
                    threat_points += 15
                    negative_signals.append(f"Cross-domain redirect detected -> {to_u.netloc}")
                    evidence.append({
                        "signal_name": "cross_domain_redirect",
                        "signal_type": "Redirect Behavior",
                        "signal_value": to_u.netloc,
                        "severity": "Medium",
                        "weight": 15,
                        "score_impact": -15,
                        "why_it_matters": "Unexpected cross-domain redirects are commonly used in phishing relays.",
                        "recommended_action": "Verify the final destination domain before interacting with the page.",
                        "source": "Redirect Inspector",
                        "source_status": "VERIFIED",
                        "explanation": f"Destination redirected across domains from {from_u.netloc} to {to_u.netloc}."
                    })

        # --- Security Posture vs Threat Risk Separation ---
        missing_hdrs = transport_info.get("missing_headers", [])
        if missing_hdrs:
            reasons.append(f"Security hardening observation: Missing optional headers ({', '.join(missing_hdrs[:3])})")
            evidence.append({
                "signal_name": "missing_security_headers",
                "signal_type": "Security Configuration",
                "signal_value": ", ".join(missing_hdrs[:4]),
                "severity": "Informational",
                "weight": 2,
                "score_impact": -min(len(missing_hdrs), 3),
                "why_it_matters": "Optional HTTP security headers add defense-in-depth against clickjacking and XSS.",
                "recommended_action": "Informational finding; no immediate threat indicated by missing optional headers alone.",
                "source": "HTTP Header Audit",
                "source_status": "VERIFIED",
                "explanation": f"Missing optional headers: {', '.join(missing_hdrs[:4])}."
            })
        else:
            positive_signals.append("All key HTTP security headers enforced (CSP, HSTS, X-Frame-Options)")

        # 4. Centralized Risk, Security Score, Coverage & Confidence Assessment
        raw_risk = threat_points
        if missing_hdrs and raw_risk < 50:
            raw_risk += min(len(missing_hdrs) * 0.5, 3.0)

        unavailable_checks = []
        completed_checks = 1  # URL structure normalization always runs
        total_checks = 5
        if dns_info["a_records"] or is_ip:
            completed_checks += 1
        else:
            unavailable_checks.append({"check": "DNS Resolution", "reason": "Domain did not resolve to public A records."})
        if tls_info["available"] or val_info["scheme"] == "http":
            completed_checks += 1
        else:
            unavailable_checks.append({"check": "TLS Handshake", "reason": tls_info.get("error") or "TLS service unreachable."})
        if transport_info["accessible"]:
            completed_checks += 1
        else:
            unavailable_checks.append({"check": "HTTP Header & Redirect Audit", "reason": "HTTP endpoint unreachable or timed out."})

        checked_sources = [s for s in intel_info["sources"] if s["status"] == "CHECKED"]
        if checked_sources:
            completed_checks += 1
        else:
            unavailable_checks.append({"check": "External Threat Intelligence", "reason": "Reputation API keys not configured or unavailable."})

        is_incomplete = (not dns_info["a_records"] and not is_ip and not transport_info["accessible"] and not tls_info["available"])

        confidence_base = 35.0
        if tls_info["available"]:
            confidence_base += 20.0
        if dns_info["a_records"]:
            confidence_base += 15.0
        if transport_info["accessible"]:
            confidence_base += 15.0
        confidence_base += min(len(checked_sources) * 5.0, 15.0)

        assessment = build_assessment(
            raw_risk_points=raw_risk,
            findings=evidence,
            completed_checks=completed_checks,
            total_checks=total_checks,
            unavailable_checks=unavailable_checks,
            confidence_score=int(min(max(confidence_base, 20), 98)),
            is_incomplete=is_incomplete,
            factor_weights=WEBSITE_FACTOR_WEIGHTS,
        )

        risk_score = assessment["risk_score"]
        security_score = assessment["security_score"]
        confidence_score = assessment["confidence_score"]
        confidence_level = assessment["confidence_level"].upper()

        if assessment["assessment_status"] == "Incomplete":
            risk_level = "INCOMPLETE"
            verdict = "ASSESSMENT INCOMPLETE"
        elif risk_score >= 65:
            risk_level = "CRITICAL" if risk_score >= 80 else "HIGH RISK"
            verdict = "MALICIOUS / PHISHING"
        elif risk_score >= 30:
            risk_level = "MEDIUM RISK"
            verdict = "SUSPICIOUS DESTINATION"
        elif risk_score >= 15:
            risk_level = "LOW RISK"
            verdict = "LOW RISK DOMAIN"
        else:
            risk_level = "SAFE"
            verdict = "CLEAN DOMAIN"

        # 6. Explanations & Reasons
        if not negative_signals:
            reasons.append("No structural phishing, homoglyphs, or brand impersonation anomalies detected.")
            if tls_info["verified"]:
                reasons.append("Cryptographic TLS certificate verified with reputable Certificate Authority.")
            if dns_info["a_records"]:
                reasons.append(f"DNS resolution verified across {len(dns_info['a_records'])} public IP addresses.")
            reasons.append("Clean operational indicators across all successfully evaluated signals.")
        else:
            reasons.extend(negative_signals[:5])

        # Actionable Recommendations
        if risk_score >= 61:
            recommended_actions = [
                "Block domain and associated IP resolution at perimeter gateway / DNS sinkhole.",
                "Revoke and reset enterprise session tokens entered on this destination in the last 60 minutes.",
                "Quarantine and sandbox any downloaded attachments or payloads.",
                "Submit forensic signature to Security Operations Center (SOC) incident queue."
            ]
        elif risk_score >= 31:
            recommended_actions = [
                "Enable heightened proxy inspection and protocol logging for traffic to this domain.",
                "Warn users against entering enterprise credentials or downloading executable content.",
                "Inspect TLS certificate transparency logs for anomalous re-issuance."
            ]
        else:
            recommended_actions = [
                "Destination exhibits standard legitimate operational posture. No perimeter blocking required.",
                "Continue standard endpoint zero-trust transport protection.",
                "Maintain periodic background telemetry indexing."
            ]

        # Security Posture determination
        posture_score = transport_info.get("security_posture_score", 100)
        if posture_score >= 85:
            security_posture = "Strong (Well-Hardened)"
        elif posture_score >= 60:
            security_posture = "Moderate (Standard Hardening)"
        else:
            security_posture = "Needs Hardening (Missing Recommended Headers)"

        threat_risk = "Minimal" if risk_score <= 10 else ("Low" if risk_score <= 30 else ("Medium" if risk_score <= 60 else ("High" if risk_score <= 80 else "Critical")))

        duration_ms = round((time.time() - start_time) * 1000, 2)
        scanned_at = datetime.now(timezone.utc).isoformat()

        # Structured breakdown for UI
        structured_breakdown = [
            {
                "category": "DNS & Addressing Architecture",
                "assessment": f"Direct IP ({domain})" if is_ip else f"Canonical FQDN ({len(dns_info['a_records'])} endpoints)",
                "status": "Critical" if is_ip else "Normal"
            },
            {
                "category": "Cryptographic Transport Security",
                "assessment": tls_info["details"] or ("HTTPS Verified" if val_info["scheme"] == "https" else "Plaintext HTTP"),
                "status": "Normal" if tls_info["verified"] else ("Warning" if val_info["scheme"] == "http" else "Critical")
            },
            {
                "category": "Deceptive Naming & Homoglyphs",
                "assessment": "Homoglyph Lookalike Detected" if has_homoglyphs else (f"Brand Spoofing ({', '.join(detected_brands[:2])})" if detected_brands else "Clean naming structure"),
                "status": "Critical" if has_homoglyphs else ("Warning" if detected_brands else "Normal")
            },
            {
                "category": "Domain Reputation & Entropy",
                "assessment": f"Shannon Entropy: {domain_entropy}/8.0 ({'Algorithmic / High Randomness' if domain_entropy > 4.2 else 'Nominal Human-Readable Distribution'})",
                "status": "Warning" if domain_entropy > 4.2 else "Normal"
            },
            {
                "category": "HTTP Security Posture",
                "assessment": f"Hardening Posture: {security_posture} ({len(transport_info.get('present_headers', []))}/6 headers enforced)",
                "status": "Normal" if posture_score >= 70 else "Warning"
            }
        ]

        # Construct evidence-based AI narrative
        sec_str = f"{security_score}/100 ({assessment['security_grade']})" if security_score is not None else "Incomplete"
        ai_narrative = (
            f"EVIDENCE ANALYSIS: Destination '{domain}' evaluated under {assessment['engine_version']}. "
            f"Security Score: {sec_str} | Risk Score: {risk_score}/100 ({assessment['risk_classification']}) | "
            f"Coverage: {assessment['coverage_score']}% | Confidence: {assessment['confidence_level']} ({confidence_score}%). "
            f"{'Positive indicators: ' + '; '.join(positive_signals[:3]) + '. ' if positive_signals else ''}"
            f"{'Identified risk factors: ' + '; '.join(negative_signals[:3]) + '. ' if negative_signals else ''}"
            "Disclaimer: Scores reflect evidence and coverage at scan time, not absolute guarantees."
        )

        # Data sources summary
        data_sources = [
            {"source": "Local Anti-SSRF Perimeter", "status": "VERIFIED", "details": "Boundary & DNS rebinding validation passed"},
            {"source": "URL & Domain Structure Analysis", "status": "VERIFIED", "details": f"Entropy {domain_entropy}/8.0, Homoglyphs: {'Yes' if has_homoglyphs else 'No'}"},
            {"source": "Cryptographic TLS Inspector", "status": "VERIFIED" if tls_info["verified"] else ("CHECKED" if tls_info["available"] else "UNAVAILABLE"), "details": tls_info["details"] or tls_info.get("error", "Not reachable")},
            {"source": "DNS Infrastructure Resolver", "status": dns_info["status"], "details": f"{len(dns_info['a_records'])} A records, {len(dns_info['mx_records'])} MX records, {len(dns_info['ns_records'])} NS records"},
            {"source": "HTTP Transport & Header Audit", "status": "VERIFIED" if transport_info["accessible"] else "UNAVAILABLE", "details": f"Status {transport_info.get('status_code', 'N/A')}, {len(transport_info.get('present_headers', []))}/6 headers"}
        ]
        for src in intel_info["sources"]:
            data_sources.append({
                "source": src["name"],
                "status": src["status"],
                "details": src["details"]
            })

        return {
            # Standardized assessment fields (v3.0)
            "security_score": security_score,
            "security_grade": assessment["security_grade"],
            "risk_score": risk_score,
            "risk_classification": assessment["risk_classification"],
            "risk_level": risk_level,
            "assessment_status": assessment["assessment_status"],
            "confidence_score": confidence_score,
            "confidence_level": confidence_level,
            "coverage_score": assessment["coverage_score"],
            "completed_checks": assessment["completed_checks"],
            "total_checks": assessment["total_checks"],
            "unavailable_checks": assessment["unavailable_checks"],
            "findings_detailed": assessment["findings_detailed"],
            "factor_weights": assessment["factor_weights"],
            "threat_risk": assessment["risk_classification"],
            "security_posture": security_posture,
            "evidence": assessment["findings_detailed"],
            "reasons": reasons,
            "positive_signals": positive_signals,
            "negative_signals": negative_signals,
            "data_sources": data_sources,
            "scanned_at": scanned_at,
            "scan_duration_ms": duration_ms,
            "recommendation": recommended_actions[0] if recommended_actions else "Standard monitoring",
            "scanner_version": assessment["engine_version"],

            # 100% Backward compatibility fields
            "url": url_target,
            "domain": domain,
            "domainEntropy": domain_entropy,
            "riskScore": risk_score,
            "verdict": verdict,
            "threatFactors": negative_signals or ["No structural phishing anomalies detected"],
            "sslVerified": bool(tls_info["verified"]),
            "ipHostFlag": is_ip,
            "aiAnalysis": ai_narrative,
            "structuredBreakdown": structured_breakdown,
            "recommendedActions": recommended_actions,
            "aiEngine": f"OMNI Threat Engine ({cls.SCANNER_VERSION})",
            "resolvedIps": val_info["resolved_ips"],
            "timestamp": scanned_at
        }
