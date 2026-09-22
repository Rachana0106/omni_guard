/**
 * OMNI-GUARD Security Sentinel: URL & Domain Validation Engine
 * 
 * Enforces enterprise-grade boundary inspection:
 * - Rejects localhost & loopback addresses (127.0.0.0/8, [::1], 0.0.0.0)
 * - Rejects private / intranet subnets (RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
 * - Rejects link-local & cloud metadata targets (169.254.0.0/16 - AWS/GCP/Azure IMDS)
 * - Rejects dangerous non-web protocols (file://, javascript:, data:, etc.)
 * - Validates Fully Qualified Domain Names (FQDN) and Top-Level Domains (TLDs)
 * - Provides AI security advisories explaining why restricted hosts are rejected
 */

// Common non-routable internal host extensions
const INTERNAL_TLD_EXTENSIONS = [
  ".local",
  ".localhost",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".test",
  ".invalid",
  ".example",
  ".localdomain",
];

// Dangerous non-web URL schemes
const FORBIDDEN_SCHEMES = [
  "file:",
  "javascript:",
  "data:",
  "blob:",
  "ftp:",
  "ftps:",
  "ws:",
  "wss:",
  "ldap:",
  "ldaps:",
  "gopher:",
  "mailto:",
  "tel:",
  "ssh:",
];

/**
 * Checks if an IPv4 octet string belongs to private, loopback, or reserved subnets
 */
function checkIpv4Restrictions(ipStr) {
  const parts = ipStr.split(".").map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
    return { isIp: false };
  }

  const [a, b, c, d] = parts;

  // 127.0.0.0/8 - Loopback
  if (a === 127) {
    return {
      isIp: true,
      restricted: true,
      type: "loopback",
      reason: "Loopback address (127.0.0.0/8) resolves to the local host machine.",
      advisory:
        "Scanning loopback interfaces is strictly prohibited to prevent Server-Side Request Forgery (SSRF) and localized port enumeration attacks.",
    };
  }

  // 0.0.0.0/8 - Current network / Unspecified
  if (a === 0) {
    return {
      isIp: true,
      restricted: true,
      type: "unspecified",
      reason: "0.0.0.0/8 represents non-routable meta-address targets.",
      advisory:
        "The 0.0.0.0 address is reserved for default route bindings and cannot be targeted as a public web asset.",
    };
  }

  // 10.0.0.0/8 - RFC 1918 Class A Private Network
  if (a === 10) {
    return {
      isIp: true,
      restricted: true,
      type: "private",
      reason: "Private intranet address (RFC 1918 Class A, 10.0.0.0/8).",
      advisory:
        "Enterprise perimeters shield internal corporate networks from external scanner visibility to mitigate internal pivoting and SSRF.",
    };
  }

  // 172.16.0.0/12 - RFC 1918 Class B Private Network (172.16.0.0 - 172.31.255.255)
  if (a === 172 && b >= 16 && b <= 31) {
    return {
      isIp: true,
      restricted: true,
      type: "private",
      reason: "Private intranet address (RFC 1918 Class B, 172.16.0.0/12).",
      advisory:
        "Internal container bridges and private enterprise subnets cannot be scanned over the public telemetry pipeline.",
    };
  }

  // 192.168.0.0/16 - RFC 1918 Class C Private Network
  if (a === 192 && b === 168) {
    return {
      isIp: true,
      restricted: true,
      type: "private",
      reason: "Local residential / office gateway address (RFC 1918 Class C, 192.168.0.0/16).",
      advisory:
        "Home and office LAN gateway IPs (e.g., router dashboards) are non-routable on the public internet and barred from external threat evaluation.",
    };
  }

  // 169.254.0.0/16 - Link-Local / Cloud Instance Metadata Service (AWS/Azure/GCP)
  if (a === 169 && b === 254) {
    return {
      isIp: true,
      restricted: true,
      type: "metadata",
      reason: "Link-Local / Cloud Metadata endpoint (169.254.0.0/16).",
      advisory:
        "CRITICAL: 169.254.169.254 is the cloud provider instance metadata service (IMDS). Probing this address is an SSRF exploit pattern that risks credential exfiltration.",
    };
  }

  // 100.64.0.0/10 - Carrier-Grade NAT (RFC 6598)
  if (a === 100 && b >= 64 && b <= 127) {
    return {
      isIp: true,
      restricted: true,
      type: "cgnat",
      reason: "Shared address space / Carrier-Grade NAT (RFC 6598, 100.64.0.0/10).",
      advisory: "Carrier-Grade NAT IPs are non-globally routable intermediate provider addresses.",
    };
  }

  // 224.0.0.0/4 - Multicast
  if (a >= 224 && a <= 239) {
    return {
      isIp: true,
      restricted: true,
      type: "multicast",
      reason: "Multicast address block (224.0.0.0/4).",
      advisory: "Multicast streams cannot host standard HTTP/HTTPS web endpoints.",
    };
  }

  // 240.0.0.0/4 - Reserved for future use
  if (a >= 240) {
    return {
      isIp: true,
      restricted: true,
      type: "reserved",
      reason: "Reserved/Broadcast address block (RFC 1112).",
      advisory: "Reserved address spaces cannot be routed across standard web DNS resolvers.",
    };
  }

  return { isIp: true, restricted: false };
}

/**
 * Validates a user-supplied target URL or domain string.
 * 
 * @param {string} rawInput 
 * @returns {{
 *   isValid: boolean,
 *   error: string | null,
 *   advisory: string | null,
 *   type: string | null,
 *   normalizedUrl: string | null,
 *   domain: string | null
 * }}
 */
export function validateTargetUrl(rawInput) {
  if (!rawInput || typeof rawInput !== "string") {
    return {
      isValid: false,
      error: "Target URL cannot be empty.",
      advisory: "Please enter a valid internet domain (e.g. google.com) or full URL.",
      type: "empty",
      normalizedUrl: null,
      domain: null,
    };
  }

  const trimmed = rawInput.trim();
  if (trimmed.length === 0) {
    return {
      isValid: false,
      error: "Target URL cannot be empty.",
      advisory: "Please enter a valid internet domain (e.g. google.com) or full URL.",
      type: "empty",
      normalizedUrl: null,
      domain: null,
    };
  }

  // Length boundaries
  if (trimmed.length > 2048) {
    return {
      isValid: false,
      error: "URL length exceeds standard 2048 character limit.",
      advisory: "Excessively long URLs are often used in buffer overflow or URL parameter flooding attacks.",
      type: "length_overflow",
      normalizedUrl: null,
      domain: null,
    };
  }

  // Forbidden schemes check
  const lowerInput = trimmed.toLowerCase();
  for (const scheme of FORBIDDEN_SCHEMES) {
    if (lowerInput.startsWith(scheme)) {
      return {
        isValid: false,
        error: `Restricted protocol: '${scheme}' is not a permitted web protocol.`,
        advisory:
          `OMNI Web Protection inspects HTTP and HTTPS endpoints. Disallowed protocols like '${scheme}' are blocked to prevent local file inclusion (LFI) and arbitrary code execution vectors.`,
        type: "forbidden_scheme",
        normalizedUrl: null,
        domain: null,
      };
    }
  }

  // Normalize URL with protocol if absent
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    // If user provided another scheme like ftp:// or mailto:
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
      return {
        isValid: false,
        error: "Only HTTP and HTTPS web protocols are permitted.",
        advisory: "OMNI Web Sentinel is designed to analyze web destinations operating over port 80/443.",
        type: "invalid_scheme",
        normalizedUrl: null,
        domain: null,
      };
    }
    candidate = "https://" + candidate;
  }

  // Parse URL object
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      isValid: false,
      error: "Malformed URL syntax. Could not parse host or protocol.",
      advisory: "Ensure the destination conforms to standard RFC 3986 URI format (e.g., domain.com/path).",
      type: "malformed_syntax",
      normalizedUrl: null,
      domain: null,
    };
  }

  let hostname = parsed.hostname.toLowerCase().trim();

  // Strip brackets from IPv6 host if present
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    hostname = hostname.slice(1, -1);
  }

  if (!hostname) {
    return {
      isValid: false,
      error: "No destination hostname or domain detected.",
      advisory: "A target must specify a valid internet host or public IP address.",
      type: "missing_host",
      normalizedUrl: null,
      domain: null,
    };
  }

  // 1. Direct Localhost Checks
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.startsWith("localhost.") ||
    hostname === "ip6-localhost" ||
    hostname === "ip6-loopback"
  ) {
    return {
      isValid: false,
      error: "Localhost addresses are strictly forbidden.",
      advisory:
        "AI Security Insight: 'localhost' references this endpoint's loopback interface. In enterprise defense platforms, scanning local addresses creates Server-Side Request Forgery (SSRF) vulnerabilities and exposes internal services to unauthorized queries.",
      type: "localhost",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // 2. IPv6 Loopback / Local Checks
  if (
    hostname === "::1" ||
    hostname === "0:0:0:0:0:0:0:1" ||
    hostname === "::" ||
    hostname.startsWith("fe80:") || // Link-local IPv6
    hostname.startsWith("fc00:") || // Unique local IPv6
    hostname.startsWith("fd00:")
  ) {
    return {
      isValid: false,
      error: "Local/Private IPv6 addresses are strictly forbidden.",
      advisory:
        "AI Security Insight: IPv6 loopback (::1) and private scope (fe80::/fc00::) addresses resolve internally on host hardware. OMNI Guard blocks local IPv6 targeting to prevent internal boundary traversal.",
      type: "ipv6_restricted",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // 3. Hexadecimal / Octal / Decimal Obfuscated IP Checks (SSRF Evasion tricks)
  if (/^0x[0-9a-f]+$/i.test(hostname) || /^\d{8,10}$/.test(hostname) || /0\d{2,}\./.test(hostname)) {
    return {
      isValid: false,
      error: "Obfuscated or encoded IP address format detected.",
      advisory:
        "AI Security Insight: Obfuscated integer, octal, or hex-encoded IP addresses are classic SSRF evasion techniques designed to bypass security filters. Enter canonical domain names or standard dotted-decimal IPs.",
      type: "ip_obfuscation",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // 4. IPv4 Address Checks
  const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const ipMatch = hostname.match(ipv4Regex);
  if (ipMatch) {
    const ipCheck = checkIpv4Restrictions(hostname);
    if (ipCheck.restricted) {
      return {
        isValid: false,
        error: `Restricted IP destination: ${ipCheck.reason}`,
        advisory: `AI Security Insight: ${ipCheck.advisory}`,
        type: ipCheck.type,
        normalizedUrl: null,
        domain: hostname,
      };
    }

    // Routable public IP
    return {
      isValid: true,
      error: null,
      advisory: null,
      type: "public_ip",
      normalizedUrl: parsed.toString(),
      domain: hostname,
    };
  }

  // 5. Internal TLD / Non-Routable Suffix Checks
  for (const ext of INTERNAL_TLD_EXTENSIONS) {
    if (hostname === ext.slice(1) || hostname.endsWith(ext)) {
      return {
        isValid: false,
        error: `Private / internal domain extension '${ext}' is disallowed.`,
        advisory:
          `AI Security Insight: Domains ending with '${ext}' are reserved for mDNS, home routers, or internal corporate networks. They cannot be resolved by public DNS and are blocked to mitigate SSRF.`,
        type: "internal_tld",
        normalizedUrl: null,
        domain: hostname,
      };
    }
  }

  // 6. Domain Structure & FQDN Validation (RFC 1035 / RFC 1123)
  if (hostname.includes("..")) {
    return {
      isValid: false,
      error: "Invalid domain structure: consecutive dots ('..') detected.",
      advisory: "Ensure the domain format is properly structured without empty DNS label segments.",
      type: "invalid_domain_format",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // Split domain into labels
  const labels = hostname.split(".");

  // Single-word host without dot (e.g., 'machine', 'server', 'myserver')
  if (labels.length < 2) {
    return {
      isValid: false,
      error: "Incomplete domain: missing Top-Level Domain (TLD).",
      advisory:
        "AI Security Insight: Single-label names (e.g. 'machine' or 'localhost') resolve via local NetBIOS or search lists. Please enter a fully qualified domain name with a valid TLD (e.g., 'example.com').",
      type: "missing_tld",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // Validate each label
  for (let i = 0; i < labels.length; i++) {
    const label = labels[i];

    if (label.length === 0) {
      return {
        isValid: false,
        error: "Invalid domain label: empty segment encountered.",
        advisory: "Verify there are no stray or leading/trailing periods in the domain.",
        type: "invalid_label",
        normalizedUrl: null,
        domain: hostname,
      };
    }

    if (label.length > 63) {
      return {
        isValid: false,
        error: `Domain label '${label.slice(0, 15)}...' exceeds 63 character maximum.`,
        advisory: "RFC 1035 enforces a maximum of 63 characters per domain label.",
        type: "label_length_overflow",
        normalizedUrl: null,
        domain: hostname,
      };
    }

    if (label.startsWith("-") || label.endsWith("-")) {
      return {
        isValid: false,
        error: `Domain label '${label}' cannot start or end with a hyphen.`,
        advisory: "Hyphens in domain names can only occur between alphanumeric characters.",
        type: "hyphen_syntax",
        normalizedUrl: null,
        domain: hostname,
      };
    }

    // Check characters: alphanumeric, hyphen, or internationalized punycode prefix (xn--)
    if (!/^[a-z0-9-]+$/i.test(label)) {
      return {
        isValid: false,
        error: `Domain label '${label}' contains invalid characters.`,
        advisory: "Domains may only contain ASCII alphanumeric characters and hyphens.",
        type: "invalid_characters",
        normalizedUrl: null,
        domain: hostname,
      };
    }
  }

  // Validate TLD (last label)
  const tld = labels[labels.length - 1];

  // Purely numeric TLD is not valid
  if (/^\d+$/.test(tld)) {
    return {
      isValid: false,
      error: `Top-Level Domain '${tld}' cannot be purely numeric.`,
      advisory: "Valid TLDs consist of alphabetical letters or valid internationalized punycode (e.g., .com, .org, .xyz).",
      type: "numeric_tld",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // TLD must be at least 2 characters (or valid punycode xn--)
  if (tld.length < 2 && !tld.startsWith("xn--")) {
    return {
      isValid: false,
      error: `Top-Level Domain '.${tld}' is too short (must be at least 2 characters).`,
      advisory: "Ensure a valid public internet suffix is specified (e.g. .com, .io, .ai, .gov).",
      type: "invalid_tld_length",
      normalizedUrl: null,
      domain: hostname,
    };
  }

  // Passed all rigorous validation checks
  return {
    isValid: true,
    error: null,
    advisory: null,
    type: "valid_fqdn",
    normalizedUrl: parsed.toString(),
    domain: hostname,
  };
}
