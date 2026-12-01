# OMNI-GUARD Security Architecture & Hardening Reference

## 1. Threat Model & Trust Boundaries
- **Untrusted Inputs**: Uploaded files (`/api/telemetry/scan-file`, `/api/malware/analyze`), URLs (`/api/telemetry/web-scan`), phone numbers (`/api/voice/caller-lookup`), authentication payloads, and endpoint agent telemetry.
- **No Binary Execution**: Uploaded files are strictly parsed statically in memory or stored in private non-executable quarantine storage. Untrusted binaries are never executed inside the FastAPI backend process.

## 2. Web Protection & Anti-SSRF Controls (`backend/web_protection_engine.py`)
- **Protocol Allowlist**: Only `http://` and `https://` schemes are permitted; `file:`, `javascript:`, `gopher:`, `data:`, and other dangerous schemes are rejected.
- **IP & Subnet Blocklist**: Blocks RFC 1918 private networks, loopback (`127.0.0.0/8`, `::1`), link-local / cloud IMDS (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, reserved ranges, and **IPv4-mapped IPv6 addresses** (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`).
- **Obfuscation & Control Character Defense**: Rejects hex/integer/octal IP notations, whitespace, backslashes, and ASCII control characters.
- **Per-Hop Redirect Validation**: HTTP redirects are manually followed (max 5 hops) with full `validate_url()` re-validation on every hop and explicit `HTTPSHandler(context=ssl_ctx)` certificate verification.
- **Accurate TLS Reporting**: `sslVerified` is `True` only when the live TLS handshake and certificate verification succeed.

## 3. File Protection & Static Malware Analysis (`backend/malware_engine.py`)
- **Upload Bounds**: 0-byte empty files are rejected; maximum upload size is 25 MB (enforced in both middleware and endpoint).
- **Filename Sanitization**: Directory traversal paths and control characters are stripped from uploaded filenames.
- **Magic-Byte vs Extension Verification**: Detects executable headers (`MZ`/`PE\x00\x00`, `\x7fELF`) disguised with benign document/media extensions (e.g., `.pdf`, `.png`, `.docx`) and flags `Spoofing.MagicByteMismatch`.
- **Static Dissection & Hashing**: Computes SHA-256, MD5, SHA-1, Shannon entropy, PE section/import inspection (`pefile`), script/PDF/Office/archive heuristics, and printable network IOC extraction.
- **Privacy-Preserving Reputation Lookup**: VirusTotal integration queries only the SHA-256 hash when `VIRUSTOTAL_API_KEY` is configured; private files are never auto-uploaded externally.

## 4. API, Middleware & Database Hardening (`backend/main.py`)
- **Security Headers**: Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` on API responses, `Strict-Transport-Security` in production, and `Cache-Control: no-store` on `/auth/` routes.
- **Production Docs & Secret Hygiene**: Disables `/docs`, `/redoc`, and `/openapi.json` when `ENVIRONMENT=production`; avoids hardcoded session secret fallbacks.
- **Rate Limiting & Payload Caps**: Enforces per-user/IP rate limits on auth, phone intelligence, and file/web scan endpoints, returning `413` JSON responses for oversized payloads.
- **Parameterized ORM & Allowlisted Admin Inspection**: Uses SQLAlchemy ORM queries throughout and restricts `/api/admin/database/table/{table_name}` to an explicit model allowlist with sensitive columns redacted.
- **Safe Subprocess Execution**: Avoids `shell=True` in process termination (`taskkill`) and agent launch invocations.

## 5. Known Limitations
- Static analysis alone cannot observe runtime behavior of heavily obfuscated or encrypted payloads; dynamic detonation requires an isolated external sandbox environment.
- External threat intelligence connectors (VirusTotal, Google Safe Browsing, URLhaus) report `NOT_CONFIGURED` unless corresponding API keys are provided in the environment.
- In-memory rate limiters apply per worker process; multi-worker deployments should back rate limiting with a shared store such as Redis.
