"""OMNI-GUARD Database Health & Connectivity Verification Utility.

Checks:
- Active database engine & dialect
- Network connectivity & latency
- Registered domain tables
- Total record counts
- Alembic migration revision
"""
import os
import sys
import time

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import engine, DATABASE_URL, STRICT_POSTGRES_MODE
from sqlalchemy import text


def mask_database_url(url: str) -> str:
    """Masks credentials from the database connection URL for safe logging."""
    if "@" in url:
        prefix, rest = url.split("://", 1)
        credentials, host_path = rest.split("@", 1)
        if ":" in credentials:
            user, _ = credentials.split(":", 1)
            return f"{prefix}://{user}:*****@{host_path}"
        return f"{prefix}://*****@{host_path}"
    return url


def run_health_check() -> bool:
    print("=" * 70)
    print(" [OMNI-GUARD] DATABASE HEALTH & STATUS AUDIT")
    print("=" * 70)

    masked_url = mask_database_url(DATABASE_URL)
    print(f"[*] Configured URL: {masked_url}")
    print(f"[*] Strict PostgreSQL Mode: {STRICT_POSTGRES_MODE}")
    print(f"[*] Target Dialect: {engine.dialect.name}")

    # 1. Connectivity & Latency
    start_time = time.time()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        latency_ms = (time.time() - start_time) * 1000
        print(f"[+] Connection Succeeded (Round-trip Latency: {latency_ms:.2f} ms)")
    except Exception as exc:
        print(f"[-] Connection FAILED: {exc}")
        if STRICT_POSTGRES_MODE:
            print("[!] CRITICAL: STRICT_POSTGRES_MODE is active and database is unavailable.")
        return False

    # 2. Table Inventory & Row Counts
    domain_tables = [
        "users",
        "user_settings",
        "security_scans",
        "notifications",
        "audit_logs",
        "voice_conversations",
        "transcript_segments",
        "voice_risk_indicators",
        "consent_records",
        "spam_reports",
        "security_control_policies",
        "security_control_audits",
    ]

    print("\n[*] Inspecting Domain Tables:")
    total_records = 0
    missing_tables = []

    with engine.connect() as conn:
        for table in domain_tables:
            try:
                result = conn.execute(text(f'SELECT COUNT(*) FROM "{table}"')).scalar()
                print(f"    - {table:<28}: {result} records")
                total_records += result
            except Exception:
                print(f"    - {table:<28}: [MISSING]")
                missing_tables.append(table)

        # 3. Check Alembic Version
        print("\n[*] Schema Migration Status:")
        try:
            version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            print(f"    [+] Alembic Current Head: {version}")
        except Exception:
            print("    [!] alembic_version table not found or uninitialized.")

    print("\n" + "-" * 70)
    print(f"[*] Summary: {len(domain_tables) - len(missing_tables)}/{len(domain_tables)} tables present | {total_records} total records")

    if missing_tables:
        print(f"[!] Warning: Missing tables detected: {missing_tables}")
        return False

    print("[+] All domain tables verified and healthy.")
    return True


if __name__ == "__main__":
    success = run_health_check()
    sys.exit(0 if success else 1)
