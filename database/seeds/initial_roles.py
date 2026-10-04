"""OMNI-GUARD Initial Roles, Security Control Policies & Admin Seed Utility.

Safely provisions the default Super Admin and singleton security_control_policies
without duplicating existing records or modifying user passphrases.
"""
import os
import sys
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import engine
from sqlalchemy import text
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

password_hasher = PasswordHash((Argon2Hasher(),))


def seed_defaults() -> bool:
    print("=" * 70)
    print(" [OMNI-GUARD] SEEDING SYSTEM ROLES, POLICIES & ROOT ADMIN")
    print("=" * 70)

    admin_name = os.getenv("ADMIN_NAME", "Rachana")
    admin_email = os.getenv("ADMIN_EMAIL", "admin@omni-guard.local").strip().lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "Admin@OmniGuard2026!")

    with engine.begin() as conn:
        # 1. Seed Singleton Security Control Policy
        existing_policy = conn.execute(text("SELECT id FROM security_control_policies LIMIT 1")).fetchone()
        if not existing_policy:
            print("[*] Provisioning default security_control_policies record...")
            conn.execute(text("""
                INSERT INTO security_control_policies (
                    protection_user_toggle_allowed,
                    proxy_user_toggle_allowed,
                    protection_enforced_state,
                    proxy_port,
                    proxy_host,
                    ssrf_protection_enabled,
                    policy_version,
                    updated_at
                ) VALUES (1, 1, 'permissive', 8899, '127.0.0.1', 1, '1.0.0', NOW())
            """))
            print("[+] Seeded security_control_policies (permissive, SSRF enabled, port 8899).")
        else:
            print("[+] security_control_policies already initialized.")

        # 2. Seed Default Root Administrator
        existing_admin = conn.execute(
            text("SELECT id, email, role FROM users WHERE email = :email"),
            {"email": admin_email}
        ).fetchone()

        if not existing_admin:
            print(f"[*] Provisioning root Super Admin ({admin_email})...")
            pw_hash = password_hasher.hash(admin_password)
            now = datetime.utcnow()

            result = conn.execute(text("""
                INSERT INTO users (
                    name, email, password_hash, role, role_title, account_status,
                    is_verified, auth_provider, created_at, updated_at
                ) VALUES (
                    :name, :email, :pw_hash, 'admin', 'Super Admin', 'active',
                    1, 'local', :now, :now
                ) RETURNING id
            """), {
                "name": admin_name,
                "email": admin_email,
                "pw_hash": pw_hash,
                "now": now
            })
            admin_id = result.scalar()

            # Provision default user_settings for the Super Admin
            conn.execute(text("""
                INSERT INTO user_settings (
                    user_id, theme, ai_depth, ai_model, auto_quarantine,
                    quarantine_threshold, in_app_alerts, email_alerts,
                    audit_retention_days, strict_tls, enforce_mfa, updated_at
                ) VALUES (
                    :user_id, 'cyberpunk', 'technical', 'llama-3.3-70b-versatile',
                    1, 75, 1, 1, 90, 1, 0, :now
                )
            """), {"user_id": admin_id, "now": now})

            print(f"[+] Root Super Admin successfully provisioned with ID: {admin_id}")
        else:
            print(f"[+] Super Admin ({admin_email}) already exists with ID: {existing_admin[0]}")

    print("=" * 70)
    print("[+] System seeds completed successfully.")
    return True


if __name__ == "__main__":
    success = seed_defaults()
    sys.exit(0 if success else 1)
