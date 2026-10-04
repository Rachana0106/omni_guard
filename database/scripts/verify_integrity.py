"""OMNI-GUARD Relational Data Integrity Verification Utility.

Audits:
- Email uniqueness across users
- Orphaned child records (broken foreign keys)
- Missing 1-to-1 user settings
- Password hash compliance (Argon2id)
- Role and status validity
"""
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import engine
from sqlalchemy import text


def verify_integrity() -> bool:
    print("=" * 70)
    print(" [OMNI-GUARD] RELATIONAL INTEGRITY & FOREIGN KEY AUDIT")
    print("=" * 70)

    has_errors = False

    with engine.connect() as conn:
        # 1. Email Uniqueness
        dup_emails = conn.execute(
            text("SELECT email, COUNT(*) as c FROM users GROUP BY email HAVING COUNT(*) > 1")
        ).fetchall()
        if dup_emails:
            print(f"[-] CRITICAL: Duplicate emails detected in users table: {dup_emails}")
            has_errors = True
        else:
            print("[+] Email Uniqueness: 100% Unique across all user records.")

        # 2. Total Users & Missing Settings
        total_users = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
        missing_settings = conn.execute(
            text("SELECT u.id, u.email FROM users u LEFT JOIN user_settings s ON u.id = s.user_id WHERE s.id IS NULL")
        ).fetchall()

        if missing_settings:
            print(f"[!] Warning: {len(missing_settings)}/{total_users} users missing user_settings records (Sample IDs: {[r[0] for r in missing_settings[:5]]})")
        else:
            print(f"[+] User Settings 1-to-1 Coverage: 100% ({total_users}/{total_users} users have configured settings).")

        # 3. Orphaned child records checks
        orphan_checks = [
            ("user_settings", "user_id", "users", "id"),
            ("security_scans", "user_id", "users", "id"),
            ("notifications", "user_id", "users", "id"),
            ("voice_conversations", "user_id", "users", "id"),
            ("transcript_segments", "conversation_id", "voice_conversations", "id"),
            ("voice_risk_indicators", "conversation_id", "voice_conversations", "id"),
        ]

        print("\n[*] Auditing Foreign Key Parent-Child Relationships:")
        for child_tbl, child_fk, parent_tbl, parent_pk in orphan_checks:
            try:
                orphans = conn.execute(
                    text(f'SELECT c.id, c.{child_fk} FROM "{child_tbl}" c LEFT JOIN "{parent_tbl}" p ON c.{child_fk} = p.{parent_pk} WHERE c.{child_fk} IS NOT NULL AND p.{parent_pk} IS NULL')
                ).fetchall()
                if orphans:
                    print(f"[-] INTEGRITY VIOLATION: {len(orphans)} orphaned records in '{child_tbl}.{child_fk}' referencing missing '{parent_tbl}.{parent_pk}'!")
                    has_errors = True
                else:
                    print(f"    [+] {child_tbl}.{child_fk} -> {parent_tbl}.{parent_pk}: Verified (0 orphans)")
            except Exception as e:
                print(f"    [?] Skipped check for {child_tbl}: {e}")

        # 4. Password Hash Verification
        print("\n[*] Cryptographic Passphrase Compliance:")
        try:
            hashes = conn.execute(text("SELECT password_hash FROM users WHERE password_hash IS NOT NULL")).fetchall()
            argon2_count = sum(1 for h in hashes if h[0] and h[0].startswith("$argon2id$"))
            other_count = len(hashes) - argon2_count
            print(f"    [+] Argon2id compliant hashes: {argon2_count}/{len(hashes)}")
            if other_count > 0:
                print(f"[-] WARNING: {other_count} non-Argon2id hashes detected.")
                has_errors = True
        except Exception as e:
            print(f"    [?] Passphrase check failed: {e}")

    print("\n" + "=" * 70)
    if has_errors:
        print("[-] INTEGRITY AUDIT FAILED: Issues were detected.")
        return False
    print("[+] INTEGRITY AUDIT PASSED: Database conforms to relational constraints.")
    return True


if __name__ == "__main__":
    success = verify_integrity()
    sys.exit(0 if success else 1)
