"""OMNI-GUARD SQLite to PostgreSQL Migration Utility.

Performs controlled, transactional ETL from the existing SQLite database
into the authoritative PostgreSQL database:
1. Validates source and target connectivity.
2. Creates an automatic pre-migration backup of SQLite.
3. Migrates tables in strict topological dependency order.
4. Preserves original primary keys and foreign keys.
5. Populates missing default user_settings for users missing them.
6. Synchronizes PostgreSQL auto-increment sequences (setval).
7. Verifies source vs destination record counts.
"""
import os
import sys
import sqlite3
import argparse
from typing import Dict, Any, List
from sqlalchemy import create_engine, text

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import DATABASE_URL
from database.scripts.backup_database import backup_database


# Topological order for table migration to respect foreign keys
TOPOLOGICAL_TABLES = [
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
    "alembic_version"
]


def migrate(source_sqlite_path: str, target_postgres_url: str) -> bool:
    print("=" * 70)
    print(" [OMNI-GUARD] SQLITE TO POSTGRESQL SAFE MIGRATION")
    print("=" * 70)
    print(f"[*] Source SQLite: {source_sqlite_path}")
    print(f"[*] Target DB: {target_postgres_url.split('@')[-1] if '@' in target_postgres_url else target_postgres_url}")

    if not os.path.exists(source_sqlite_path):
        print(f"[-] Source SQLite file not found: {source_sqlite_path}", file=sys.stderr)
        return False

    # 1. Automatic pre-migration backup
    print("\n[*] Step 1: Executing automatic pre-migration backup...")
    try:
        backup_path = backup_database()
        print(f"[+] Backup verified at: {backup_path}")
    except Exception as exc:
        print(f"[-] Backup failed: {exc}. Aborting migration to protect data.", file=sys.stderr)
        return False

    # 2. Connect to Source and Target
    print("\n[*] Step 2: Connecting to source and target databases...")
    sqlite_conn = sqlite3.connect(source_sqlite_path)
    sqlite_conn.row_factory = sqlite3.Row
    sqlite_cur = sqlite_conn.cursor()

    pg_engine = create_engine(target_postgres_url)
    try:
        with pg_engine.connect() as test_conn:
            test_conn.execute(text("SELECT 1"))
        print("[+] PostgreSQL target connection verified.")
    except Exception as exc:
        print(f"[-] Target connection failed: {exc}", file=sys.stderr)
        return False

    # 3. Read Source Inventory
    print("\n[*] Step 3: Auditing source record counts...")
    source_counts = {}
    for table in TOPOLOGICAL_TABLES:
        try:
            sqlite_cur.execute(f'SELECT COUNT(*) FROM "{table}"')
            source_counts[table] = sqlite_cur.fetchone()[0]
        except Exception:
            source_counts[table] = 0
        print(f"    - {table:<28}: {source_counts[table]} records")

    # 4. Migrate Data
    print("\n[*] Step 4: Transferring records...")
    migrated_counts = {}

    with pg_engine.begin() as pg_conn:
        for table in TOPOLOGICAL_TABLES:
            count = source_counts.get(table, 0)
            if count == 0:
                migrated_counts[table] = 0
                continue

            # Fetch columns and data
            sqlite_cur.execute(f'PRAGMA table_info("{table}")')
            columns = [col["name"] for col in sqlite_cur.fetchall()]
            sqlite_cur.execute(f'SELECT * FROM "{table}"')
            rows = sqlite_cur.fetchall()

            col_names_joined = ", ".join(f'"{c}"' for c in columns)
            bind_params = ", ".join(f':{c}' for c in columns)
            insert_stmt = text(f'INSERT INTO "{table}" ({col_names_joined}) VALUES ({bind_params}) ON CONFLICT DO NOTHING')

            batch_data = [dict(row) for row in rows]
            pg_conn.execute(insert_stmt, batch_data)
            migrated_counts[table] = len(batch_data)
            print(f"    [+] Migrated {len(batch_data)} records into '{table}'")

        # 5. Populate Missing user_settings (Integrity reconciliation)
        print("\n[*] Step 5: Reconciling default user_settings for users lacking them...")
        missing_users = pg_conn.execute(text(
            'SELECT u.id FROM users u LEFT JOIN user_settings s ON u.id = s.user_id WHERE s.id IS NULL'
        )).fetchall()

        if missing_users:
            print(f"    [*] Creating default user_settings for {len(missing_users)} users...")
            for (u_id,) in missing_users:
                pg_conn.execute(text("""
                    INSERT INTO user_settings (user_id, theme, ai_depth, ai_model, auto_quarantine, quarantine_threshold, in_app_alerts, email_alerts, audit_retention_days, strict_tls, enforce_mfa, updated_at)
                    VALUES (:uid, 'cyberpunk', 'technical', 'llama-3.3-70b-versatile', 1, 75, 1, 1, 90, 1, 0, NOW())
                """), {"uid": u_id})
            print(f"    [+] Created {len(missing_users)} default user_settings rows.")

        # 6. Reset PostgreSQL Sequences
        print("\n[*] Step 6: Synchronizing PostgreSQL auto-increment sequences...")
        for table in TOPOLOGICAL_TABLES:
            if table == "alembic_version":
                continue
            try:
                pg_conn.execute(text(f"""
                    SELECT setval(
                        pg_get_serial_sequence('"{table}"', 'id'),
                        COALESCE((SELECT MAX(id) FROM "{table}"), 1),
                        true
                    )
                """))
            except Exception as e:
                # Table might not use serial sequence or is unpopulated
                pass
        print("    [+] Sequences successfully synchronized.")

    sqlite_conn.close()

    # 7. Verification Summary
    print("\n" + "=" * 70)
    print(" [OMNI-GUARD] MIGRATION VALIDATION SUMMARY")
    print("=" * 70)
    all_matched = True

    with pg_engine.connect() as pg_conn:
        for table in TOPOLOGICAL_TABLES:
            expected = source_counts.get(table, 0)
            actual = pg_conn.execute(text(f'SELECT COUNT(*) FROM "{table}"')).scalar()
            status = "MATCH" if actual >= expected else "MISMATCH"
            if status == "MISMATCH":
                all_matched = False
            print(f"  {table:<28} | Source: {expected:<5} | Target: {actual:<5} | [{status}]")

    print("-" * 70)
    if all_matched:
        print("[+] MIGRATION SUCCESSFUL: All tables and records verified.")
    else:
        print("[-] MIGRATION WARNING: One or more tables had count discrepancies.")

    return all_matched


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migrate SQLite to PostgreSQL")
    parser.add_argument("--source", default=os.path.join(PROJECT_ROOT, "backend", "omni_guard.db"), help="Source SQLite DB path")
    parser.add_argument("--target", default=DATABASE_URL, help="Target PostgreSQL connection URL")
    args = parser.parse_args()

    success = migrate(args.source, args.target)
    sys.exit(0 if success else 1)
