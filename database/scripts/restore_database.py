"""OMNI-GUARD Database Restore Utility.

Restores a backup into the active PostgreSQL or SQLite database.
Usage:
    python restore_database.py <path_to_backup_file>
"""
import os
import sys
import shutil
import sqlite3
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import engine, DATABASE_URL


def restore_database(backup_file: str) -> bool:
    if not os.path.exists(backup_file):
        print(f"[-] Error: Backup file not found at: {backup_file}", file=sys.stderr)
        return False

    dialect = engine.dialect.name
    print("=" * 70)
    print(" [OMNI-GUARD] DATABASE RESTORE DISPATCHER")
    print("=" * 70)
    print(f"[*] Target Dialect: {dialect}")
    print(f"[*] Backup File: {backup_file}")

    if dialect == "sqlite":
        dest_db = DATABASE_URL.replace("sqlite:///", "")
        print(f"[*] Restoring into SQLite file: {dest_db}")
        # Atomic restore
        source_conn = sqlite3.connect(backup_file)
        dest_conn = sqlite3.connect(dest_db)
        with dest_conn:
            source_conn.backup(dest_conn)
        source_conn.close()
        dest_conn.close()
        print("[+] SQLite restore successfully completed.")
        return True

    elif dialect == "postgresql":
        print(f"[*] Restoring into PostgreSQL database...")
        psql_cmd = ["psql", "-d", DATABASE_URL, "-f", backup_file]
        result = subprocess.run(psql_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[-] psql restore failed: {result.stderr}", file=sys.stderr)
            return False
        print("[+] PostgreSQL restore successfully completed.")
        return True

    else:
        print(f"[-] Unsupported dialect: {dialect}", file=sys.stderr)
        return False


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python restore_database.py <path_to_backup_file>")
        sys.exit(1)
    success = restore_database(sys.argv[1])
    sys.exit(0 if success else 1)
