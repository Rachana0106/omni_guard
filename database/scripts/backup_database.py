"""OMNI-GUARD Database Backup Utility.

Creates timestamped, verified backups for PostgreSQL (via pg_dump) or SQLite (via atomic backup).
Saves artifacts into database/backups/.
"""
import os
import sys
import time
import shutil
import hashlib
import sqlite3
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.config.database_config import engine, DATABASE_URL

BACKUPS_DIR = os.path.join(PROJECT_ROOT, "database", "backups")
os.makedirs(BACKUPS_DIR, exist_ok=True)


def calculate_sha256(filepath: str) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def backup_database() -> str:
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    dialect = engine.dialect.name

    print("=" * 70)
    print(" [OMNI-GUARD] DATABASE BACKUP DISPATCHER")
    print("=" * 70)
    print(f"[*] Engine: {dialect}")

    if dialect == "sqlite":
        # Extract SQLite path
        db_path = DATABASE_URL.replace("sqlite:///", "")
        backup_filename = f"omni_guard_sqlite_backup_{timestamp}.db"
        backup_path = os.path.join(BACKUPS_DIR, backup_filename)

        print(f"[*] Source Database: {db_path}")
        print(f"[*] Destination: {backup_path}")

        # Atomic backup using SQLite backup API
        source_conn = sqlite3.connect(db_path)
        dest_conn = sqlite3.connect(backup_path)
        with dest_conn:
            source_conn.backup(dest_conn)
        source_conn.close()
        dest_conn.close()

    elif dialect == "postgresql":
        backup_filename = f"omni_guard_postgres_backup_{timestamp}.sql"
        backup_path = os.path.join(BACKUPS_DIR, backup_filename)
        print(f"[*] Destination: {backup_path}")

        # Execute pg_dump
        pg_dump_cmd = ["pg_dump", "--clean", "--if-exists", "--no-owner", f"--file={backup_path}", DATABASE_URL]
        result = subprocess.run(pg_dump_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f"pg_dump failed: {result.stderr}")

    else:
        raise ValueError(f"Unsupported database dialect for automated backup: {dialect}")

    if not os.path.exists(backup_path) or os.path.getsize(backup_path) == 0:
        raise RuntimeError("Backup failed: Output file does not exist or is empty.")

    size_bytes = os.path.getsize(backup_path)
    sha256_hash = calculate_sha256(backup_path)

    print(f"[+] Backup successfully completed!")
    print(f"    - Filename: {backup_filename}")
    print(f"    - Size: {size_bytes:,} bytes")
    print(f"    - SHA-256: {sha256_hash}")
    print("=" * 70)
    return backup_path


if __name__ == "__main__":
    try:
        backup_database()
        sys.exit(0)
    except Exception as e:
        print(f"[-] Backup error: {e}", file=sys.stderr)
        sys.exit(1)
