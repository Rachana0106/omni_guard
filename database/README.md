# OMNI-GUARD Database Architecture & Administration Manual

This directory serves as the **single authoritative source of truth** for all database configuration, schema definitions, migrations, relational integrity utilities, backups, and security controls for the OMNI-GUARD platform.

---

## 1. Directory Structure

```
database/
├── config/
│   ├── database_config.py            # Central engine, connection pool, and session factory
│   └── database_settings.example.env  # Environment variable template
│
├── migrations/
│   ├── env.py                        # Authoritative Alembic environment
│   ├── script.py.mako                # Revision template
│   └── versions/                     # Revision history (Head: 2855862d8e32)
│
├── schema/
│   ├── database_schema.md            # Detailed table specifications & column types
│   ├── relationships.md              # Entity-Relationship diagram & cascade policies
│   └── indexes.md                    # B-Tree performance index registry
│
├── scripts/
│   ├── check_database.py             # Connectivity, latency & table health check
│   ├── backup_database.py            # Timestamped logical backup utility (pg_dump / SQLite)
│   ├── restore_database.py           # Safe database restoration utility
│   ├── verify_integrity.py           # Foreign key & orphan record audit tool
│   └── migrate_sqlite_to_postgres.py # Transaction-safe SQLite to PostgreSQL ETL tool
│
├── backups/
│   └── .gitkeep                      # Local backup storage (excluded from git)
│
├── seeds/
│   └── initial_roles.py              # Super Admin & security control policy provisioner
│
├── alembic.ini                       # Central Alembic configuration
├── README.md                         # This manual
└── .gitignore                        # Protection for credentials and backups
```

---

## 2. Prerequisites & PostgreSQL Service Configuration

OMNI-GUARD requires a running PostgreSQL instance (version 14, 15, 16, or 17).

### Option A: Local Windows Installation via Terminal (Recommended for Local Dev)
Run PowerShell as Administrator in the integrated terminal:
```powershell
# 1. Install PostgreSQL 16 via winget
winget install --id PostgreSQL.PostgreSQL.16 --source winget --accept-package-agreements --accept-source-agreements

# 2. Add PostgreSQL binary path to PATH (typically):
$env:Path += ";C:\Program Files\PostgreSQL\16\bin"

# 3. Verify service is running
Get-Service postgresql*

# 4. Create database and least-privilege application user
psql -U postgres -c "CREATE USER omni_user WITH PASSWORD 'OmniGuard_SecurePass_2026!';"
psql -U postgres -c "CREATE DATABASE omni_guard OWNER omni_user;"
psql -U postgres -c "GRANT ALL PRIVILEGES ON DATABASE omni_guard TO omni_user;"
```

### Option B: Cloud PostgreSQL (Neon / Supabase / AWS RDS)
1. Provision a free PostgreSQL instance on [Neon](https://neon.tech) or [Supabase](https://supabase.com).
2. Copy the connection string.
3. Update `backend/.env`:
   ```bash
   DATABASE_URL=postgresql+psycopg://omni_user:OmniGuard_SecurePass_2026!@ep-xyz.aws.neon.tech/omni_guard?sslmode=require
   STRICT_POSTGRES_MODE=true
   ```

---

## 3. Schema Migrations via Alembic

To check current migration status:
```bash
alembic -c database/alembic.ini current
```

To apply all pending migrations:
```bash
alembic -c database/alembic.ini upgrade head
```

To generate a new auto-detected migration after model changes:
```bash
alembic -c database/alembic.ini revision --autogenerate -m "describe_changes"
```

---

## 4. Maintenance & Operations Utilities

All scripts can be executed using the backend virtual environment:

### Health Check
```bash
python database/scripts/check_database.py
```
Outputs connection latency, registered tables, total record counts, and migration head.

### Data Integrity & Foreign Key Audit
```bash
python database/scripts/verify_integrity.py
```
Verifies email uniqueness, scans for orphaned child records, audits Argon2id passphrases, and checks user settings coverage.

### Logical Backup
```bash
python database/scripts/backup_database.py
```
Generates a timestamped, verified backup inside `database/backups/`.

### Restore Backup
```bash
python database/scripts/restore_database.py database/backups/<backup_filename>
```

### Safe Migration from SQLite to PostgreSQL
```bash
python database/scripts/migrate_sqlite_to_postgres.py --source backend/omni_guard.db --target postgresql+psycopg://omni_user:password@localhost:5432/omni_guard
```
Performs topological table migration, populates missing defaults, and synchronizes PostgreSQL sequences.

---

## 5. Per-User Data Isolation Principles

1. **Authentication As Identity Source**: Never trust client-supplied `user_id` parameters. Always obtain identity from `current_user = Depends(get_current_user)`.
2. **Query Scoping**: Every query fetching personal scans, files, reports, notifications, or settings must explicitly include `.filter(Model.user_id == current_user.id)`.
3. **Empty Dashboard on Signup**: New users are initialized with zero scans or reports. Their dashboard reflects only their personal activity.
4. **Cross-Device Persistence**: Data is fetched directly from PostgreSQL through authenticated REST APIs, ensuring synchronized visibility across all operator devices.
