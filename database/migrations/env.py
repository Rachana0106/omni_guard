import os
import sys
from logging.config import fileConfig

from sqlalchemy import engine_from_config
from sqlalchemy import pool

from alembic import context

import importlib.util

# Ensure project root is available and backend/ is strictly first on sys.path
# so `from database import ...` resolves to backend/database.py, not the database/ package.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")

if PROJECT_ROOT not in sys.path:
    sys.path.append(PROJECT_ROOT)
if BACKEND_DIR in sys.path:
    sys.path.remove(BACKEND_DIR)
sys.path.insert(0, BACKEND_DIR)

from database import Base, DATABASE_URL, STRICT_POSTGRES_MODE
import models  # Register all SQLAlchemy models on the same Base

_RAW_MIGRATION_URL = os.getenv("MIGRATION_DATABASE_URL", "").strip()
if _RAW_MIGRATION_URL:
    if _RAW_MIGRATION_URL.startswith("postgres://"):
        _RAW_MIGRATION_URL = _RAW_MIGRATION_URL.replace("postgres://", "postgresql+psycopg://", 1)
    elif _RAW_MIGRATION_URL.startswith("postgresql://") and not (
        _RAW_MIGRATION_URL.startswith("postgresql+psycopg://")
        or _RAW_MIGRATION_URL.startswith("postgresql+psycopg2://")
    ):
        _RAW_MIGRATION_URL = _RAW_MIGRATION_URL.replace("postgresql://", "postgresql+psycopg://", 1)
    MIGRATION_URL = _RAW_MIGRATION_URL
else:
    MIGRATION_URL = DATABASE_URL

if STRICT_POSTGRES_MODE and not MIGRATION_URL.startswith("postgresql"):
    raise RuntimeError(
        f"[OMNI-GUARD MIGRATION FATAL] Invalid migration database dialect '{MIGRATION_URL.split(':')[0]}'. "
        "STRICT_POSTGRES_MODE is enabled; SQLite fallback is prohibited."
    )

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# Override sqlalchemy.url with our authoritative dynamic URL (escape % for ConfigParser)
config.set_main_option("sqlalchemy.url", MIGRATION_URL.replace("%", "%%"))


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = MIGRATION_URL
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True if (url and url.startswith("sqlite")) else False,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configuration = config.get_section(config.config_ini_section) or {}
    configuration["sqlalchemy.url"] = MIGRATION_URL

    connect_args = {}
    if MIGRATION_URL.startswith("postgresql+psycopg://") and ":6543" in MIGRATION_URL:
        connect_args["prepare_threshold"] = None

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    is_sqlite = MIGRATION_URL.startswith("sqlite")

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=is_sqlite,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
