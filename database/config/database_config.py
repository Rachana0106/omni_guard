import os
import re
import sys
from typing import Generator
from urllib.parse import urlparse, quote, unquote
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# -----------------------------------------------------------------------------
# Locate and load environment configuration
# -----------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")

# Try loading from backend/.env first, then root .env
backend_env = os.path.join(BACKEND_DIR, ".env")
root_env = os.path.join(PROJECT_ROOT, ".env")

if os.path.exists(backend_env):
    load_dotenv(backend_env, override=False)
if os.path.exists(root_env):
    load_dotenv(root_env, override=False)

# -----------------------------------------------------------------------------
# Database URL and Engine Settings
# -----------------------------------------------------------------------------
RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
STRICT_POSTGRES_MODE = os.getenv("STRICT_POSTGRES_MODE", "false").lower() in ("true", "1", "yes")

# Check driver availability
def _get_postgres_driver_prefix() -> str:
    try:
        import psycopg  # psycopg 3
        return "postgresql+psycopg://"
    except ImportError:
        try:
            import psycopg2  # psycopg2
            return "postgresql+psycopg2://"
        except ImportError:
            return "postgresql://"

def _normalize_postgres_url(raw_url: str, driver_prefix: str) -> str:
    """Normalize PostgreSQL scheme and percent-encode special characters (such as '@') in the password."""
    url = raw_url
    if url.startswith("postgres://"):
        url = url.replace("postgres://", driver_prefix, 1)
    elif url.startswith("postgresql://") and not (
        url.startswith("postgresql+psycopg://") or url.startswith("postgresql+psycopg2://")
    ):
        url = url.replace("postgresql://", driver_prefix, 1)

    if "://" not in url:
        return url

    scheme, rest = url.split("://", 1)
    # Match userinfo up to the last '@' before host[:port][/db][?query]
    # so '/', '?', '#', ':', '@', '%' inside the password are never misparsed as host or path.
    m = re.match(
        r"^(?P<userinfo>.+)@(?P<host>(?:\[[^\]]+\]|[^/@\?#]+))(?P<port>:\d+)?(?P<suffix>(?:[/?].*)?)$",
        rest,
    )
    if not m:
        return url

    userinfo = m.group("userinfo")
    host = m.group("host")
    port = m.group("port") or ""
    suffix = m.group("suffix") or ""

    if ":" in userinfo:
        username, password = userinfo.split(":", 1)
        # Idempotently encode reserved characters in password (e.g. '@', '#', ':', '/', '?')
        safe_password = quote(unquote(password), safe="")
        userinfo = f"{username}:{safe_password}"

    return f"{scheme}://{userinfo}@{host}{port}{suffix}"


# Normalize legacy or shorthand URLs
if not RAW_DATABASE_URL:
    if STRICT_POSTGRES_MODE:
        raise RuntimeError(
            "\n[OMNI-GUARD DATABASE FATAL] DATABASE_URL is not set and STRICT_POSTGRES_MODE is enabled.\n"
            "PostgreSQL is the single authoritative database for OMNI-GUARD.\n"
            "Please configure DATABASE_URL=postgresql+psycopg://<user>:<password>@<host>:<port>/<dbname> in .env."
        )
    # Fallback only if strict mode is disabled
    DATABASE_URL = f"sqlite:///{os.path.join(BACKEND_DIR, 'omni_guard.db')}"
else:
    driver_prefix = _get_postgres_driver_prefix()
    if RAW_DATABASE_URL.startswith(("postgres://", "postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://")):
        DATABASE_URL = _normalize_postgres_url(RAW_DATABASE_URL, driver_prefix)
    elif RAW_DATABASE_URL.startswith("sqlite:///.") or RAW_DATABASE_URL == "sqlite:///omni_guard.db":
        # Anchor relative SQLite path to backend/omni_guard.db to avoid CWD discrepancies
        DATABASE_URL = f"sqlite:///{os.path.join(BACKEND_DIR, 'omni_guard.db')}"
    else:
        DATABASE_URL = RAW_DATABASE_URL

# Fail-safe check
if STRICT_POSTGRES_MODE and not DATABASE_URL.startswith("postgresql"):
    raise RuntimeError(
        f"\n[OMNI-GUARD DATABASE FATAL] Invalid database dialect '{DATABASE_URL.split(':')[0]}'.\n"
        "STRICT_POSTGRES_MODE is enabled. SQLite or non-PostgreSQL databases are prohibited in production."
    )

# -----------------------------------------------------------------------------
# Engine Creation with Production-Ready Pool Settings
# -----------------------------------------------------------------------------
def _mask_db_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        if parsed.password:
            netloc = parsed.netloc.replace(f":{parsed.password}@", ":***@")
            return parsed._replace(netloc=netloc).geturl()
    except Exception:
        pass
    return url.split("@")[-1] if "@" in url else url


engine_kwargs = {}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    pool_size = int(os.getenv("DB_POOL_SIZE", "5"))
    max_overflow = int(os.getenv("DB_MAX_OVERFLOW", "10"))
    pool_timeout = int(os.getenv("DB_POOL_TIMEOUT", "30"))
    pool_recycle = int(os.getenv("DB_POOL_RECYCLE", "1800"))
    pool_pre_ping = os.getenv("DB_POOL_PRE_PING", "true").lower() in ("true", "1", "yes")

    engine_kwargs["pool_size"] = pool_size
    engine_kwargs["max_overflow"] = max_overflow
    engine_kwargs["pool_timeout"] = pool_timeout
    engine_kwargs["pool_recycle"] = pool_recycle
    engine_kwargs["pool_pre_ping"] = pool_pre_ping

    # Supabase PgBouncer Transaction Pooler (port 6543) requires disabling prepared statements on psycopg3
    if DATABASE_URL.startswith("postgresql+psycopg://") and ":6543" in DATABASE_URL:
        engine_kwargs["connect_args"] = {"prepare_threshold": None}

try:
    engine = create_engine(DATABASE_URL, **engine_kwargs)
except Exception as exc:
    safe_url = _mask_db_url(DATABASE_URL)
    if STRICT_POSTGRES_MODE:
        raise RuntimeError(
            f"\n[OMNI-GUARD DATABASE FATAL] Failed to initialize PostgreSQL engine for '{safe_url}'."
        ) from exc
    # Fallback to local SQLite if engine creation failed and not strict
    sys.stderr.write(f"[OMNI-GUARD WARNING] Could not connect to '{safe_url}'. Falling back to local SQLite.\n")
    DATABASE_URL = f"sqlite:///{os.path.join(BACKEND_DIR, 'omni_guard.db')}"
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency for thread-safe database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
