import os
import sys
import importlib.util

# -----------------------------------------------------------------------------
# Locate and load authoritative database configuration from database/config
# -----------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)

CANDIDATE_PATHS = [
    os.path.join(PROJECT_ROOT, "database", "config", "database_config.py"),
    os.path.join(BASE_DIR, "database", "config", "database_config.py"),
    os.path.join(os.getcwd(), "database", "config", "database_config.py"),
    os.path.join(os.getcwd(), "..", "database", "config", "database_config.py"),
]

CONFIG_PATH = None
for path in CANDIDATE_PATHS:
    if os.path.exists(path):
        CONFIG_PATH = os.path.abspath(path)
        break

if not CONFIG_PATH:
    raise FileNotFoundError(
        f"[OMNI-GUARD DATABASE ERROR] Authoritative configuration file not found.\n"
        f"Searched candidate locations:\n" + "\n".join(f"  - {p}" for p in CANDIDATE_PATHS)
    )

spec = importlib.util.spec_from_file_location("omni_database_config", CONFIG_PATH)
if spec is None or spec.loader is None:
    raise ImportError(f"[OMNI-GUARD DATABASE ERROR] Unable to load module spec from: {CONFIG_PATH}")

omni_db_config = importlib.util.module_from_spec(spec)
sys.modules["omni_database_config"] = omni_db_config
spec.loader.exec_module(omni_db_config)

DATABASE_URL = omni_db_config.DATABASE_URL
RAW_DATABASE_URL = omni_db_config.RAW_DATABASE_URL
STRICT_POSTGRES_MODE = omni_db_config.STRICT_POSTGRES_MODE
ENVIRONMENT = getattr(omni_db_config, "ENVIRONMENT", "development")
engine = omni_db_config.engine
SessionLocal = omni_db_config.SessionLocal
Base = omni_db_config.Base
get_db = omni_db_config.get_db
get_database_info = getattr(omni_db_config, "get_database_info", lambda: {})
verify_connection = getattr(omni_db_config, "verify_connection", lambda: {"healthy": True})

__all__ = [
    "DATABASE_URL",
    "RAW_DATABASE_URL",
    "STRICT_POSTGRES_MODE",
    "ENVIRONMENT",
    "engine",
    "SessionLocal",
    "Base",
    "get_db",
    "get_database_info",
    "verify_connection",
]