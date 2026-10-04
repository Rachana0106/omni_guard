import os
import sys
import importlib.util

# -----------------------------------------------------------------------------
# Locate and load authoritative database configuration from database/config
# -----------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(PROJECT_ROOT, "database", "config", "database_config.py")

if not os.path.exists(CONFIG_PATH):
    raise FileNotFoundError(f"[OMNI-GUARD DATABASE ERROR] Authoritative configuration file not found at: {CONFIG_PATH}")

spec = importlib.util.spec_from_file_location("omni_database_config", CONFIG_PATH)
omni_db_config = importlib.util.module_from_spec(spec)
sys.modules["omni_database_config"] = omni_db_config
spec.loader.exec_module(omni_db_config)

DATABASE_URL = omni_db_config.DATABASE_URL
RAW_DATABASE_URL = omni_db_config.RAW_DATABASE_URL
STRICT_POSTGRES_MODE = omni_db_config.STRICT_POSTGRES_MODE
engine = omni_db_config.engine
SessionLocal = omni_db_config.SessionLocal
Base = omni_db_config.Base
get_db = omni_db_config.get_db

__all__ = [
    "DATABASE_URL",
    "RAW_DATABASE_URL",
    "STRICT_POSTGRES_MODE",
    "engine",
    "SessionLocal",
    "Base",
    "get_db",
]