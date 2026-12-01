"""
OMNI-GUARD Initial Administrator Provisioning Script
Usage:
    python seed_admin.py [--email <email>] [--password <password>] [--name <name>]
Or set environment variables:
    ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME
"""
import os
import sys
import argparse
from dotenv import load_dotenv

# Ensure backend directory is in sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

load_dotenv(os.path.join(CURRENT_DIR, ".env"), override=True)

from database import engine, SessionLocal, Base
from models import User, UserSetting, AuditLog
from security import hash_password


def seed_admin(email: str = None, password: str = None, name: str = None):
    if os.getenv("ENABLE_DEV_AUTO_CREATE", "false").lower() in ("true", "1", "yes") and engine.dialect.name == "sqlite":
        Base.metadata.create_all(bind=engine)

    admin_email = (email or os.getenv("ADMIN_EMAIL") or "admin@omni-guard.local").strip().lower()
    admin_password = password or os.getenv("OMNI_ADMIN_INITIAL_PASSWORD") or os.getenv("ADMIN_PASSWORD")
    admin_name = name or os.getenv("ADMIN_NAME") or "admin"

    if not admin_password or len(admin_password) < 8:
        print("[ERROR] Set OMNI_ADMIN_INITIAL_PASSWORD / ADMIN_PASSWORD (min 8 chars) or pass --password.")
        sys.exit(1)

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == admin_email).first()
        if user:
            print(f"[*] Found existing account for '{admin_email}'. Promoting to Super Admin...")
            user.name = admin_name
            user.role = "admin"
            user.role_title = "Super Admin"
            user.account_status = "active"
            user.password_hash = hash_password(admin_password)
            user.auth_provider = "local"
        else:
            print(f"[+] Creating initial Super Admin '{admin_name}' ({admin_email})...")
            user = User(
                name=admin_name,
                email=admin_email,
                password_hash=hash_password(admin_password),
                role="admin",
                role_title="Super Admin",
                account_status="active",
                is_verified=1,
                auth_provider="local",
                organization="OMNI Defense Cyber Command",
                location="Ahmedabad, India",
                bio="Chief Information Security Officer & Root Governance Administrator."
            )
            db.add(user)
            db.flush()

        # Ensure user settings exist
        setting = db.query(UserSetting).filter(UserSetting.user_id == user.id).first()
        if not setting:
            setting = UserSetting(
                user_id=user.id,
                theme="cyberpunk",
                ai_depth="technical",
                ai_model="llama-3.3-70b-versatile",
                auto_quarantine=1,
                quarantine_threshold=75,
                in_app_alerts=1,
                email_alerts=1,
                audit_retention_days=90,
                strict_tls=1,
                enforce_mfa=0
            )
            db.add(setting)

        # Record audit log
        audit = AuditLog(
            actor_user_id=user.id,
            actor_email=user.email,
            action="ADMIN_INITIALIZED",
            target_type="user",
            target_id=str(user.id),
            severity="SECURITY",
            details=f"Super Admin account '{admin_email}' successfully initialized/verified.",
            ip_address="127.0.0.1"
        )
        db.add(audit)

        db.commit()
        print(f"[SUCCESS] Super Admin account ready:")
        print(f"    Name:   {user.name}")
        print(f"    Email:  {user.email}")
        print(f"    Role:   {user.role} ({user.role_title})")
        print(f"    Status: {user.account_status}")
    except Exception as e:
        db.rollback()
        print(f"[ERROR] Failed to seed administrator: {e}")
        sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed initial OMNI-GUARD administrator")
    parser.add_argument("--email", help="Administrator email address")
    parser.add_argument("--password", help="Administrator password")
    parser.add_argument("--name", help="Administrator full name")
    args = parser.parse_args()

    seed_admin(email=args.email, password=args.password, name=args.name)
