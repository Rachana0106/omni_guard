import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List

import jwt
from pwdlib import PasswordHash

password_hash = PasswordHash.recommended()

_INSECURE_DEFAULT_SECRETS = {
    "",
    "omni-guard-super-secure-session-key-32b",
    "omni-guard-super-secure-production-ready-key-32b",
    "omni-guard-jwt-token-signing-secret-key-32b",
}

_ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower()
_RAW_JWT_SECRET = (
    os.getenv("JWT_SECRET")
    or os.getenv("JWT_SECRET_KEY")
    or os.getenv("SECRET_KEY")
    or ""
).strip()

if _ENVIRONMENT == "production":
    if _RAW_JWT_SECRET in _INSECURE_DEFAULT_SECRETS or len(_RAW_JWT_SECRET) < 32:
        raise RuntimeError(
            "[OMNI-GUARD SECURITY FATAL] A strong, non-default JWT_SECRET or SECRET_KEY "
            "(minimum 32 characters) must be configured when ENVIRONMENT=production."
        )
    JWT_SECRET_KEY = _RAW_JWT_SECRET
else:
    JWT_SECRET_KEY = _RAW_JWT_SECRET or "omni-guard-super-secure-session-key-32b"
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))  # 24 hours

COMMON_PASSWORDS = {
    "password",
    "password123",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "qwerty123",
    "admin",
    "admin123",
    "welcome",
    "welcome123",
    "abc123",
}


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return password_hash.verify(plain_password, hashed_password)
    except Exception:
        return False


def validate_password(password: str, name: str, email: str) -> List[str]:
    errors = []

    if len(password) < 8:
        errors.append("Password must be at least 8 characters.")

    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain an uppercase letter.")

    if not re.search(r"[a-z]", password):
        errors.append("Password must contain a lowercase letter.")

    if not re.search(r"\d", password):
        errors.append("Password must contain a number.")

    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must contain a special character.")

    if re.search(r"\s", password):
        errors.append("Password cannot contain spaces.")

    if password.lower() in COMMON_PASSWORDS:
        errors.append("Password is too common.")

    if re.search(r"123456|234567|345678|abcdef|qwerty|asdfgh", password, re.IGNORECASE):
        errors.append("Password contains a predictable pattern.")

    if re.search(r"(.)\1{4,}", password):
        errors.append("Password contains too many repeated characters.")

    password_lower = password.lower()

    name_parts = [part for part in name.lower().split() if len(part) >= 3]
    email_name = email.split("@")[0].lower() if "@" in email else ""

    if any(part in password_lower for part in name_parts):
        errors.append("Password cannot contain your name.")

    if len(email_name) >= 3 and email_name in password_lower:
        errors.append("Password cannot contain your email.")

    return errors


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
    })
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload
    except (jwt.PyJWTError, Exception):
        return None