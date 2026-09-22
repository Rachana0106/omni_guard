import re

from pwdlib import PasswordHash


password_hash = PasswordHash.recommended()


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


def hash_password(password: str):
    return password_hash.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str
):
    return password_hash.verify(
        plain_password,
        hashed_password
    )


def validate_password(
    password: str,
    name: str,
    email: str
):
    errors = []

    if len(password) < 8:
        errors.append(
            "Password must be at least 8 characters."
        )

    if not re.search(r"[A-Z]", password):
        errors.append(
            "Password must contain an uppercase letter."
        )

    if not re.search(r"[a-z]", password):
        errors.append(
            "Password must contain a lowercase letter."
        )

    if not re.search(r"\d", password):
        errors.append(
            "Password must contain a number."
        )

    if not re.search(
        r"[^A-Za-z0-9]",
        password
    ):
        errors.append(
            "Password must contain a special character."
        )

    if re.search(r"\s", password):
        errors.append(
            "Password cannot contain spaces."
        )

    if password.lower() in COMMON_PASSWORDS:
        errors.append(
            "Password is too common."
        )

    if re.search(
        r"123456|234567|345678|abcdef|qwerty|asdfgh",
        password,
        re.IGNORECASE
    ):
        errors.append(
            "Password contains a predictable pattern."
        )

    if re.search(r"(.)\1{4,}", password):
        errors.append(
            "Password contains too many repeated characters."
        )

    password_lower = password.lower()

    name_parts = [
        part
        for part in name.lower().split()
        if len(part) >= 3
    ]

    email_name = email.split("@")[0].lower()

    if any(
        part in password_lower
        for part in name_parts
    ):
        errors.append(
            "Password cannot contain your name."
        )

    if (
        len(email_name) >= 3
        and email_name in password_lower
    ):
        errors.append(
            "Password cannot contain your email."
        )

    return errors