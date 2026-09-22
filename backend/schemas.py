from typing import Optional
from pydantic import BaseModel, EmailStr


class UserSignup(BaseModel):
    name: str
    email: EmailStr
    password: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class ProfileUpdateRequest(BaseModel):
    email: str
    name: Optional[str] = None
    phone: Optional[str] = None
    role_title: Optional[str] = None
    organization: Optional[str] = None
    location: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    two_factor_enabled: Optional[bool] = None


class PasswordChangeRequest(BaseModel):
    email: str
    current_password: Optional[str] = ""
    new_password: str


class ControlActionRequest(BaseModel):
    action: str  # "enable" or "disable"
    password: str  # Reauthentication credential
    actor_email: Optional[str] = None
    reason: Optional[str] = None


class AdminControlPolicyRequest(BaseModel):
    protection_user_toggle_allowed: Optional[bool] = None
    proxy_user_toggle_allowed: Optional[bool] = None
    protection_enforced_state: Optional[str] = None  # "permissive", "enforced_on", "enforced_off"
    proxy_port: Optional[int] = None
    ssrf_protection_enabled: Optional[bool] = None
    actor_email: Optional[str] = None