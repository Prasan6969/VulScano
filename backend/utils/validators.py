import re
from typing import Any


USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,30}$")
PASSWORD_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{8,128}$"
)


def clean_text(value: Any, max_len: int = 255) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text[:max_len]


def validate_email(email: str) -> bool:
    if not email or len(email) > 190:
        return False
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))


def validate_username(username: str) -> bool:
    return bool(USERNAME_RE.match(username))


def validate_password_strength(password: str) -> bool:
    return bool(PASSWORD_RE.match(password or ""))


def role_from_signup(role_input: str) -> str:
    role_map = {
        "non-technical user": "client_user",
        "technical user": "technical_user",
        "client_user": "client_user",
        "technical_user": "technical_user",
    }
    normalized = (role_input or "").strip().lower()
    return role_map.get(normalized, "")
