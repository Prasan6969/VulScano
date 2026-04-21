import hashlib
import secrets


def generate_secure_token(length: int = 48) -> str:
    return secrets.token_urlsafe(length)


def sha256_hash(raw_value: str) -> str:
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()
