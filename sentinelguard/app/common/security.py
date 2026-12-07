import hashlib
import hmac
import secrets

from sentinelguard.app.config import settings


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(f"{settings.secret_key}:{raw_key}".encode()).hexdigest()


def verify_api_key(raw_key: str, key_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(raw_key), key_hash)


def generate_api_key(prefix: str = "") -> str:
    return f"{prefix or settings.agent_api_key_prefix}{secrets.token_urlsafe(32)}"
