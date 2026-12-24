import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from cryptography.fernet import Fernet
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError

_password_hash = PasswordHash((Argon2Hasher(),))

# Unambiguous Crockford-like alphabet for human-readable Organization Access IDs
_ACCESS_ID_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

TokenAudience = Literal["tenant", "super_admin"]


def hash_password(plain_password: str) -> str:
    return _password_hash.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    return _password_hash.verify(plain_password, password_hash)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_access_id(prefix: str = "ORG") -> str:
    clean_prefix = "".join(c for c in prefix.upper() if c.isalnum())[:6] or "ORG"
    part1 = "".join(secrets.choice(_ACCESS_ID_ALPHABET) for _ in range(4))
    part2 = "".join(secrets.choice(_ACCESS_ID_ALPHABET) for _ in range(4))
    return f"{clean_prefix}-{part1}-{part2}"


def generate_refresh_token(tenant_id: uuid.UUID) -> tuple[str, str]:
    """Return (raw_refresh_token, sha256_hash).

    Embedding tenant_id as a prefix lets the refresh endpoint activate PostgreSQL RLS
    for that tenant BEFORE querying `refresh_tokens`, avoiding any RLS bypass.
    """
    secret_part = secrets.token_urlsafe(48)
    raw = f"{tenant_id}.{secret_part}"
    return raw, hash_token(raw)


def parse_refresh_token_tenant_id(raw_token: str) -> uuid.UUID:
    try:
        tid_str, secret_part = raw_token.split(".", 1)
        if not secret_part:
            raise ValueError("Missing secret")
        return uuid.UUID(tid_str)
    except ValueError as exc:
        raise AuthenticationError("Invalid refresh token format.") from exc


def create_access_token(
    *,
    subject_id: uuid.UUID,
    audience: TokenAudience,
    tenant_id: uuid.UUID | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    expire = now + timedelta(minutes=settings.jwt_access_token_expire_minutes)

    payload: dict[str, Any] = {
        "sub": str(subject_id),
        "aud": audience,
        "iss": settings.jwt_issuer,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    if tenant_id is not None:
        payload["tid"] = str(tenant_id)
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(
        payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str, *, expected_audience: TokenAudience) -> dict[str, Any]:
    settings = get_settings()
    try:
        return jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            audience=expected_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["sub", "aud", "iss", "exp", "iat", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Access token has expired.", code="TOKEN_EXPIRED") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid access token.", code="INVALID_TOKEN") from exc


def _get_fernet() -> Fernet:
    key = get_settings().encryption_master_key.get_secret_value().encode("utf-8")
    return Fernet(key)


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
