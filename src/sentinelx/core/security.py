"""Authentication, Argon2id password hashing, JWT tokens, and RBAC dependencies."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from pydantic import BaseModel

RoleName = Literal["analyst", "responder", "manager", "admin"]
VALID_ROLES: frozenset[str] = frozenset({"analyst", "responder", "manager", "admin"})

_password_hasher = PasswordHasher()


class TokenPayload(BaseModel):
    """Decoded JWT claims for authenticated platform principals."""

    sub: str
    role: RoleName
    exp: int
    iat: int


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False


def create_access_token(
    *,
    subject: str,
    role: RoleName,
    secret_key: str,
    algorithm: str = "HS256",
    expire_minutes: int = 60,
) -> str:
    """Issue a signed JWT access token."""
    now = datetime.now(UTC)
    exp = now + timedelta(minutes=expire_minutes)
    payload = {
        "sub": subject,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def decode_access_token(
    token: str,
    *,
    secret_key: str,
    algorithm: str = "HS256",
) -> TokenPayload:
    """Decode and validate a JWT access token."""
    decoded = jwt.decode(token, secret_key, algorithms=[algorithm])
    return TokenPayload.model_validate(decoded)
