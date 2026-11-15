"""Password hashing with Argon2id (OWASP Password Storage Cheat Sheet / RFC 9106).

Replaces the unsalted MD5 used by the Phase 1 MVP: Argon2id is salted, memory-hard and
tunable, so offline cracking of a stolen database is orders of magnitude more expensive.
"""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# RFC 9106 "low memory" profile: Argon2id, t=3, m=64 MiB, p=4 (argon2-cffi defaults).
_hasher = PasswordHasher()

# Verifying against a dummy hash when the user does not exist keeps the response time
# identical for existing and non-existing accounts (no user enumeration via timing).
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        matches = _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    return matches and password_hash is not None


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
