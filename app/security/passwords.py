"""Password hashing with Argon2id (OWASP Password Storage Cheat Sheet / RFC 9106).

Replaces the unsalted MD5 used by the Phase 1 MVP: Argon2id is salted, memory-hard and
tunable, so offline cracking of a stolen database is orders of magnitude more expensive.

Memory hardness cuts both ways - every verification allocates the full memory cost, also
for unknown users (dummy hash). Two limits keep a burst of logins from exhausting the
container's memory (DoS): the OWASP parameter set with 19 MiB per hash, and at most
``MAX_PARALLEL_HASHES`` hashes computed at the same time.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP recommended Argon2id configuration: m=19 MiB, t=2, p=1.
_hasher = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1)

MAX_PARALLEL_HASHES = 4  # bounded peak memory: 4 x 19 MiB
_SLOT_TIMEOUT_SECONDS = 10.0
_slots = threading.BoundedSemaphore(MAX_PARALLEL_HASHES)

# Verifying against a dummy hash when the user does not exist keeps the response time
# identical for existing and non-existing accounts (no user enumeration via timing).
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))


class PasswordHasherBusyError(RuntimeError):
    """Too many password hashing operations in progress - the caller should retry later."""


@contextmanager
def _hashing_slot() -> Iterator[None]:
    if not _slots.acquire(timeout=_SLOT_TIMEOUT_SECONDS):
        raise PasswordHasherBusyError("too many concurrent password hashing operations")
    try:
        yield
    finally:
        _slots.release()


def hash_password(password: str) -> str:
    with _hashing_slot():
        return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    with _hashing_slot():
        try:
            matches = _hasher.verify(password_hash or _DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    return matches and password_hash is not None


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
