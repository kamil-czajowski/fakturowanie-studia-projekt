"""JWT access tokens with strict validation.

Fixes the Phase 1 issues (hard-coded weak key, no expiry, authorization data trusted from
the token):

* the signing key comes from a secret (>= 32 random bytes, enforced in ``config``);
* the algorithm is pinned - ``alg=none`` or algorithm-confusion tokens are rejected;
* ``exp``, ``nbf``, ``iat``, ``iss``, ``aud``, ``sub`` and ``jti`` are mandatory;
* tokens are short-lived (15 min) and can be revoked (``jti`` deny-list on logout);
* the token carries only the user id - company assignments are always read from the
  database, so a forged or stale claim can never widen access.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt

ALGORITHM = "HS256"
MAX_TOKEN_LENGTH = 4096
LEEWAY_SECONDS = 5  # tolerated clock skew for exp/nbf/iat
_REQUIRED_CLAIMS = ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]


def revocation_purge_cutoff(now: int) -> int:
    """Revoked ``jti`` entries may be deleted only once the token can no longer pass
    validation - i.e. after ``exp`` *plus* the leeway (and a safety margin). Purging at
    ``exp`` would briefly re-enable a logged-out token."""
    return now - LEEWAY_SECONDS - 60


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    jti: str
    expires_at: int


@dataclass(frozen=True)
class IssuedToken:
    token: str
    expires_in: int


class TokenService:
    def __init__(self, *, secret: str, issuer: str, audience: str, ttl: timedelta) -> None:
        self._secret = secret
        self._issuer = issuer
        self._audience = audience
        self._ttl = ttl

    def issue(self, user_id: str) -> IssuedToken:
        now = datetime.now(UTC)
        payload = {
            "sub": user_id,
            "iat": now,
            "nbf": now,
            "exp": now + self._ttl,
            "iss": self._issuer,
            "aud": self._audience,
            "jti": uuid.uuid4().hex,
            "typ": "access",
        }
        token = jwt.encode(payload, self._secret, algorithm=ALGORITHM)
        return IssuedToken(token=token, expires_in=int(self._ttl.total_seconds()))

    def verify(self, token: str) -> TokenClaims:
        """Return the validated claims or raise ``jwt.InvalidTokenError``."""
        if len(token) > MAX_TOKEN_LENGTH:
            raise jwt.InvalidTokenError("token too long")
        payload = jwt.decode(
            token,
            self._secret,
            algorithms=[ALGORITHM],
            audience=self._audience,
            issuer=self._issuer,
            options={"require": _REQUIRED_CLAIMS},
            leeway=LEEWAY_SECONDS,
        )
        if payload.get("typ") != "access":
            raise jwt.InvalidTokenError("unexpected token type")
        return TokenClaims(
            subject=str(payload["sub"]),
            jti=str(payload["jti"]),
            expires_at=int(payload["exp"]),
        )
