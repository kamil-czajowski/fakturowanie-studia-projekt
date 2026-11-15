"""Authentication endpoints: login (rate limited), logout (token revocation), profile."""

from __future__ import annotations

import logging
import math
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app import repositories as repo
from app.db import transaction
from app.deps import AuthUser, DbConn, client_ip
from app.logging_config import security_event
from app.schemas import CompanyRef, LoginIn, TokenOut, UserOut
from app.security.passwords import PasswordHasherBusyError, hash_password, needs_rehash, verify_password
from app.security.tokens import revocation_purge_cutoff

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_INVALID_CREDENTIALS = "Invalid username or password"


def _too_many_attempts(wait: float) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many login attempts, try again later",
        headers={"Retry-After": str(math.ceil(wait))},
    )


def login_ip_guard(request: Request) -> str:
    """Per-IP budget (password spraying). Implemented as a dependency because FastAPI resolves
    dependencies *before* validating the request body - malformed or oversized login requests
    are counted too, instead of bypassing the limiter through a validation error."""
    ip = client_ip(request)
    wait = request.app.state.login_ip_limiter.hit(ip)
    if wait is not None:
        security_event("auth.rate_limited", client_ip=ip, scope="ip")
        raise _too_many_attempts(wait)
    return ip


LoginIp = Annotated[str, Depends(login_ip_guard)]


@router.post("/login", response_model=TokenOut, summary="Obtain an access token")
def login(body: LoginIn, ip: LoginIp, request: Request, conn: DbConn) -> TokenOut:
    state = request.app.state
    # Per account+IP budget (online guessing of one account).
    wait = state.login_limiter.hit(f"{ip}|{body.username.casefold()}")
    if wait is not None:
        security_event("auth.rate_limited", client_ip=ip, scope="account")
        raise _too_many_attempts(wait)

    user = repo.get_user_by_username(conn, body.username)
    try:
        password_ok = verify_password(
            user["password_hash"] if user is not None else None, body.password.get_secret_value()
        )
    except PasswordHasherBusyError:
        security_event("auth.hasher_busy", client_ip=ip)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service busy, try again shortly",
            headers={"Retry-After": "2"},
        ) from None

    if user is None or not password_ok or not user["is_active"]:
        security_event(
            "auth.login_failed",
            client_ip=ip,
            user_id=user["id"] if user is not None else None,
            known_user=user is not None,
        )
        # Same message and status for unknown user / wrong password (no account enumeration).
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_INVALID_CREDENTIALS)

    if needs_rehash(user["password_hash"]):
        try:
            new_hash = hash_password(body.password.get_secret_value())
        except PasswordHasherBusyError:
            pass  # upgrade the hash parameters on a later login
        else:
            with transaction(conn):
                repo.update_password_hash(conn, user["id"], new_hash)

    issued = state.tokens.issue(user["id"])
    security_event("auth.login_succeeded", level=logging.INFO, client_ip=ip, user_id=user["id"])
    return TokenOut(access_token=issued.token, expires_in=issued.expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke the current token")
def logout(user: AuthUser, conn: DbConn) -> Response:
    with transaction(conn):
        repo.revoke_token(conn, user.token_jti, user.token_expires_at)
        repo.purge_expired_tokens(conn, revocation_purge_cutoff(int(time.time())))
    security_event("auth.logout", level=logging.INFO, user_id=user.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserOut, summary="Current user and assigned companies")
def me(user: AuthUser, conn: DbConn) -> UserOut:
    companies = repo.list_companies_for_user(conn, user.id)
    return UserOut(
        id=user.id,
        username=user.username,
        full_name=user.full_name,
        companies=[CompanyRef(id=row["id"], name=row["name"]) for row in companies],
    )
