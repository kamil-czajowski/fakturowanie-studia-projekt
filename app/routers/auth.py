"""Authentication endpoints: login (rate limited), logout (token revocation), profile."""

from __future__ import annotations

import logging
import math
import time

from fastapi import APIRouter, HTTPException, Request, Response, status

from app import repositories as repo
from app.db import transaction
from app.deps import AuthUser, DbConn, client_ip
from app.logging_config import security_event
from app.schemas import CompanyRef, LoginIn, TokenOut, UserOut
from app.security.passwords import hash_password, needs_rehash, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_INVALID_CREDENTIALS = "Invalid username or password"


@router.post("/login", response_model=TokenOut, summary="Obtain an access token")
def login(body: LoginIn, request: Request, conn: DbConn) -> TokenOut:
    ip = client_ip(request)
    state = request.app.state
    # Two buckets: per account+IP (online guessing) and per IP (password spraying).
    retry_after = [
        wait
        for wait in (
            state.login_limiter.hit(f"{ip}|{body.username.casefold()}"),
            state.login_ip_limiter.hit(ip),
        )
        if wait is not None
    ]
    if retry_after:
        security_event("auth.rate_limited", client_ip=ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts, try again later",
            headers={"Retry-After": str(math.ceil(max(retry_after)))},
        )

    user = repo.get_user_by_username(conn, body.username)
    password_ok = verify_password(
        user["password_hash"] if user is not None else None, body.password.get_secret_value()
    )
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
        with transaction(conn):
            repo.update_password_hash(conn, user["id"], hash_password(body.password.get_secret_value()))

    issued = state.tokens.issue(user["id"])
    security_event("auth.login_succeeded", level=logging.INFO, client_ip=ip, user_id=user["id"])
    return TokenOut(access_token=issued.token, expires_in=issued.expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke the current token")
def logout(user: AuthUser, conn: DbConn) -> Response:
    with transaction(conn):
        repo.revoke_token(conn, user.token_jti, user.token_expires_at)
        repo.purge_expired_tokens(conn, int(time.time()))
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
