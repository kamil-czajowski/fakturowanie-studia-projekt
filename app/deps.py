"""FastAPI dependencies: database session, authentication and request helpers."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app import repositories as repo
from app.config import Settings
from app.db import connect
from app.logging_config import security_event

_bearer = HTTPBearer(auto_error=False, description="Access token from POST /api/v1/auth/login")


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    conn = connect(request.app.state.settings.database_path)
    try:
        yield conn
    finally:
        conn.close()


def client_ip(request: Request) -> str:
    # Behind the load balancer uvicorn rewrites the client address from X-Forwarded-For,
    # but only for proxies listed in INVOICE_FORWARDED_ALLOW_IPS (no header spoofing).
    return request.client.host if request.client else "unknown"


@dataclass(frozen=True)
class CurrentUser:
    id: str
    username: str
    full_name: str
    token_jti: str
    token_expires_at: int


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> CurrentUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    try:
        claims = request.app.state.tokens.verify(credentials.credentials)
    except jwt.InvalidTokenError as exc:
        security_event("auth.token_rejected", reason=type(exc).__name__, client_ip=client_ip(request))
        raise _unauthorized() from None
    if repo.is_token_revoked(conn, claims.jti):
        security_event("auth.token_revoked_used", user_id=claims.subject, client_ip=client_ip(request))
        raise _unauthorized()
    user = repo.get_user_by_id(conn, claims.subject)
    if user is None or not user["is_active"]:
        raise _unauthorized()
    return CurrentUser(
        id=user["id"],
        username=user["username"],
        full_name=user["full_name"],
        token_jti=claims.jti,
        token_expires_at=claims.expires_at,
    )


DbConn = Annotated[sqlite3.Connection, Depends(get_db)]
AuthUser = Annotated[CurrentUser, Depends(get_current_user)]
