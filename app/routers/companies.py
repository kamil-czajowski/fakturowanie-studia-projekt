"""Company endpoints - visible only to accountants assigned to the company."""

from __future__ import annotations

import math
import sqlite3
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, File, HTTPException, Request, Response, UploadFile, status

from app import repositories as repo
from app.db import transaction
from app.deps import AuthUser, DbConn, client_ip
from app.logging_config import audit_event, security_event
from app.schemas import CompanyOut
from app.services.images import InvalidImageError, sanitize_logo

router = APIRouter(prefix="/api/v1/companies", tags=["companies"])

NOT_FOUND = "Company not found"


def _company_or_404(conn: sqlite3.Connection, request: Request, company_id: str, user_id: str) -> sqlite3.Row:
    company = repo.get_company_for_user(conn, company_id, user_id)
    if company is None:
        if repo.company_exists(conn, company_id):
            security_event(
                "authz.denied",
                resource="company",
                resource_id=company_id,
                user_id=user_id,
                client_ip=client_ip(request),
            )
        # 404 for both "not yours" and "does not exist": no cross-tenant existence oracle.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return company


def _to_out(row: sqlite3.Row) -> CompanyOut:
    return CompanyOut(
        id=row["id"],
        name=row["name"],
        nip=row["nip"],
        address=row["address"],
        bank_account=row["bank_account"],
        has_logo=bool(row["has_logo"]),
    )


@router.get("", response_model=list[CompanyOut], summary="Companies assigned to me")
def list_companies(user: AuthUser, conn: DbConn) -> list[CompanyOut]:
    return [_to_out(row) for row in repo.list_companies_for_user(conn, user.id)]


@router.get("/{company_id}", response_model=CompanyOut, summary="Company details")
def get_company(company_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> CompanyOut:
    return _to_out(_company_or_404(conn, request, str(company_id), user.id))


@router.put(
    "/{company_id}/logo",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Upload the company logo (PNG/JPEG, re-encoded server-side)",
)
def upload_logo(
    company_id: UUID,
    file: Annotated[UploadFile, File(description="PNG or JPEG image")],
    user: AuthUser,
    conn: DbConn,
    request: Request,
) -> Response:
    company = _company_or_404(conn, request, str(company_id), user.id)
    wait = request.app.state.write_limiter.hit(f"logo|{user.id}")
    if wait is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests, try again later",
            headers={"Retry-After": str(math.ceil(wait))},
        )

    max_bytes = request.app.state.settings.max_logo_bytes
    data = file.file.read(max_bytes + 1)
    if len(data) > max_bytes:
        security_event("upload.rejected", reason="too_large", user_id=user.id, company_id=company["id"])
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Logo file too large")
    try:
        png = sanitize_logo(data, max_bytes=max_bytes)
    except InvalidImageError as exc:
        security_event("upload.rejected", reason=str(exc), user_id=user.id, company_id=company["id"])
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Logo must be a valid PNG or JPEG image",
        ) from None

    with transaction(conn):
        repo.set_company_logo(conn, company["id"], png)
    audit_event("company.logo_updated", user_id=user.id, company_id=company["id"], size=len(png))
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/{company_id}/logo", status_code=status.HTTP_204_NO_CONTENT, summary="Remove the logo")
def delete_logo(company_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> Response:
    company = _company_or_404(conn, request, str(company_id), user.id)
    with transaction(conn):
        repo.set_company_logo(conn, company["id"], None)
    audit_event("company.logo_removed", user_id=user.id, company_id=company["id"])
    return Response(status_code=status.HTTP_204_NO_CONTENT)
