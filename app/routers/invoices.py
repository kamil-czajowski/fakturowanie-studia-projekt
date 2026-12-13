"""Invoice endpoints - every read and write is scoped to the caller's companies."""

from __future__ import annotations

import logging
import math
import re
import sqlite3
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response, status

from app import repositories as repo
from app.deps import AuthUser, DbConn, client_ip
from app.logging_config import audit_event, security_event
from app.schemas import InvoiceCreate, InvoiceOut, InvoicePage
from app.services.invoices import (
    CompanyAccessDeniedError,
    InvoiceDateConflictError,
    issue_invoice,
    to_detail,
    to_summary,
)
from app.services.storage import IntegrityError

router = APIRouter(prefix="/api/v1/invoices", tags=["invoices"])
logger = logging.getLogger("invoice.api")

NOT_FOUND = "Invoice not found"


def enforce_write_limit(request: Request, key: str) -> None:
    wait = request.app.state.write_limiter.hit(key)
    if wait is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests, try again later",
            headers={"Retry-After": str(math.ceil(wait))},
        )


def invoice_or_404(conn: sqlite3.Connection, request: Request, invoice_id: str, user_id: str) -> sqlite3.Row:
    invoice = repo.get_invoice_for_user(conn, invoice_id, user_id)
    if invoice is None:
        if repo.invoice_exists(conn, invoice_id):
            # Someone asked for an invoice of a company they do not serve: IDOR attempt.
            security_event(
                "authz.denied",
                resource="invoice",
                resource_id=invoice_id,
                user_id=user_id,
                client_ip=client_ip(request),
            )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return invoice


@router.get("", response_model=InvoicePage, summary="List my invoices")
def list_invoices(
    user: AuthUser,
    conn: DbConn,
    request: Request,
    company_id: Annotated[UUID | None, Query(description="Filter by company")] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=100, description="Buyer or number")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> InvoicePage:
    if company_id is not None and repo.get_company_for_user(conn, str(company_id), user.id) is None:
        security_event(
            "authz.denied",
            resource="company",
            resource_id=str(company_id),
            user_id=user.id,
            client_ip=client_ip(request),
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Company not found")
    rows, total = repo.list_invoices_for_user(
        conn,
        user_id=user.id,
        company_id=str(company_id) if company_id else None,
        search=q,
        limit=limit,
        offset=offset,
    )
    return InvoicePage(items=[to_summary(row) for row in rows], total=total, limit=limit, offset=offset)


@router.post("", response_model=InvoiceOut, status_code=status.HTTP_201_CREATED, summary="Issue an invoice")
def create_invoice(
    payload: InvoiceCreate, user: AuthUser, conn: DbConn, request: Request, response: Response
) -> InvoiceOut:
    enforce_write_limit(request, f"invoice|{user.id}")
    if (
        request.app.state.settings.ksef_enabled
        and payload.has_exempt_items
        and payload.vat_exemption_basis is None
    ):
        # Issued invoices are immutable, so this must be caught now, not when sending to KSeF.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="vat_exemption_basis is required for 'zw' items (KSeF rejects invoices without it)",
        )
    try:
        invoice_id = issue_invoice(
            conn,
            user_id=user.id,
            payload=payload,
            storage=request.app.state.storage,
            renderer=request.app.state.renderer,
        )
    except CompanyAccessDeniedError:
        security_event(
            "authz.denied",
            resource="company",
            resource_id=str(payload.company_id),
            user_id=user.id,
            action="issue_invoice",
            client_ip=client_ip(request),
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Company not found") from None
    except InvoiceDateConflictError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="issue_date is earlier than the latest invoice of this company "
            "(numbering must stay chronological)",
        ) from None

    invoice = invoice_or_404(conn, request, invoice_id, user.id)
    audit_event("invoice.issued", user_id=user.id, invoice_id=invoice_id, company_id=invoice["company_id"])
    response.headers["Location"] = f"/api/v1/invoices/{invoice_id}"
    return to_detail(invoice, repo.get_invoice_items(conn, invoice_id))


@router.get("/{invoice_id}", response_model=InvoiceOut, summary="Invoice details")
def get_invoice(invoice_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> InvoiceOut:
    invoice = invoice_or_404(conn, request, str(invoice_id), user.id)
    return to_detail(invoice, repo.get_invoice_items(conn, str(invoice_id)))


_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9_-]")


@router.get(
    "/{invoice_id}/pdf",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}, "description": "Invoice PDF"}},
    summary="Download the invoice PDF",
)
def download_pdf(invoice_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> Response:
    invoice = invoice_or_404(conn, request, str(invoice_id), user.id)
    try:
        data = request.app.state.storage.load(invoice["pdf_file"], invoice["pdf_sha256"])
    except IntegrityError:
        security_event("integrity.pdf_mismatch", level=logging.ERROR, invoice_id=invoice["id"])
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Document unavailable"
        ) from None
    except OSError:
        logger.exception("pdf_read_failed", extra={"invoice_id": invoice["id"]})
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Document unavailable"
        ) from None

    audit_event(
        "invoice.downloaded", user_id=user.id, invoice_id=invoice["id"], company_id=invoice["company_id"]
    )
    filename = "Faktura_" + _UNSAFE_FILENAME_CHARS.sub("_", invoice["number"]) + ".pdf"
    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
