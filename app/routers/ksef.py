"""Sending invoices to KSeF: queue a document, check the result, download the UPO.

These endpoints only read and write the local database. The connection to KSeF is made by a
separate process (``python -m app ksef-worker``), so a KSeF outage never affects invoicing.
"""

from __future__ import annotations

import base64
import hashlib
import sqlite3
from datetime import UTC, date, datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response, status

from app import repositories as repo
from app.db import transaction
from app.deps import AuthUser, DbConn
from app.ksef.client import VERIFICATION_URLS
from app.ksef.fa3 import Fa3Error, build_fa3
from app.logging_config import audit_event
from app.routers.invoices import NOT_FOUND, enforce_write_limit, invoice_or_404
from app.schemas import KsefSubmissionOut

router = APIRouter(prefix="/api/v1/invoices/{invoice_id}/ksef", tags=["ksef"])


def _verification_url(row: sqlite3.Row) -> str:
    """Public page of the ministry confirming that this exact document is registered."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(row["xml"]).digest()).decode("ascii").rstrip("=")
    issued = date.fromisoformat(row["issue_date"]).strftime("%d-%m-%Y")
    return f"{VERIFICATION_URLS[row['environment']]}/{row['nip']}/{issued}/{digest}"


def _to_out(row: sqlite3.Row) -> KsefSubmissionOut:
    accepted = row["status"] == "accepted"
    return KsefSubmissionOut(
        status=row["status"],
        environment=row["environment"],
        ksef_number=row["ksef_number"],
        verification_url=_verification_url(row) if accepted else None,
        upo_url=f"/api/v1/invoices/{row['invoice_id']}/ksef/upo" if row["upo"] is not None else None,
        error=row["last_error"],
        updated_at=row["updated_at"],
    )


def _submission_or_404(
    conn: sqlite3.Connection, request: Request, invoice_id: str, user_id: str
) -> sqlite3.Row:
    invoice_or_404(conn, request, invoice_id, user_id)
    row = repo.get_ksef_submission_for_user(conn, invoice_id, user_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Invoice was not sent to KSeF")
    return row


@router.post(
    "",
    response_model=KsefSubmissionOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue the invoice for KSeF (safe to repeat)",
)
def send_to_ksef(invoice_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> KsefSubmissionOut:
    settings = request.app.state.settings
    if not settings.ksef_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="KSeF integration is disabled")
    enforce_write_limit(request, f"ksef|{user.id}")

    invoice = invoice_or_404(conn, request, str(invoice_id), user.id)
    with transaction(conn, immediate=True):
        current = repo.get_ksef_submission_for_user(conn, invoice["id"], user.id)
        if current is None or current["status"] == "rejected":
            company = repo.get_company_for_user(conn, invoice["company_id"], user.id)
            if company is None:  # access revoked since the check above
                raise HTTPException(status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
            try:
                xml = build_fa3(
                    invoice,
                    repo.get_invoice_items(conn, invoice["id"]),
                    company,
                    generated_at=datetime.now(UTC),
                )
            except Fa3Error as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
            repo.queue_ksef_submission(
                conn, invoice_id=invoice["id"], environment=settings.ksef_env, xml=xml, user_id=user.id
            )
            audit_event(
                "ksef.queued", user_id=user.id, invoice_id=invoice["id"], environment=settings.ksef_env
            )
    return _to_out(_submission_or_404(conn, request, invoice["id"], user.id))


@router.get("", response_model=KsefSubmissionOut, summary="KSeF status of the invoice")
def ksef_status(invoice_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> KsefSubmissionOut:
    return _to_out(_submission_or_404(conn, request, str(invoice_id), user.id))


@router.get(
    "/upo",
    response_class=Response,
    responses={200: {"content": {"application/xml": {}}, "description": "Official receipt (UPO)"}},
    summary="Download the UPO",
)
def download_upo(invoice_id: UUID, user: AuthUser, conn: DbConn, request: Request) -> Response:
    row = _submission_or_404(conn, request, str(invoice_id), user.id)
    if row["upo"] is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="UPO is not available yet")
    audit_event("ksef.upo_downloaded", user_id=user.id, invoice_id=row["invoice_id"])
    return Response(
        content=row["upo"],
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="UPO_{row["ksef_number"]}.xml"'},
    )
