"""Invoice business logic: VAT calculation, numbering, issuing and read models.

Server-controlled attributes (number, totals, seller data, author, PDF location) are
always computed here - never taken from the request (Mass Assignment / tampering).
"""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal

from app import repositories as repo
from app.db import transaction
from app.schemas import (
    BuyerOut,
    CompanyRef,
    InvoiceCreate,
    InvoiceItemIn,
    InvoiceItemOut,
    InvoiceOut,
    InvoiceSummaryOut,
    PaymentMethod,
    TotalsOut,
    VatRate,
    VatSummaryOut,
)
from app.services.money import from_grosze, round_money, to_grosze
from app.services.pdf import (
    DocumentLine,
    DocumentVatGroup,
    InvoiceDocument,
    InvoicePdfRenderer,
    Party,
)
from app.services.storage import InvoiceStorage

_RATE_ORDER = list(VatRate)


class CompanyAccessDeniedError(Exception):
    """The user is not assigned to the company (or the company does not exist)."""


class InvoiceDateConflictError(Exception):
    """The issue date is earlier than the company's latest invoice.

    Numbering is sequential per company and month, so a back-dated invoice would get a number
    in an earlier (possibly already settled) VAT period, out of chronological order -
    the classic way of antedating a document."""


@dataclass(frozen=True)
class CalculatedLine:
    position: int
    item: InvoiceItemIn
    net: Decimal


@dataclass(frozen=True)
class VatGroup:
    rate: VatRate
    net: Decimal
    vat: Decimal

    @property
    def gross(self) -> Decimal:
        return self.net + self.vat


@dataclass(frozen=True)
class Totals:
    lines: list[CalculatedLine]
    groups: list[VatGroup]
    net: Decimal
    vat: Decimal
    gross: Decimal


def calculate_totals(items: list[InvoiceItemIn]) -> Totals:
    """Line net = qty x unit price; VAT is computed per rate from the summed net values
    (art. 106e ust. 1 pkt 13-14 ustawy o VAT), each amount rounded half-up to 1 grosz."""
    lines = [
        CalculatedLine(position=index, item=item, net=round_money(item.quantity * item.unit_price_net))
        for index, item in enumerate(items, start=1)
    ]
    groups = []
    for rate in _RATE_ORDER:
        rate_net = sum((line.net for line in lines if line.item.vat_rate == rate), Decimal("0"))
        if any(line.item.vat_rate == rate for line in lines):
            groups.append(VatGroup(rate=rate, net=rate_net, vat=round_money(rate_net * rate.multiplier)))
    net = sum((group.net for group in groups), Decimal("0"))
    vat = sum((group.vat for group in groups), Decimal("0"))
    return Totals(lines=lines, groups=groups, net=net, vat=vat, gross=net + vat)


def issue_invoice(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    payload: InvoiceCreate,
    storage: InvoiceStorage,
    renderer: InvoicePdfRenderer,
) -> str:
    """Create the invoice, render and store its PDF atomically. Returns the invoice id."""
    company_id = str(payload.company_id)
    issue_date = payload.issue_date or date.today()
    sale_date = payload.sale_date or issue_date
    due_date = issue_date + timedelta(days=payload.payment_days)
    totals = calculate_totals(payload.items)
    period = issue_date.strftime("%Y-%m")
    invoice_id = str(uuid.uuid4())

    stored_name: str | None = None
    try:
        with transaction(conn, immediate=True):
            # Authorization re-checked inside the write transaction (no TOCTOU window).
            company = repo.get_company_for_user(conn, company_id, user_id)
            if company is None:
                raise CompanyAccessDeniedError(company_id)
            latest = repo.latest_issue_date(conn, company_id)
            if latest is not None and issue_date.isoformat() < latest:
                raise InvoiceDateConflictError(latest)
            seq = repo.next_invoice_seq(conn, company_id, period)
            number = f"FV/{issue_date:%Y}/{issue_date:%m}/{seq:04d}"

            document = InvoiceDocument(
                invoice_id=invoice_id,
                number=number,
                issue_date=issue_date,
                sale_date=sale_date,
                due_date=due_date,
                payment_method_label=payload.payment_method.label,
                payment_days=payload.payment_days,
                seller=Party(name=company["name"], address=company["address"], nip=company["nip"]),
                buyer=Party(name=payload.buyer.name, address=payload.buyer.address, nip=payload.buyer.nip),
                bank_account=company["bank_account"],
                lines=[
                    DocumentLine(
                        position=line.position,
                        description=line.item.description,
                        quantity=line.item.quantity,
                        unit=line.item.unit,
                        unit_price_net_grosze=to_grosze(line.item.unit_price_net),
                        vat_label=line.item.vat_rate.label,
                        net_grosze=to_grosze(line.net),
                    )
                    for line in totals.lines
                ],
                vat_groups=[
                    DocumentVatGroup(
                        vat_label=group.rate.label,
                        net_grosze=to_grosze(group.net),
                        vat_grosze=to_grosze(group.vat),
                        gross_grosze=to_grosze(group.gross),
                    )
                    for group in totals.groups
                ],
                total_net_grosze=to_grosze(totals.net),
                total_vat_grosze=to_grosze(totals.vat),
                total_gross_grosze=to_grosze(totals.gross),
                currency="PLN",
                notes=payload.notes,
                vat_exemption_basis=payload.vat_exemption_basis,
                logo_png=repo.get_company_logo(conn, company_id),
            )
            stored = storage.save(renderer.render(document))
            stored_name = stored.name

            repo.insert_invoice(
                conn,
                {
                    "id": invoice_id,
                    "company_id": company_id,
                    "number": number,
                    "period": period,
                    "seq": seq,
                    "issue_date": issue_date.isoformat(),
                    "sale_date": sale_date.isoformat(),
                    "due_date": due_date.isoformat(),
                    "payment_method": payload.payment_method.value,
                    "buyer_name": payload.buyer.name,
                    "buyer_nip": payload.buyer.nip,
                    "buyer_address": payload.buyer.address,
                    "notes": payload.notes,
                    "vat_exemption_basis": payload.vat_exemption_basis,
                    "currency": "PLN",
                    "total_net_grosze": to_grosze(totals.net),
                    "total_vat_grosze": to_grosze(totals.vat),
                    "total_gross_grosze": to_grosze(totals.gross),
                    "pdf_file": stored.name,
                    "pdf_sha256": stored.sha256,
                    "created_by": user_id,
                    "created_at": repo.utc_now_iso(),
                },
            )
            repo.insert_invoice_items(
                conn,
                [
                    {
                        "invoice_id": invoice_id,
                        "position": line.position,
                        "description": line.item.description,
                        "quantity": str(line.item.quantity),
                        "unit": line.item.unit,
                        "unit_price_net_grosze": to_grosze(line.item.unit_price_net),
                        "vat_rate": line.item.vat_rate.value,
                        "net_grosze": to_grosze(line.net),
                    }
                    for line in totals.lines
                ],
            )
    except BaseException:
        if stored_name is not None:
            storage.delete(stored_name)  # do not leave an orphaned document behind
        raise
    return invoice_id


# -------------------------------------------------------------------- read models ---


def pdf_url(invoice_id: str) -> str:
    return f"/api/v1/invoices/{invoice_id}/pdf"


def to_summary(row: sqlite3.Row) -> InvoiceSummaryOut:
    return InvoiceSummaryOut(
        id=row["id"],
        number=row["number"],
        company=CompanyRef(id=row["company_id"], name=row["company_name"]),
        buyer_name=row["buyer_name"],
        issue_date=row["issue_date"],
        due_date=row["due_date"],
        total_gross=str(from_grosze(row["total_gross_grosze"])),
        currency=row["currency"],
        pdf_url=pdf_url(row["id"]),
    )


def stored_totals(items: list[sqlite3.Row]) -> Totals:
    """Recalculate lines and VAT groups of an already issued invoice from its stored items."""
    # Rows come from our own database and were validated when the invoice was issued.
    # model_construct: re-validating them here would turn any later tightening of the input
    # rules into a permanent 500 for every existing invoice that no longer passes them.
    item_models = [
        InvoiceItemIn.model_construct(
            description=item["description"],
            quantity=Decimal(item["quantity"]),
            unit=item["unit"],
            unit_price_net=from_grosze(item["unit_price_net_grosze"]),
            vat_rate=VatRate(item["vat_rate"]),
        )
        for item in items
    ]
    return calculate_totals(item_models)


def to_detail(row: sqlite3.Row, items: list[sqlite3.Row]) -> InvoiceOut:
    totals = stored_totals(items)
    return InvoiceOut(
        id=row["id"],
        number=row["number"],
        company=CompanyRef(id=row["company_id"], name=row["company_name"]),
        buyer=BuyerOut(name=row["buyer_name"], nip=row["buyer_nip"], address=row["buyer_address"]),
        issue_date=row["issue_date"],
        sale_date=row["sale_date"],
        due_date=row["due_date"],
        payment_method=PaymentMethod(row["payment_method"]),
        notes=row["notes"],
        vat_exemption_basis=row["vat_exemption_basis"],
        items=[
            InvoiceItemOut(
                position=item["position"],
                description=item["description"],
                quantity=item["quantity"],
                unit=item["unit"],
                unit_price_net=str(from_grosze(item["unit_price_net_grosze"])),
                vat_rate=VatRate(item["vat_rate"]).label,
                net_value=str(from_grosze(item["net_grosze"])),
            )
            for item in items
        ],
        vat_summary=[
            VatSummaryOut(
                vat_rate=group.rate.label,
                net=str(group.net),
                vat=str(group.vat),
                gross=str(group.gross),
            )
            for group in totals.groups
        ],
        totals=TotalsOut(
            net=str(from_grosze(row["total_net_grosze"])),
            vat=str(from_grosze(row["total_vat_grosze"])),
            gross=str(from_grosze(row["total_gross_grosze"])),
            currency=row["currency"],
        ),
        pdf_url=pdf_url(row["id"]),
        created_at=row["created_at"],
    )
