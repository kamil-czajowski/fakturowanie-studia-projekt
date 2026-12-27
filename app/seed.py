"""Demo data (fictional companies, NIPs with valid checksums, example IBANs).

Two tenants are created to demonstrate tenant isolation:

* ``anna``   - accountant of Alfa Consulting only,
* ``bartek`` - accountant of Beta Logistics only,
* ``celina`` - accounting office serving both companies.

When the KSeF test environment is enabled the companies get random tax numbers: that
environment is shared by all integrators and rejects a repeated seller NIP + invoice number.

All demo users share the password from ``INVOICE_DEMO_PASSWORD``; seeding is refused in
production (see ``config.Settings``).
"""

from __future__ import annotations

import secrets
import sqlite3
import uuid
from datetime import date, timedelta
from typing import Any

from app import repositories as repo
from app.db import transaction
from app.schemas import InvoiceCreate, validate_nip
from app.security.passwords import hash_password
from app.services.invoices import issue_invoice
from app.services.pdf import InvoicePdfRenderer
from app.services.storage import InvoiceStorage

DEMO_COMPANIES: dict[str, dict[str, str]] = {
    "alfa": {
        "name": "Alfa Consulting Sp. z o.o.",
        "nip": "1234563218",
        "address": "ul. Marszałkowska 10\n00-001 Warszawa",
        "bank_account": "PL61109010140000071219812874",
    },
    "beta": {
        "name": "Beta Logistics S.A.",
        "nip": "9876543210",
        "address": "ul. Floriańska 5\n31-019 Kraków",
        "bank_account": "PL51102010260000000000000001",
    },
}

DEMO_USERS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("anna", "Anna Nowak", ("alfa",)),
    ("bartek", "Bartłomiej Wiśniewski", ("beta",)),
    ("celina", "Celina Zielińska", ("alfa", "beta")),
)


def random_nip() -> str:
    """A fictional tax number with a valid checksum (first three digits without zeros)."""
    while True:
        prefix = "".join(str(1 + secrets.randbelow(9)) for _ in range(3))
        try:
            return validate_nip(f"{prefix}{secrets.randbelow(10**7):07d}")
        except ValueError:
            continue


def _demo_invoices(today: date) -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (
            "alfa",
            "anna",
            {
                "buyer": {
                    "name": "Gamma Software Sp. z o.o.",
                    "nip": "1112223332",
                    "address": "ul. Długa 1\n80-827 Gdańsk",
                },
                "issue_date": (today - timedelta(days=12)).isoformat(),
                "items": [
                    {
                        "description": "Doradztwo podatkowe - październik",
                        "quantity": "10",
                        "unit": "godz.",
                        "unit_price_net": "250.00",
                        "vat_rate": "23",
                    },
                    {
                        "description": "Przygotowanie deklaracji JPK_V7M",
                        "quantity": "1",
                        "unit": "usł.",
                        "unit_price_net": "600.00",
                        "vat_rate": "23",
                    },
                ],
                "notes": "Dziękujemy za współpracę!",
            },
        ),
        (
            "alfa",
            "anna",
            {
                "buyer": {"name": "Jan Kowalski", "address": "ul. Polna 3/7\n05-500 Piaseczno"},
                "issue_date": (today - timedelta(days=3)).isoformat(),
                "payment_days": 7,
                "items": [
                    {
                        "description": "Konsultacja księgowa",
                        "quantity": "1.5",
                        "unit": "godz.",
                        "unit_price_net": "320.00",
                        "vat_rate": "23",
                    },
                ],
            },
        ),
        (
            "beta",
            "bartek",
            {
                "buyer": {
                    "name": "Delta Retail Sp. j.",
                    "nip": "5556667776",
                    "address": "al. Jerozolimskie 100\n00-807 Warszawa",
                },
                "issue_date": (today - timedelta(days=8)).isoformat(),
                "payment_days": 30,
                "items": [
                    {
                        "description": "Transport krajowy Kraków - Gdańsk (FTL)",
                        "quantity": "2",
                        "unit": "kurs",
                        "unit_price_net": "1800.00",
                        "vat_rate": "23",
                    },
                    {
                        "description": "Ubezpieczenie ładunku OCP",
                        "quantity": "1",
                        "unit": "usł.",
                        "unit_price_net": "150.00",
                        "vat_rate": "zw",
                    },
                    {
                        "description": "Paleta EUR (zwrotna)",
                        "quantity": "12",
                        "unit": "szt.",
                        "unit_price_net": "45.00",
                        "vat_rate": "8",
                    },
                ],
                "vat_exemption_basis": "art. 43 ust. 1 pkt 37 ustawy o VAT",
            },
        ),
        (
            "beta",
            "bartek",
            {
                "buyer": {
                    "name": "Omega Foods S.A.",
                    "nip": "7778889998",
                    "address": "ul. Przemysłowa 12\n61-001 Poznań",
                },
                "issue_date": (today - timedelta(days=1)).isoformat(),
                "items": [
                    {
                        "description": "Magazynowanie - paleta / miesiąc",
                        "quantity": "40",
                        "unit": "szt.",
                        "unit_price_net": "35.50",
                        "vat_rate": "23",
                    },
                ],
            },
        ),
    ]


def seed_demo(
    conn: sqlite3.Connection,
    *,
    password: str,
    storage: InvoiceStorage,
    renderer: InvoicePdfRenderer,
    random_nips: bool = False,
) -> bool:
    """Create demo tenants, users and invoices. Idempotent: does nothing if users exist."""
    company_ids = {key: str(uuid.uuid4()) for key in DEMO_COMPANIES}
    user_ids = {username: str(uuid.uuid4()) for username, _, _ in DEMO_USERS}
    password_hash = hash_password(password)

    with transaction(conn, immediate=True):
        if repo.count_users(conn) > 0:
            return False
        for key, company in DEMO_COMPANIES.items():
            nip = random_nip() if random_nips else company["nip"]
            repo.create_company(conn, company_id=company_ids[key], **{**company, "nip": nip})
        for username, full_name, companies in DEMO_USERS:
            repo.create_user(
                conn,
                user_id=user_ids[username],
                username=username,
                full_name=full_name,
                password_hash=password_hash,
            )
            for key in companies:
                repo.assign_user_to_company(conn, user_ids[username], company_ids[key])

    for company_key, username, data in _demo_invoices(date.today()):
        payload = InvoiceCreate.model_validate({"company_id": company_ids[company_key], **data})
        issue_invoice(conn, user_id=user_ids[username], payload=payload, storage=storage, renderer=renderer)
    return True
